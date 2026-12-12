import Compression
import Foundation
import zlib

/// Persistent RFC 1950 zlib stream decompressor backed by the system zlib (`libz`) `inflate`.
///
/// Per RFC 6143 §7.7.6, ZRLE maintains a single zlib stream across all ZRLE rectangles for the lifetime
/// of an RFB connection, flushed with `Z_SYNC_FLUSH` after each rectangle. `inflate` parses the
/// RFC 1950 header itself, so a header split across rectangles needs no special handling.
///
/// `libz` replaced Apple's `Compression` (`COMPRESSION_ZLIB`) here because it inflated the same
/// streams 1.4–1.6x faster (see `RFBPerformanceTests`).
public final class RFBZlibDecompressor {
    /// Default ceiling for the bytes one `decompress(_:)` call may produce (256 MiB).
    /// A 5120x2880 BGRA frame is about 56 MiB, so this only trips on corrupt or hostile input.
    public static let defaultMaxOutputBytes = 256 << 20

    /// The output buffer starts at `4 x input` (a typical ratio for ZRLE), clamped to this range,
    /// and doubles when full, so a large compressed chunk cannot reserve memory up front.
    static let minInitialOutputBytes = 64 << 10
    static let maxInitialOutputBytes = 4 << 20

    private let streamPtr: UnsafeMutablePointer<z_stream>
    private let maxOutputBytes: Int

    /// - Parameter maxOutputBytes: Upper bound for the output of a single `decompress(_:)` call.
    ///   A chunk whose output reaches it throws ``RFBError/decompressionFailed(_:)``.
    public init(maxOutputBytes: Int = RFBZlibDecompressor.defaultMaxOutputBytes) throws {
        guard maxOutputBytes > 0, maxOutputBytes <= Int(UInt32.max) else {
            throw RFBError.decompressionFailed("maxOutputBytes out of range: \(maxOutputBytes)")
        }
        self.maxOutputBytes = maxOutputBytes
        let ptr = UnsafeMutablePointer<z_stream>.allocate(capacity: 1)
        ptr.initialize(to: z_stream())
        let status = inflateInit_(ptr, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))
        guard status == Z_OK else {
            ptr.deinitialize(count: 1)
            ptr.deallocate()
            throw RFBError.decompressionFailed("inflateInit failed with status \(status)")
        }
        self.streamPtr = ptr
    }

    deinit {
        inflateEnd(streamPtr)
        streamPtr.deinitialize(count: 1)
        streamPtr.deallocate()
    }

    /// Decompresses the next ZRLE chunk using the persistent stream state.
    public func decompress(_ compressedChunk: Data) throws -> Data {
        guard !compressedChunk.isEmpty else {
            return Data()
        }
        guard compressedChunk.count <= Int(UInt32.max) else {
            throw RFBError.decompressionFailed("Compressed chunk too large: \(compressedChunk.count) bytes")
        }

        return try compressedChunk.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Data in
            let input = raw.bindMemory(to: Bytef.self)
            streamPtr.pointee.next_in = UnsafeMutablePointer(mutating: input.baseAddress)
            streamPtr.pointee.avail_in = uInt(input.count)
            defer {
                streamPtr.pointee.next_in = nil
                streamPtr.pointee.avail_in = 0
                streamPtr.pointee.next_out = nil
                streamPtr.pointee.avail_out = 0
            }

            // Inflate straight into the returned buffer, doubling it whenever it fills, up to
            // `maxOutputBytes`. The multiply is clamped first so a huge `input.count` cannot overflow.
            let estimate = input.count > Self.maxInitialOutputBytes / 4 ? Self.maxInitialOutputBytes : input.count * 4
            var output = Data(count: min(maxOutputBytes, max(Self.minInitialOutputBytes, estimate)))
            var produced = 0

            while true {
                if produced == output.count {
                    guard output.count < maxOutputBytes else {
                        throw RFBError.decompressionFailed(
                            "Decompressed chunk exceeds \(maxOutputBytes) bytes"
                        )
                    }
                    output.count = min(maxOutputBytes, output.count * 2)
                }
                let capacity = output.count
                let status: Int32 = output.withUnsafeMutableBytes { dst in
                    streamPtr.pointee.next_out = dst.bindMemory(to: Bytef.self).baseAddress! + produced
                    streamPtr.pointee.avail_out = uInt(capacity - produced)
                    return inflate(streamPtr, Z_SYNC_FLUSH)
                }
                let outputFull = streamPtr.pointee.avail_out == 0
                produced = capacity - Int(streamPtr.pointee.avail_out)

                switch status {
                case Z_OK:
                    if outputFull || streamPtr.pointee.avail_in > 0 {
                        continue
                    }
                case Z_BUF_ERROR:
                    // No progress possible: either the output filled (grow and retry) or all input
                    // is consumed and the rest of the stream arrives with the next rectangle.
                    if outputFull {
                        continue
                    }
                case Z_STREAM_END:
                    // Final deflate block; any later bytes of this chunk are ignored.
                    break
                default:
                    let message = streamPtr.pointee.msg.map { String(cString: $0) } ?? "no message"
                    throw RFBError.decompressionFailed("inflate failed with status \(status): \(message)")
                }
                break
            }

            output.count = produced
            return output
        }
    }
}

/// RFC 1950 zlib single-shot / test helper using Apple's `Compression` framework (`COMPRESSION_ZLIB`).
public enum RFBZlibHelper: Sendable {
    /// Computes RFC 1950 Adler-32 checksum.
    public static func adler32(_ data: Data) -> UInt32 {
        let modAdler: UInt32 = 65521
        var a: UInt32 = 1
        var b: UInt32 = 0
        for byte in data {
            a = (a + UInt32(byte)) % modAdler
            b = (b + a) % modAdler
        }
        return (b << 16) | a
    }

    /// Compresses `data` into a standard RFC 1950 zlib payload (`0x78 0x9C` + raw deflate + Adler-32).
    public static func compressZlib(_ data: Data) throws -> Data {
        let streamPtr = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        memset(streamPtr, 0, MemoryLayout<compression_stream>.size)
        guard compression_stream_init(streamPtr, COMPRESSION_STREAM_ENCODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
            streamPtr.deallocate()
            throw RFBError.decompressionFailed("Failed to initialize zlib encoder")
        }
        defer {
            compression_stream_destroy(streamPtr)
            streamPtr.deallocate()
        }

        var result = Data([0x78, 0x9C]) // Standard 32K window deflate zlib header
        let chunkSize = 65_536
        var outBuffer = [UInt8](repeating: 0, count: chunkSize)
        let inputBytes = Array(data)
        var sentinel: UInt8 = 0

        try withUnsafePointer(to: &sentinel) { sentinelPtr in
            try inputBytes.withUnsafeBufferPointer { srcBuf in
                streamPtr.pointee.src_ptr = srcBuf.baseAddress ?? sentinelPtr
                streamPtr.pointee.src_size = srcBuf.count

                while true {
                    let status: compression_status = outBuffer.withUnsafeMutableBufferPointer { dstBuf in
                        streamPtr.pointee.dst_ptr = dstBuf.baseAddress!
                        streamPtr.pointee.dst_size = chunkSize
                        return compression_stream_process(streamPtr, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    }
                    let produced = chunkSize - streamPtr.pointee.dst_size
                    if produced > 0 {
                        result.append(contentsOf: outBuffer[0..<produced])
                    }
                    if status == COMPRESSION_STATUS_END {
                        break
                    } else if status != COMPRESSION_STATUS_OK {
                        throw RFBError.decompressionFailed("Failed to encode zlib stream: \(status.rawValue)")
                    }
                }
            }
        }

        result.appendBigEndian(adler32(data))
        return result
    }
}
