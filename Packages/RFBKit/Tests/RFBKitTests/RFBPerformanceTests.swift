import Foundation
import os
import Testing
import zlib
@testable import RFBKit

/// Opt-in decoder/stream micro-benchmarks. Run with `RFBKIT_BENCH=1`.
///
/// Each workload prints the median wall time of several iterations so before/after
/// numbers can be compared on the same machine with the same command.
@Suite("RFB performance benchmarks (opt-in via RFBKIT_BENCH=1)", .serialized)
struct RFBPerformanceTests {
    static let enabled = ProcessInfo.processInfo.environment["RFBKIT_BENCH"] == "1"

    static let width = 2560
    static let height = 1440

    private static func median(iterations: Int, _ body: () throws -> Void) rethrows -> Double {
        var samples: [Double] = []
        samples.reserveCapacity(iterations)
        for _ in 0..<iterations {
            let start = ContinuousClock.now
            try body()
            let elapsed = ContinuousClock.now - start
            samples.append(Double(elapsed.components.attoseconds) / 1e15 + Double(elapsed.components.seconds) * 1e3)
        }
        samples.sort()
        return samples[samples.count / 2]
    }

    private static func report(_ name: String, ms: Double, bytes: Int? = nil) {
        if let bytes {
            let mbps = Double(bytes) / 1_048_576 / (ms / 1e3)
            print(String(format: "[RFBBENCH] %@: %.3f ms (%.0f MB/s)", name, ms, mbps))
        } else {
            print(String(format: "[RFBBENCH] %@: %.3f ms", name, ms))
        }
    }

    /// Deterministic pseudo-random bytes (xorshift) so every run sees the same input.
    static func noise(count: Int, seed: UInt64 = 0x9E37_79B9_7F4A_7C15) -> [UInt8] {
        var state = seed
        var out = [UInt8](repeating: 0, count: count)
        for i in 0..<count {
            state ^= state << 13
            state ^= state >> 7
            state ^= state << 17
            out[i] = UInt8(truncatingIfNeeded: state)
        }
        return out
    }

    // MARK: - Raw / CopyRect

    @Test("bench: Raw BGRA32 full frame", .enabled(if: enabled))
    func benchRawBGRA() throws {
        let fb = RFBFramebuffer(width: Self.width, height: Self.height)
        let data = Data(Self.noise(count: Self.width * Self.height * 4))
        let rect = RFBRect(x: 0, y: 0, width: Self.width, height: Self.height)
        let ms = try Self.median(iterations: 15) {
            try fb.applyRaw(rect: rect, data: data, pixelFormat: .bgra32)
        }
        Self.report("raw-bgra32 \(Self.width)x\(Self.height)", ms: ms, bytes: data.count)

        // Typical small dirty rect (cursor/text area).
        let small = RFBRect(x: 101, y: 77, width: 256, height: 64)
        let smallData = Data(Self.noise(count: 256 * 64 * 4))
        let msSmall = try Self.median(iterations: 201) {
            for _ in 0..<50 {
                try fb.applyRaw(rect: small, data: smallData, pixelFormat: .bgra32)
            }
        }
        Self.report("raw-bgra32 256x64 x50", ms: msSmall, bytes: smallData.count * 50)
    }

    @Test("bench: CopyRect scroll", .enabled(if: enabled))
    func benchCopyRect() throws {
        let fb = RFBFramebuffer(width: Self.width, height: Self.height)
        try fb.applyRaw(
            rect: RFBRect(x: 0, y: 0, width: Self.width, height: Self.height),
            data: Data(Self.noise(count: Self.width * Self.height * 4)),
            pixelFormat: .bgra32
        )
        // Scroll content up by 40 px (dest above source, overlapping).
        let up = RFBRect(x: 0, y: 0, width: Self.width, height: Self.height - 40)
        let msUp = try Self.median(iterations: 15) {
            try fb.applyCopyRect(destRect: up, srcX: 0, srcY: 40)
        }
        Self.report("copyrect scroll-up \(Self.width)x\(Self.height - 40)", ms: msUp, bytes: up.width * up.height * 4)

        // Scroll content down by 40 px (dest below source, overlapping).
        let down = RFBRect(x: 0, y: 40, width: Self.width, height: Self.height - 40)
        let msDown = try Self.median(iterations: 15) {
            try fb.applyCopyRect(destRect: down, srcX: 0, srcY: 0)
        }
        Self.report("copyrect scroll-down \(Self.width)x\(Self.height - 40)", ms: msDown, bytes: down.width * down.height * 4)
    }

    // MARK: - ZRLE / zlib

    /// Builds a realistic ZRLE payload covering the whole frame: mostly solid and palette-RLE
    /// tiles (UI chrome, text) with some raw tiles (photos, gradients).
    static func makeZRLEPayload(width: Int, height: Int, noisyRawTiles: Bool = true) -> Data {
        var out = [UInt8]()
        out.reserveCapacity(width * height * 2)
        let rng = noise(count: 1 << 16)
        var r = 0
        func next() -> UInt8 {
            r = (r + 1) & 0xFFFF
            return rng[r]
        }
        var tileIndex = 0
        var ty = 0
        while ty < height {
            let th = min(64, height - ty)
            var tx = 0
            while tx < width {
                let tw = min(64, width - tx)
                let count = tw * th
                switch tileIndex % 4 {
                case 0:
                    out.append(1)
                    out.append(contentsOf: [next(), next(), next()])
                case 1:
                    out.append(0)
                    for i in 0..<count {
                        if noisyRawTiles {
                            out.append(contentsOf: [next(), next(), next()])
                        } else {
                            // Smooth gradient, like UI backgrounds and anti-aliased text.
                            out.append(contentsOf: [UInt8(truncatingIfNeeded: i % tw * 4), UInt8(truncatingIfNeeded: i / tw * 4), 0x80])
                        }
                    }
                case 2:
                    // palette RLE with 4 colours
                    out.append(128 + 4)
                    for _ in 0..<4 { out.append(contentsOf: [next(), next(), next()]) }
                    var written = 0
                    while written < count {
                        let run = min(count - written, Int(next() % 20) + 1)
                        if run == 1 {
                            out.append(next() & 0x03)
                        } else {
                            out.append(0x80 | (next() & 0x03))
                            var rem = run - 1
                            while rem >= 255 { out.append(255); rem -= 255 }
                            out.append(UInt8(rem))
                        }
                        written += run
                    }
                default:
                    // packed palette (2 colours, 1 bit)
                    out.append(2)
                    for _ in 0..<2 { out.append(contentsOf: [next(), next(), next()]) }
                    let rowBytes = (tw + 7) / 8
                    for _ in 0..<(rowBytes * th) { out.append(next()) }
                }
                tileIndex += 1
                tx += 64
            }
            ty += 64
        }
        return Data(out)
    }

    static func zlibSyncFlush(_ input: Data) -> Data {
        var stream = z_stream()
        precondition(deflateInit_(&stream, Z_DEFAULT_COMPRESSION, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK)
        defer { deflateEnd(&stream) }
        var inputBytes = Array(input)
        var output = Data()
        var outBuf = [UInt8](repeating: 0, count: 1 << 16)
        inputBytes.withUnsafeMutableBufferPointer { src in
            stream.next_in = src.baseAddress
            stream.avail_in = uInt(src.count)
            repeat {
                let produced: Int = outBuf.withUnsafeMutableBufferPointer { dst in
                    stream.next_out = dst.baseAddress
                    stream.avail_out = uInt(dst.count)
                    precondition(deflate(&stream, Z_SYNC_FLUSH) == Z_OK)
                    return dst.count - Int(stream.avail_out)
                }
                output.append(contentsOf: outBuf[0..<produced])
            } while stream.avail_out == 0
        }
        return output
    }

    @Test("bench: zlib decompress + ZRLE decode full frame", .enabled(if: enabled))
    func benchZRLE() throws {
        let payload = Self.makeZRLEPayload(width: Self.width, height: Self.height)
        let compressed = Self.zlibSyncFlush(payload)
        let rect = RFBRect(x: 0, y: 0, width: Self.width, height: Self.height)
        let fb = RFBFramebuffer(width: Self.width, height: Self.height)

        // A fresh decompressor per iteration because the stream is stateful.
        var decompressed = Data()
        let msZlib = try Self.median(iterations: 15) {
            let d = try RFBZlibDecompressor()
            decompressed = try d.decompress(compressed)
        }
        #expect(decompressed == payload)
        Self.report("zlib decompress \(compressed.count)B -> \(payload.count)B", ms: msZlib, bytes: payload.count)

        let msZRLE = try Self.median(iterations: 15) {
            try fb.applyZRLE(rect: rect, uncompressedData: payload, pixelFormat: .bgra32)
        }
        Self.report("zrle decode \(Self.width)x\(Self.height)", ms: msZRLE, bytes: Self.width * Self.height * 4)

        // Production decompressor vs a bare libz inflate on the same streams (overhead check).
        let smooth = Self.makeZRLEPayload(width: Self.width, height: Self.height, noisyRawTiles: false)
        for (label, input) in [("noisy", payload), ("smooth", smooth)] {
            let stream = Self.zlibSyncFlush(input)
            var out = Data()
            let msProduction = try Self.median(iterations: 15) {
                out = try RFBZlibDecompressor().decompress(stream)
            }
            #expect(out == input)
            Self.report("zlib[\(label)] RFBZlibDecompressor \(stream.count)B -> \(input.count)B", ms: msProduction, bytes: input.count)
            let msLibz = Self.median(iterations: 15) {
                out = Self.libzInflate(stream, expectedSize: input.count)
            }
            #expect(out == input)
            Self.report("zlib[\(label)] raw libz reference \(stream.count)B -> \(input.count)B", ms: msLibz, bytes: input.count)
        }
    }

    static func libzInflate(_ input: Data, expectedSize: Int) -> Data {
        var stream = z_stream()
        precondition(inflateInit_(&stream, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK)
        defer { inflateEnd(&stream) }
        var output = Data(count: expectedSize)
        var src = Array(input)
        src.withUnsafeMutableBufferPointer { srcBuf in
            output.withUnsafeMutableBytes { dst in
                stream.next_in = srcBuf.baseAddress
                stream.avail_in = uInt(srcBuf.count)
                stream.next_out = dst.bindMemory(to: Bytef.self).baseAddress
                stream.avail_out = uInt(dst.count)
                let rc = inflate(&stream, Z_SYNC_FLUSH)
                precondition(rc == Z_OK || rc == Z_STREAM_END)
            }
        }
        return output
    }

    // MARK: - Buffered stream

    @Test("bench: RFBBufferedStream large and small reads", .enabled(if: enabled))
    func benchBufferedStream() async throws {
        let frameBytes = Self.width * Self.height * 4
        let blob = Data(Self.noise(count: frameBytes))

        var samples: [Double] = []
        for _ in 0..<9 {
            let transport = ChunkedBenchTransport(source: blob, chunkSize: 65_536)
            let stream = RFBBufferedStream(transport: transport)
            let start = ContinuousClock.now
            let out = try await stream.readExactly(frameBytes)
            let elapsed = ContinuousClock.now - start
            precondition(out.count == frameBytes)
            samples.append(Double(elapsed.components.attoseconds) / 1e15 + Double(elapsed.components.seconds) * 1e3)
        }
        samples.sort()
        Self.report("stream readExactly(\(frameBytes)) via 64KiB chunks", ms: samples[samples.count / 2], bytes: frameBytes)

        // Many small rect-header style reads (12 bytes = x,y,w,h,encoding) from 64 KiB chunks.
        let headerCount = 20_000
        let headerBlob = Data(Self.noise(count: headerCount * 12))
        samples.removeAll()
        for _ in 0..<9 {
            let transport = ChunkedBenchTransport(source: headerBlob, chunkSize: 65_536)
            let stream = RFBBufferedStream(transport: transport)
            let start = ContinuousClock.now
            for _ in 0..<headerCount {
                _ = try await stream.readUInt16()
                _ = try await stream.readUInt16()
                _ = try await stream.readUInt16()
                _ = try await stream.readUInt16()
                _ = try await stream.readInt32()
            }
            let elapsed = ContinuousClock.now - start
            samples.append(Double(elapsed.components.attoseconds) / 1e15 + Double(elapsed.components.seconds) * 1e3)
        }
        samples.sort()
        Self.report("stream \(headerCount) rect headers (5 reads each)", ms: samples[samples.count / 2])
    }
}

/// Serves a fixed blob in chunks of at most `chunkSize` bytes, like a TCP receive loop.
final class ChunkedBenchTransport: RFBTransport, @unchecked Sendable {
    private let source: Data
    private let chunkSize: Int
    private let offset = OSAllocatedUnfairLock(initialState: 0)

    init(source: Data, chunkSize: Int) {
        self.source = source
        self.chunkSize = chunkSize
    }

    func connect() async throws {}

    func readChunk(maxBytes: Int) async throws -> Data {
        let range: Range<Int> = offset.withLock { off in
            let n = min(chunkSize, maxBytes, source.count - off)
            let r = off..<(off + n)
            off += n
            return r
        }
        if range.isEmpty { return Data() }
        return source.subdata(in: range)
    }

    func write(_ data: Data) async throws {}
    func close() async {}
}
