import Foundation
import Testing
@testable import RFBKit

/// Regression tests for the pointer/vImage fast paths in `RFBFramebuffer`, the growing output
/// buffer in `RFBZlibDecompressor`, and the direct large reads in `RFBBufferedStream`.
/// Each test compares against a straightforward per-pixel/per-byte reference.
@Suite("RFB fast-path regression tests")
struct RFBFastPathRegressionTests {
    private static func snapshot(_ fb: RFBFramebuffer) -> [UInt8] {
        fb.withLockedPixels { _, height, base, bytesPerRow in
            guard let base else { return [] }
            return Array(UnsafeRawBufferPointer(start: base, count: bytesPerRow * height))
        }
    }

    private static func fill(_ fb: RFBFramebuffer, seed: UInt64) throws {
        let (w, h) = fb.size
        try fb.applyRaw(
            rect: RFBRect(x: 0, y: 0, width: w, height: h),
            data: Data(RFBPerformanceTests.noise(count: w * h * 4, seed: seed)),
            pixelFormat: .bgra32
        )
    }

    // MARK: - Raw

    @Test("Raw BGRA32 copies an offset rect from a sliced Data, forces alpha, and leaves the rest untouched")
    func rawBGRAOffsetRect() throws {
        let fb = RFBFramebuffer(width: 37, height: 23)
        try Self.fill(fb, seed: 1)
        let before = Self.snapshot(fb)

        let rect = RFBRect(x: 5, y: 3, width: 29, height: 17)
        let wire = RFBPerformanceTests.noise(count: 7 + rect.width * rect.height * 4 + 9, seed: 2)
        // Non-zero startIndex and trailing extra bytes, as allowed by the `>=` length check.
        let sliced = Data(wire)[7...]
        try fb.applyRaw(rect: rect, data: sliced, pixelFormat: .bgra32)

        let after = Self.snapshot(fb)
        let stride = 37 * 4
        for y in 0..<23 {
            for x in 0..<37 {
                let d = y * stride + x * 4
                if rect.x <= x, x < rect.x + rect.width, rect.y <= y, y < rect.y + rect.height {
                    let s = 7 + ((y - rect.y) * rect.width + (x - rect.x)) * 4
                    #expect(Array(after[d..<(d + 3)]) == Array(wire[s..<(s + 3)]))
                    #expect(after[d + 3] == 0xFF)
                } else {
                    #expect(Array(after[d..<(d + 4)]) == Array(before[d..<(d + 4)]))
                }
            }
        }
    }

    @Test("Raw generic path converts 16-bit big-endian RGB565 per pixel")
    func rawGeneric565() throws {
        let rgb565 = RFBPixelFormat(
            bitsPerPixel: 16, depth: 16, isBigEndian: true, isTrueColor: true,
            redMax: 31, greenMax: 63, blueMax: 31, redShift: 11, greenShift: 5, blueShift: 0
        )
        let fb = RFBFramebuffer(width: 9, height: 5)
        let rect = RFBRect(x: 2, y: 1, width: 6, height: 3)
        let wire = RFBPerformanceTests.noise(count: rect.width * rect.height * 2, seed: 3)
        try fb.applyRaw(rect: rect, data: Data(wire), pixelFormat: rgb565)

        for row in 0..<rect.height {
            for col in 0..<rect.width {
                let s = (row * rect.width + col) * 2
                let raw = (UInt32(wire[s]) << 8) | UInt32(wire[s + 1])
                let expected = rgb565.toBGRA8(raw)
                let actual = try #require(fb.pixel(x: rect.x + col, y: rect.y + row))
                #expect(actual == expected)
            }
        }
    }

    // MARK: - CopyRect

    @Test("CopyRect matches a snapshot-based reference for overlapping moves in every direction")
    func copyRectAllDirections() throws {
        let w = 31, h = 19
        let rectW = 17, rectH = 11
        let origin = (x: 7, y: 4)
        for dy in [-4, -1, 0, 1, 4] {
            for dx in [-7, -1, 0, 1, 7] {
                let fb = RFBFramebuffer(width: w, height: h)
                try Self.fill(fb, seed: UInt64(100 + (dy + 10) * 31 + dx + 10))
                let before = Self.snapshot(fb)

                let dest = RFBRect(x: origin.x + dx, y: origin.y + dy, width: rectW, height: rectH)
                try fb.applyCopyRect(destRect: dest, srcX: origin.x, srcY: origin.y)

                var expected = before
                for row in 0..<rectH {
                    for col in 0..<rectW {
                        let s = ((origin.y + row) * w + origin.x + col) * 4
                        let d = ((dest.y + row) * w + dest.x + col) * 4
                        expected[d..<(d + 4)] = before[s..<(s + 4)]
                    }
                }
                #expect(Self.snapshot(fb) == expected, "dx=\(dx) dy=\(dy)")
            }
        }
    }

    @Test("CopyRect still rejects out-of-bounds source and destination")
    func copyRectBounds() throws {
        let fb = RFBFramebuffer(width: 8, height: 8)
        #expect(throws: RFBError.self) {
            try fb.applyCopyRect(destRect: RFBRect(x: 0, y: 0, width: 4, height: 4), srcX: 5, srcY: 0)
        }
        #expect(throws: RFBError.self) {
            try fb.applyCopyRect(destRect: RFBRect(x: 6, y: 6, width: 4, height: 4), srcX: 0, srcY: 0)
        }
    }

    // MARK: - ZRLE

    /// Builds a ZRLE payload that cycles through every subencoding and records the BGRA pixel
    /// each position must end up with. `encode` turns `(b, g, r)` into the 3-byte CPIXEL.
    private static func makeZRLE(
        rect: RFBRect,
        encode: (UInt8, UInt8, UInt8) -> [UInt8]
    ) -> (payload: Data, expected: [Int: (UInt8, UInt8, UInt8)]) {
        var out: [UInt8] = []
        var expected: [Int: (UInt8, UInt8, UInt8)] = [:]
        let rng = RFBPerformanceTests.noise(count: 1 << 16, seed: 42)
        var r = 0
        func next() -> UInt8 {
            r = (r + 1) & 0xFFFF
            return rng[r]
        }
        func color() -> (UInt8, UInt8, UInt8) { (next(), next(), next()) }
        func runBytes(_ run: Int) -> [UInt8] {
            var rem = run - 1
            var bytes: [UInt8] = []
            while rem >= 255 { bytes.append(255); rem -= 255 }
            bytes.append(UInt8(rem))
            return bytes
        }

        var tile = 0
        var ty = rect.y
        while ty < rect.y + rect.height {
            let th = min(64, rect.y + rect.height - ty)
            var tx = rect.x
            while tx < rect.x + rect.width {
                let tw = min(64, rect.x + rect.width - tx)
                let count = tw * th
                func set(_ i: Int, _ c: (UInt8, UInt8, UInt8)) {
                    let x = tx + i % tw
                    let y = ty + i / tw
                    expected[y * 10_000 + x] = c
                }
                switch tile % 6 {
                case 0: // raw
                    out.append(0)
                    for i in 0..<count {
                        let c = color()
                        out += encode(c.0, c.1, c.2)
                        set(i, c)
                    }
                case 1: // solid
                    out.append(1)
                    let c = color()
                    out += encode(c.0, c.1, c.2)
                    for i in 0..<count { set(i, c) }
                case 2, 3: // packed palette: 2 colours (1 bit) or 5 colours (4 bit)
                    let size = tile % 6 == 2 ? 2 : 5
                    let bits = size == 2 ? 1 : 4
                    out.append(UInt8(size))
                    let palette = (0..<size).map { _ in color() }
                    for c in palette { out += encode(c.0, c.1, c.2) }
                    for row in 0..<th {
                        var byte: UInt8 = 0
                        var used = 0
                        for col in 0..<tw {
                            let idx = Int(next()) % size
                            byte |= UInt8(idx) << (8 - bits - used)
                            used += bits
                            set(row * tw + col, palette[idx])
                            if used == 8 {
                                out.append(byte)
                                byte = 0
                                used = 0
                            }
                        }
                        if used > 0 { out.append(byte) }
                    }
                case 4: // plain RLE, runs crossing row boundaries and > 255
                    out.append(128)
                    var written = 0
                    while written < count {
                        let run = min(count - written, Int(next()) * 3 + 1)
                        let c = color()
                        out += encode(c.0, c.1, c.2)
                        out += runBytes(run)
                        for i in written..<(written + run) { set(i, c) }
                        written += run
                    }
                default: // palette RLE with 3 colours
                    out.append(128 + 3)
                    let palette = (0..<3).map { _ in color() }
                    for c in palette { out += encode(c.0, c.1, c.2) }
                    var written = 0
                    while written < count {
                        let idx = Int(next()) % 3
                        let run = min(count - written, Int(next() % 90) + 1)
                        if run == 1 {
                            out.append(UInt8(idx))
                        } else {
                            out.append(0x80 | UInt8(idx))
                            out += runBytes(run)
                        }
                        for i in written..<(written + run) { set(i, palette[idx]) }
                        written += run
                    }
                }
                tile += 1
                tx += 64
            }
            ty += 64
        }
        return (Data(out), expected)
    }

    private static func verifyZRLE(pixelFormat: RFBPixelFormat, encode: (UInt8, UInt8, UInt8) -> [UInt8]) throws {
        let fb = RFBFramebuffer(width: 220, height: 150)
        try fill(fb, seed: 9)
        let before = snapshot(fb)
        let rect = RFBRect(x: 3, y: 5, width: 200, height: 140) // partial tiles on both edges
        let (payload, expected) = makeZRLE(rect: rect, encode: encode)
        try fb.applyZRLE(rect: rect, uncompressedData: payload, pixelFormat: pixelFormat)

        let after = snapshot(fb)
        var mismatches = 0
        for y in 0..<150 {
            for x in 0..<220 {
                let d = (y * 220 + x) * 4
                let actual = Array(after[d..<(d + 4)])
                if let c = expected[y * 10_000 + x] {
                    if actual != [c.0, c.1, c.2, 0xFF] { mismatches += 1 }
                } else if actual != Array(before[d..<(d + 4)]) {
                    mismatches += 1
                }
            }
        }
        #expect(mismatches == 0)
        #expect(expected.count == rect.width * rect.height)
    }

    @Test("ZRLE fast BGRA32 path decodes every subencoding at an offset with partial tiles")
    func zrleFastPath() throws {
        try Self.verifyZRLE(pixelFormat: .bgra32) { b, g, r in [b, g, r] }
    }

    @Test("ZRLE generic CPIXEL path (RGBA32) decodes every subencoding identically")
    func zrleGenericPath() throws {
        try Self.verifyZRLE(pixelFormat: .rgba32) { b, g, r in [r, g, b] }
    }

    @Test("ZRLE truncated raw tile and out-of-range palette index still throw")
    func zrleMalformed() throws {
        let fb = RFBFramebuffer(width: 4, height: 4)
        let rect = RFBRect(x: 0, y: 0, width: 4, height: 4)
        // Raw tile needs 16 * 3 bytes, only 10 given.
        #expect(throws: RFBError.self) {
            try fb.applyZRLE(rect: rect, uncompressedData: Data([0] + [UInt8](repeating: 1, count: 10)), pixelFormat: .bgra32)
        }
        // Palette RLE of 2 colours referencing index 5.
        #expect(throws: RFBError.self) {
            try fb.applyZRLE(rect: rect, uncompressedData: Data([130, 1, 1, 1, 2, 2, 2, 5]), pixelFormat: .bgra32)
        }
        // A 3-colour packed palette uses 2-bit indices, so index 3 is out of range.
        #expect(throws: RFBError.self) {
            try fb.applyZRLE(rect: rect, uncompressedData: Data([3, 1, 1, 1, 2, 2, 2, 3, 3, 3, 0xFF]), pixelFormat: .bgra32)
        }
        // Subencoding 129 is reserved.
        #expect(throws: RFBError.self) {
            try fb.applyZRLE(rect: rect, uncompressedData: Data([129]), pixelFormat: .bgra32)
        }
    }

    // MARK: - zlib

    @Test("Zlib decompressor grows its output past the initial estimate and handles split headers")
    func zlibGrowthAndSplitInput() throws {
        // ~2 MiB that deflates to a few KiB, so output >> 4x input and the buffer must double.
        var big = Data(count: 2 << 20)
        big[12_345] = 7
        let small = Data(RFBPerformanceTests.noise(count: 100_000, seed: 5))
        let compressedBig = RFBPerformanceTests.zlibSyncFlush(big + small)
        #expect(compressedBig.count * 4 < big.count)

        let whole = try RFBZlibDecompressor()
        #expect(try whole.decompress(compressedBig) == big + small)

        // Feed the same stream in irregular pieces, starting with a 1-byte header fragment.
        let pieces = try RFBZlibDecompressor()
        var output = Data()
        var index = compressedBig.startIndex
        var sizes = [1, 1, 3, 4096, 65_537]
        while index < compressedBig.endIndex {
            let size = sizes.isEmpty ? 10_000 : sizes.removeFirst()
            let end = min(index + size, compressedBig.endIndex)
            output += try pieces.decompress(compressedBig[index..<end])
            index = end
        }
        #expect(output == big + small)
    }

    @Test("Zlib decompressor enforces its output ceiling and clamps the initial buffer for large input")
    func zlibOutputLimit() throws {
        // 2 MiB of zeros deflates to a few KiB: a 1 MiB ceiling must throw, 4 MiB must pass.
        let zeros = Data(count: 2 << 20)
        let compressed = RFBPerformanceTests.zlibSyncFlush(zeros)
        #expect(throws: RFBError.self) {
            _ = try RFBZlibDecompressor(maxOutputBytes: 1 << 20).decompress(compressed)
        }
        #expect(try RFBZlibDecompressor(maxOutputBytes: 4 << 20).decompress(compressed) == zeros)
        #expect(throws: RFBError.self) { _ = try RFBZlibDecompressor(maxOutputBytes: 0) }

        // Incompressible input larger than maxInitialOutputBytes / 4: estimate is clamped, output still exact.
        let noise = Data(RFBPerformanceTests.noise(count: 3 << 20, seed: 21))
        let noisyStream = RFBPerformanceTests.zlibSyncFlush(noise)
        #expect(noisyStream.count > RFBZlibDecompressor.maxInitialOutputBytes / 4)
        #expect(try RFBZlibDecompressor().decompress(noisyStream) == noise)
    }

    @Test("Zlib decompressor rejects an invalid RFC 1950 header and corrupt deflate data")
    func zlibRejectsCorruptInput() throws {
        #expect(throws: RFBError.self) {
            _ = try RFBZlibDecompressor().decompress(Data([0x78, 0x00, 0x01, 0x02]))
        }
        // Valid header followed by a reserved block type (BTYPE = 11).
        #expect(throws: RFBError.self) {
            _ = try RFBZlibDecompressor().decompress(Data([0x78, 0x9C, 0x07, 0x00, 0x00]))
        }
        #expect(try RFBZlibDecompressor().decompress(Data()) == Data())
    }

    // MARK: - Buffered stream

    /// Mirrors `RFBBufferedStream.directReadThreshold`; kept literal so the test also runs against older sources.
    private static let directReadThreshold = 65_536

    @Test("Buffered stream mixes small and large reads across odd chunk boundaries")
    func bufferedStreamMixedReads() async throws {
        let blob = Data(RFBPerformanceTests.noise(count: 400_000, seed: 11))
        for chunkSize in [7, 1000, 65_537, 300_000] {
            let transport = ChunkedBenchTransport(source: blob, chunkSize: chunkSize)
            let stream = RFBBufferedStream(transport: transport)
            var cursor = 0

            let a = try await stream.readUInt8()
            #expect(a == blob[0]); cursor += 1
            let b = try await stream.readUInt16()
            #expect(b == (UInt16(blob[1]) << 8 | UInt16(blob[2]))); cursor += 2
            let c = try await stream.readUInt32()
            #expect(c == (UInt32(blob[3]) << 24 | UInt32(blob[4]) << 16 | UInt32(blob[5]) << 8 | UInt32(blob[6]))); cursor += 4

            // Large read (direct path) that starts with buffered leftovers.
            let large = try await stream.readExactly(150_000)
            #expect(large == blob[cursor..<(cursor + 150_000)]); cursor += 150_000

            // Small read right after: bytes past the large read must have been kept.
            let small = try await stream.readExactly(13)
            #expect(small == blob[cursor..<(cursor + 13)]); cursor += 13

            // Read exactly at the threshold, then the remainder.
            let atThreshold = try await stream.readExactly(Self.directReadThreshold)
            #expect(atThreshold == blob[cursor..<(cursor + Self.directReadThreshold)])
            cursor += Self.directReadThreshold
            let rest = try await stream.readExactly(blob.count - cursor)
            #expect(rest == blob[cursor...])

            #expect(await stream.totalBytesRead == blob.count, "chunk \(chunkSize)")
            await #expect(throws: RFBError.self) {
                _ = try await stream.readUInt8()
            }
            await #expect(throws: RFBError.self) {
                _ = try await stream.readExactly(100_000)
            }
        }
    }
}
