import Accelerate
import Foundation
import Synchronization

/// Thread-safe BGRA8 (`[B, G, R, A]`) framebuffer storage with RFB Raw, CopyRect, and ZRLE decoders.
///
/// The internal layout matches `MTLPixelFormat.bgra8Unorm` directly so Metal can upload dirty
/// rectangles via `MTLTexture.replace(region:mipmapLevel:withBytes:bytesPerRow:)` without
/// copying the entire framebuffer.
public final class RFBFramebuffer: Sendable {
    private struct Storage {
        var width: Int
        var height: Int
        var pixels: [UInt8] // width * height * 4, BGRA8Unorm
    }

    private let lock: Mutex<Storage>

    public init(width: Int = 0, height: Int = 0) {
        let count = max(0, width) * max(0, height) * 4
        var initial = [UInt8](repeating: 0, count: count)
        // Initialize alpha channel to 0xFF (opaque black)
        var i = 3
        while i < count {
            initial[i] = 0xFF
            i += 4
        }
        self.lock = Mutex(Storage(width: max(0, width), height: max(0, height), pixels: initial))
    }

    public var size: (width: Int, height: Int) {
        lock.withLock { ($0.width, $0.height) }
    }

    /// Resizes the framebuffer (used on `ServerInit` and `DesktopSize (-223)` updates).
    public func resize(width: Int, height: Int) {
        let w = max(0, width)
        let h = max(0, height)
        lock.withLock { storage in
            storage.width = w
            storage.height = h
            var buffer = [UInt8](repeating: 0, count: w * h * 4)
            var i = 3
            while i < buffer.count {
                buffer[i] = 0xFF
                i += 4
            }
            storage.pixels = buffer
        }
    }

    /// Provides zero-copy locked read access to the BGRA8 framebuffer for Metal texture uploads.
    public func withLockedPixels<T: Sendable>(
        _ body: (_ width: Int, _ height: Int, _ baseAddress: UnsafeRawPointer?, _ bytesPerRow: Int) throws -> T
    ) rethrows -> T {
        try lock.withLock { storage in
            let bytesPerRow = storage.width * 4
            return try storage.pixels.withUnsafeBytes { rawBuf in
                try body(storage.width, storage.height, rawBuf.baseAddress, bytesPerRow)
            }
        }
    }

    /// Reads a single pixel as `(b, g, r, a)` for inspection and tests.
    public func pixel(x: Int, y: Int) -> (b: UInt8, g: UInt8, r: UInt8, a: UInt8)? {
        lock.withLock { storage in
            guard x >= 0, y >= 0, x < storage.width, y < storage.height else { return nil }
            let idx = (y * storage.width + x) * 4
            return (storage.pixels[idx], storage.pixels[idx + 1], storage.pixels[idx + 2], storage.pixels[idx + 3])
        }
    }

    /// Samples a 5x5 grid across the framebuffer and returns `true` if any sampled pixel is non-black.
    public func hasNonBlackSample() -> Bool {
        lock.withLock { storage in
            guard storage.width > 0, storage.height > 0 else { return false }
            let steps = 5
            for gy in 0..<steps {
                let y = min(storage.height - 1, (gy * storage.height) / steps + storage.height / (steps * 2))
                for gx in 0..<steps {
                    let x = min(storage.width - 1, (gx * storage.width) / steps + storage.width / (steps * 2))
                    let idx = (y * storage.width + x) * 4
                    if idx + 2 < storage.pixels.count,
                       (storage.pixels[idx] | storage.pixels[idx + 1] | storage.pixels[idx + 2]) != 0 {
                        return true
                    }
                }
            }
            return false
        }
    }

    // MARK: - Raw Encoding (0)

    public func applyRaw(rect: RFBRect, data: Data, pixelFormat: RFBPixelFormat) throws {
        guard !rect.isEmpty else { return }
        let bpp = pixelFormat.bytesPerPixel
        guard bpp == 1 || bpp == 2 || bpp == 4 else {
            throw RFBError.invalidData("Unsupported bitsPerPixel: \(pixelFormat.bitsPerPixel)")
        }
        let expectedBytes = rect.width * rect.height * bpp
        guard data.count >= expectedBytes else {
            throw RFBError.invalidData("Raw rect expected \(expectedBytes) bytes, got \(data.count)")
        }

        let isFastBGRA = (pixelFormat == .bgra32)

        try lock.withLock { storage in
            try validate(rect: rect, in: storage)
            let stride = storage.width * 4

            try data.withUnsafeBytes { (src: UnsafeRawBufferPointer) in
                guard let srcBase = src.baseAddress else { return }
                try storage.pixels.withUnsafeMutableBytes { (dst: UnsafeMutableRawBufferPointer) in
                    guard let dstBase = dst.baseAddress else { return }
                    let dstOrigin = dstBase + rect.y * stride + rect.x * 4

                    if isFastBGRA {
                        // Copy the rect and force alpha (channel 3 in [B, G, R, A]) to 0xFF in one pass.
                        var srcBuffer = vImage_Buffer(
                            data: UnsafeMutableRawPointer(mutating: srcBase),
                            height: vImagePixelCount(rect.height),
                            width: vImagePixelCount(rect.width),
                            rowBytes: rect.width * 4
                        )
                        var dstBuffer = vImage_Buffer(
                            data: dstOrigin,
                            height: vImagePixelCount(rect.height),
                            width: vImagePixelCount(rect.width),
                            rowBytes: stride
                        )
                        let error = vImageOverwriteChannelsWithScalar_ARGB8888(
                            0xFF, &srcBuffer, &dstBuffer, 0x1, vImage_Flags(kvImageDoNotTile)
                        )
                        guard error == kvImageNoError else {
                            throw RFBError.invalidData("vImage raw copy failed: \(error)")
                        }
                        return
                    }

                    let srcBytes = src.bindMemory(to: UInt8.self)
                    let bigEndian = pixelFormat.isBigEndian
                    var srcIndex = 0
                    for row in 0..<rect.height {
                        var d = (rect.y + row) * stride + rect.x * 4
                        for _ in 0..<rect.width {
                            let rawValue = Self.readPixelValue(bytes: srcBytes, offset: srcIndex, bpp: bpp, bigEndian: bigEndian)
                            srcIndex += bpp
                            let (b, g, r, a) = pixelFormat.toBGRA8(rawValue)
                            dst[d] = b
                            dst[d + 1] = g
                            dst[d + 2] = r
                            dst[d + 3] = a
                            d += 4
                        }
                    }
                }
            }
        }
    }

    // MARK: - CopyRect Encoding (1)

    public func applyCopyRect(destRect: RFBRect, srcX: Int, srcY: Int) throws {
        guard !destRect.isEmpty else { return }
        let srcRect = RFBRect(x: srcX, y: srcY, width: destRect.width, height: destRect.height)

        try lock.withLock { storage in
            try validate(rect: srcRect, in: storage)
            try validate(rect: destRect, in: storage)

            let stride = storage.width * 4
            let rowByteCount = destRect.width * 4
            storage.pixels.withUnsafeMutableBytes { buf in
                guard let base = buf.baseAddress else { return }
                // memmove handles overlap within a row; walking rows bottom-up when the destination
                // lies below the source keeps vertically overlapping rows from being overwritten
                // before they are read.
                let bottomUp = destRect.y > srcY
                for step in 0..<destRect.height {
                    let row = bottomUp ? destRect.height - 1 - step : step
                    let srcOffset = (srcY + row) * stride + srcX * 4
                    let dstOffset = (destRect.y + row) * stride + destRect.x * 4
                    memmove(base + dstOffset, base + srcOffset, rowByteCount)
                }
            }
        }
    }

    // MARK: - ZRLE Encoding (16, RFC 6143 §7.7.6)

    public func applyZRLE(rect: RFBRect, uncompressedData: Data, pixelFormat: RFBPixelFormat) throws {
        guard !rect.isEmpty else { return }
        let cpixelMode = pixelFormat.cpixelMode
        let cpixelSize = cpixelMode.byteCount
        let bigEndian = pixelFormat.isBigEndian
        // `[B, G, R]` little-endian 3-byte CPIXELs of `.bgra32` map straight onto BGRA8 bytes.
        let isFastBGR24 = (pixelFormat == .bgra32) && cpixelMode == .threeByteLeastSignificant

        try lock.withLock { storage in
            try validate(rect: rect, in: storage)
            let stride = storage.width

            try uncompressedData.withUnsafeBytes { (rawSrc: UnsafeRawBufferPointer) in
                let bytes = rawSrc.bindMemory(to: UInt8.self)
                let byteCount = bytes.count
                var cursor = 0

                func readByte() throws -> UInt8 {
                    guard cursor < byteCount else {
                        throw RFBError.invalidData("ZRLE stream truncated at byte \(cursor)")
                    }
                    let b = bytes[cursor]
                    cursor += 1
                    return b
                }

                func readCPixel() throws -> UInt32 {
                    guard cursor + cpixelSize <= byteCount else {
                        throw RFBError.invalidData("ZRLE stream truncated reading CPIXEL at byte \(cursor)")
                    }
                    defer { cursor += cpixelSize }
                    if isFastBGR24 {
                        return UInt32(bytes[cursor])
                            | (UInt32(bytes[cursor + 1]) << 8)
                            | (UInt32(bytes[cursor + 2]) << 16)
                            | 0xFF00_0000
                    }
                    let rawValue: UInt32
                    switch cpixelMode {
                    case .threeByteLeastSignificant:
                        if bigEndian {
                            rawValue = (UInt32(bytes[cursor]) << 16)
                                | (UInt32(bytes[cursor + 1]) << 8)
                                | UInt32(bytes[cursor + 2])
                        } else {
                            rawValue = UInt32(bytes[cursor])
                                | (UInt32(bytes[cursor + 1]) << 8)
                                | (UInt32(bytes[cursor + 2]) << 16)
                        }
                    case .threeByteMostSignificant:
                        if bigEndian {
                            rawValue = (UInt32(bytes[cursor]) << 24)
                                | (UInt32(bytes[cursor + 1]) << 16)
                                | (UInt32(bytes[cursor + 2]) << 8)
                        } else {
                            rawValue = (UInt32(bytes[cursor]) << 8)
                                | (UInt32(bytes[cursor + 1]) << 16)
                                | (UInt32(bytes[cursor + 2]) << 24)
                        }
                    case .fullPixel(let bpp):
                        rawValue = Self.readPixelValue(bytes: bytes, offset: cursor, bpp: bpp, bigEndian: bigEndian)
                    }
                    return Self.pack(pixelFormat.toBGRA8(rawValue))
                }

                func readRunLength() throws -> Int {
                    var length = 1
                    while true {
                        let b = try readByte()
                        length += Int(b)
                        if b != 255 {
                            break
                        }
                    }
                    return length
                }

                try storage.pixels.withUnsafeMutableBufferPointer { byteBuffer in
                  try byteBuffer.withMemoryRebound(to: UInt32.self) { pixelBuffer in
                    guard let pixels = pixelBuffer.baseAddress else { return }

                    var palette = [UInt32](repeating: 0, count: 128)

                    var tileY = rect.y
                    while tileY < rect.y + rect.height {
                        let tileH = min(64, rect.y + rect.height - tileY)
                        var tileX = rect.x
                        while tileX < rect.x + rect.width {
                            let tileW = min(64, rect.x + rect.width - tileX)
                            let tilePixelCount = tileW * tileH
                            let tileOrigin = pixels + tileY * stride + tileX
                            let subencoding = try readByte()

                            // Writes `count` copies of `px` starting at tile-linear index `start`.
                            func fillRun(start: Int, count: Int, _ px: UInt32) {
                                var index = start
                                var remaining = count
                                while remaining > 0 {
                                    let ty = index / tileW
                                    let tx = index - ty * tileW
                                    let n = min(remaining, tileW - tx)
                                    (tileOrigin + ty * stride + tx).update(repeating: px, count: n)
                                    index += n
                                    remaining -= n
                                }
                            }

                            switch subencoding {
                            case 0:
                                // Raw tile
                                if isFastBGR24 {
                                    guard cursor + tilePixelCount * 3 <= byteCount else {
                                        throw RFBError.invalidData("ZRLE stream truncated reading CPIXEL at byte \(cursor)")
                                    }
                                    for ty in 0..<tileH {
                                        let row = tileOrigin + ty * stride
                                        for tx in 0..<tileW {
                                            row[tx] = UInt32(bytes[cursor])
                                                | (UInt32(bytes[cursor + 1]) << 8)
                                                | (UInt32(bytes[cursor + 2]) << 16)
                                                | 0xFF00_0000
                                            cursor += 3
                                        }
                                    }
                                } else {
                                    for ty in 0..<tileH {
                                        let row = tileOrigin + ty * stride
                                        for tx in 0..<tileW {
                                            row[tx] = try readCPixel()
                                        }
                                    }
                                }

                            case 1:
                                // Solid single-color tile
                                let px = try readCPixel()
                                for ty in 0..<tileH {
                                    (tileOrigin + ty * stride).update(repeating: px, count: tileW)
                                }

                            case 2...16:
                                // Packed palette tile
                                let paletteSize = Int(subencoding)
                                for i in 0..<paletteSize {
                                    palette[i] = try readCPixel()
                                }

                                let bitsPerIndex: Int
                                let mask: UInt8
                                if paletteSize == 2 {
                                    bitsPerIndex = 1
                                    mask = 0x01
                                } else if paletteSize <= 4 {
                                    bitsPerIndex = 2
                                    mask = 0x03
                                } else {
                                    bitsPerIndex = 4
                                    mask = 0x0F
                                }

                                for ty in 0..<tileH {
                                    let row = tileOrigin + ty * stride
                                    var currentByte: UInt8 = 0
                                    var bitsRemaining = 0
                                    for tx in 0..<tileW {
                                        if bitsRemaining == 0 {
                                            currentByte = try readByte()
                                            bitsRemaining = 8
                                        }
                                        bitsRemaining -= bitsPerIndex
                                        let idx = Int((currentByte >> bitsRemaining) & mask)
                                        guard idx < paletteSize else {
                                            throw RFBError.invalidData("ZRLE packed palette index \(idx) out of bounds (\(paletteSize))")
                                        }
                                        row[tx] = palette[idx]
                                    }
                                }

                            case 128:
                                // Plain RLE tile
                                var written = 0
                                while written < tilePixelCount {
                                    let px = try readCPixel()
                                    let runLength = try readRunLength()
                                    guard written + runLength <= tilePixelCount else {
                                        throw RFBError.invalidData("ZRLE plain RLE overflow: \(written + runLength) > \(tilePixelCount)")
                                    }
                                    fillRun(start: written, count: runLength, px)
                                    written += runLength
                                }

                            case 130...255:
                                // Palette RLE tile
                                let paletteSize = Int(subencoding) - 128
                                for i in 0..<paletteSize {
                                    palette[i] = try readCPixel()
                                }

                                var written = 0
                                while written < tilePixelCount {
                                    let indexByte = try readByte()
                                    let isRun = (indexByte & 0x80) != 0
                                    let paletteIdx = Int(indexByte & 0x7F)
                                    guard paletteIdx < paletteSize else {
                                        throw RFBError.invalidData("ZRLE palette RLE index \(paletteIdx) out of bounds (\(paletteSize))")
                                    }
                                    let px = palette[paletteIdx]
                                    let runLength = isRun ? try readRunLength() : 1
                                    guard written + runLength <= tilePixelCount else {
                                        throw RFBError.invalidData("ZRLE palette RLE overflow: \(written + runLength) > \(tilePixelCount)")
                                    }
                                    fillRun(start: written, count: runLength, px)
                                    written += runLength
                                }

                            default:
                                throw RFBError.invalidData("Invalid ZRLE tile subencoding: \(subencoding)")
                            }

                            tileX += 64
                        }
                        tileY += 64
                    }
                  }
                }
            }
        }
    }

    // MARK: - Helpers

    private func validate(rect: RFBRect, in storage: Storage) throws {
        guard rect.x >= 0, rect.y >= 0,
              rect.x + rect.width <= storage.width,
              rect.y + rect.height <= storage.height else {
            throw RFBError.invalidData(
                "Rect (\(rect.x),\(rect.y) \(rect.width)x\(rect.height)) exceeds framebuffer \(storage.width)x\(storage.height)"
            )
        }
    }

    /// Packs BGRA8 components into the in-memory `[B, G, R, A]` order as a native little-endian `UInt32`.
    @inline(__always)
    private static func pack(_ px: (b: UInt8, g: UInt8, r: UInt8, a: UInt8)) -> UInt32 {
        UInt32(px.b) | (UInt32(px.g) << 8) | (UInt32(px.r) << 16) | (UInt32(px.a) << 24)
    }

    @inline(__always)
    private static func readPixelValue(bytes: UnsafeBufferPointer<UInt8>, offset: Int, bpp: Int, bigEndian: Bool) -> UInt32 {
        switch bpp {
        case 1:
            return UInt32(bytes[offset])
        case 2:
            if bigEndian {
                return (UInt32(bytes[offset]) << 8) | UInt32(bytes[offset + 1])
            } else {
                return UInt32(bytes[offset]) | (UInt32(bytes[offset + 1]) << 8)
            }
        case 4:
            if bigEndian {
                return (UInt32(bytes[offset]) << 24)
                    | (UInt32(bytes[offset + 1]) << 16)
                    | (UInt32(bytes[offset + 2]) << 8)
                    | UInt32(bytes[offset + 3])
            } else {
                return UInt32(bytes[offset])
                    | (UInt32(bytes[offset + 1]) << 8)
                    | (UInt32(bytes[offset + 2]) << 16)
                    | (UInt32(bytes[offset + 3]) << 24)
            }
        default:
            return 0
        }
    }
}
