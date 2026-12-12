import Foundation
import Metal
import MetalKit
import RFBKit
import simd

/// Metal renderer that uploads only dirty RFB rectangles via `MTLTexture.replace(region:...)`
/// and draws the remote framebuffer with aspect-fit, pinch-to-zoom, and pan transforms.
@MainActor
final class VNCMetalRenderer: NSObject, MTKViewDelegate {
    private struct ViewportUniforms {
        var scale: SIMD2<Float>
        var offset: SIMD2<Float>
    }

    private let device: MTLDevice?
    private let commandQueue: MTLCommandQueue?
    private let pipelineState: MTLRenderPipelineState?
    private var texture: MTLTexture?
    private var isDrawing = false
    private var needsRender = true
    private var submitted: MTLCommandBuffer?
    private var pendingRects: [RFBRect] = []
    private var pendingFramebuffer: RFBFramebuffer?

    private(set) var drawCount: Int = 0
    var hasPipeline: Bool { pipelineState != nil }
    var hasTexture: Bool { texture != nil }

    weak var mtkView: MTKView?
    var transform = VNCViewportTransform() {
        didSet {
            if oldValue != transform && !isDrawing {
                requestRender()
            }
        }
    }

    override init() {
        let device = MTLCreateSystemDefaultDevice()
        self.device = device
        self.commandQueue = device?.makeCommandQueue()

        if let device,
           let library = Self.makeShaderLibrary(device: device),
           let vertexFn = library.makeFunction(name: "vncQuadVertex"),
           let fragmentFn = library.makeFunction(name: "vncQuadFragment") {
            let desc = MTLRenderPipelineDescriptor()
            desc.vertexFunction = vertexFn
            desc.fragmentFunction = fragmentFn
            desc.colorAttachments[0].pixelFormat = .bgra8Unorm
            self.pipelineState = try? device.makeRenderPipelineState(descriptor: desc)
        } else {
            self.pipelineState = nil
        }

        super.init()
    }

    private static let fallbackShaderSource = """
    #include <metal_stdlib>
    using namespace metal;
    struct ViewportUniforms { float2 scale; float2 offset; };
    struct VertexOut { float4 position [[position]]; float2 texCoord; };
    vertex VertexOut vncQuadVertex(uint vertexID [[vertex_id]], constant ViewportUniforms &uniforms [[buffer(0)]]) {
        constexpr float2 positions[4] = { float2(-1.0, 1.0), float2(-1.0, -1.0), float2(1.0, 1.0), float2(1.0, -1.0) };
        constexpr float2 texCoords[4] = { float2(0.0, 0.0), float2(0.0, 1.0), float2(1.0, 0.0), float2(1.0, 1.0) };
        VertexOut out;
        out.position = float4(positions[vertexID] * uniforms.scale + uniforms.offset, 0.0, 1.0);
        out.texCoord = texCoords[vertexID];
        return out;
    }
    fragment half4 vncQuadFragment(VertexOut in [[stage_in]], texture2d<half> framebufferTexture [[texture(0)]]) {
        constexpr sampler linearSampler(mag_filter::linear, min_filter::linear, address::clamp_to_edge);
        return framebufferTexture.sample(linearSampler, in.texCoord);
    }
    """

    private static func makeShaderLibrary(device: MTLDevice) -> MTLLibrary? {
        if let mainLibrary = device.makeDefaultLibrary(),
           mainLibrary.makeFunction(name: "vncQuadVertex") != nil,
           mainLibrary.makeFunction(name: "vncQuadFragment") != nil {
            return mainLibrary
        }
        if let bundleLibrary = try? device.makeDefaultLibrary(bundle: Bundle(for: VNCMetalRenderer.self)),
           bundleLibrary.makeFunction(name: "vncQuadVertex") != nil,
           bundleLibrary.makeFunction(name: "vncQuadFragment") != nil {
            return bundleLibrary
        }
        return try? device.makeLibrary(source: fallbackShaderSource, options: nil)
    }

    func attach(to view: MTKView) {
        self.mtkView = view
        view.device = device
        view.colorPixelFormat = .bgra8Unorm
        view.clearColor = MTLClearColor(red: 0.06, green: 0.06, blue: 0.08, alpha: 1.0)
        view.autoResizeDrawable = true
        view.preferredFramesPerSecond = view.window?.windowScene?.screen.maximumFramesPerSecond ?? 60
        view.enableSetNeedsDisplay = false
        view.isPaused = false
        view.framebufferOnly = true
        view.delegate = self
        requestRender()
    }

    // MTKView consumes at most one update per display tick. Idle ticks never
    // acquire a drawable, and multiple packets share a single presentation.
    func requestRender() {
        needsRender = true
    }

    /// Reallocates the backing Metal texture when the remote framebuffer resizes and uploads full contents.
    func handleResize(width: Int, height: Int, framebuffer: RFBFramebuffer) {
        guard width > 0, height > 0 else {
            texture = nil
            transform.framebufferSize = .zero
            requestRender()
            return
        }

        transform.framebufferSize = CGSize(width: width, height: height)
        transform.clamp()

        guard let device else { return }
        if texture == nil || texture?.width != width || texture?.height != height {
            let desc = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .bgra8Unorm,
                width: width,
                height: height,
                mipmapped: false
            )
            desc.usage = [.shaderRead]
            desc.storageMode = .shared
            texture = device.makeTexture(descriptor: desc)
            guard texture != nil else { return }
        }

        pendingRects.removeAll(keepingCapacity: true)
        uploadDirtyRects([RFBRect(x: 0, y: 0, width: width, height: height)], from: framebuffer)
    }

    /// Uploads only the changed rectangles into the existing `MTLTexture` using `replace(region:...)`.
    func uploadDirtyRects(_ rects: [RFBRect], from framebuffer: RFBFramebuffer) {
        guard !rects.isEmpty else { return }

        let (fbWidth, fbHeight) = framebuffer.size
        guard fbWidth > 0, fbHeight > 0 else { return }

        if texture == nil || texture?.width != fbWidth || texture?.height != fbHeight {
            handleResize(width: fbWidth, height: fbHeight, framebuffer: framebuffer)
            return
        }

        pendingFramebuffer = framebuffer
        if pendingRects.count + rects.count > 256 {
            pendingRects = [RFBRect(x: 0, y: 0, width: fbWidth, height: fbHeight)]
        } else {
            pendingRects.append(contentsOf: rects)
        }
        requestRender()
    }

    private func flushPixels() {
        guard let framebuffer = pendingFramebuffer, let texture else { return }
        let rects = pendingRects
        pendingRects = []
        pendingFramebuffer = nil
        framebuffer.withLockedPixels { width, height, baseAddress, bytesPerRow in
            guard let baseAddress, width == texture.width, height == texture.height else { return }

            for rect in rects {
                let x = max(0, min(rect.x, width))
                let y = max(0, min(rect.y, height))
                let maxW = max(0, width - x)
                let maxH = max(0, height - y)
                let w = min(rect.width, maxW)
                let h = min(rect.height, maxH)
                guard w > 0, h > 0 else { continue }

                let offsetBytes = y * bytesPerRow + x * 4
                let region = MTLRegionMake2D(x, y, w, h)
                texture.replace(
                    region: region,
                    mipmapLevel: 0,
                    withBytes: baseAddress.advanced(by: offsetBytes),
                    bytesPerRow: bytesPerRow
                )
            }
        }

    }

    func clearTexture() {
        pendingRects = []
        pendingFramebuffer = nil
        texture = nil
        drawCount = 0
        transform.framebufferSize = .zero
        requestRender()
    }

    // MARK: - MTKViewDelegate

    func mtkView(_ view: MTKView, drawableSizeWillChange size: CGSize) {
        transform.viewSize = view.bounds.size
        transform.clamp()
        requestRender()
    }

    func draw(in view: MTKView) {
        guard needsRender else { return }
        // Never overwrite shared pixels the GPU is still sampling.
        if let submitted, submitted.status != .completed && submitted.status != .error { return }
        submitted = nil
        flushPixels()
        isDrawing = true
        defer { isDrawing = false }

        if transform.viewSize != view.bounds.size {
            transform.viewSize = view.bounds.size
            transform.clamp()
        }

        guard let commandQueue,
              let pipelineState,
              let renderPassDescriptor = view.currentRenderPassDescriptor,
              let drawable = view.currentDrawable,
              let commandBuffer = commandQueue.makeCommandBuffer(),
              let encoder = commandBuffer.makeRenderCommandEncoder(descriptor: renderPassDescriptor) else {
            return
        }

        if let texture {
            let u = transform.metalUniforms()
            var uniforms = ViewportUniforms(scale: u.scale, offset: u.offset)
            encoder.setRenderPipelineState(pipelineState)
            encoder.setVertexBytes(&uniforms, length: MemoryLayout<ViewportUniforms>.stride, index: 0)
            encoder.setFragmentTexture(texture, index: 0)
            encoder.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
            drawCount &+= 1
        }

        encoder.endEncoding()
        commandBuffer.present(drawable)
        submitted = commandBuffer
        needsRender = false
        commandBuffer.commit()
    }
}
