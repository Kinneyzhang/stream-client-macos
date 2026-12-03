import AppKit
import CoreVideo
import Metal
import QuartzCore

@MainActor
private final class DisplayLinkProxy: NSObject {
    weak var owner: MetalVideoView?

    @objc func tick(_ link: CADisplayLink) {
        guard let owner else {
            link.invalidate()
            return
        }
        owner.displayLinkTick(link)
    }
}

/// Metal-backed NSView that renders zero-copy VideoToolbox CVPixelBuffers
/// (8-bit NV12 BT.709 limited SDR and 10-bit P010 BT.2020/PQ limited HDR10 with macOS EDR)
/// plus the separate protocol cursor bitmap (0x0334 premultiplied BGRA) with 120 ms local prediction.
/// Rendering is coalesced onto a display-synced CADisplayLink so high-frequency pointer moves
/// and incoming frames trigger at most one CAMetalLayer drawable acquire per VSync.
@MainActor
public final class MetalVideoView: NSView {
    private static let shaderSource = """
    #include <metal_stdlib>
    using namespace metal;

    struct VertexOut {
        float4 position [[position]];
        float2 texCoord;
    };

    struct ViewportUniforms {
        float2 scale;
        float2 offset;
    };

    struct CursorUniforms {
        float4 rectNDC; // (minX, minY, width, height) in NDC [-1, 1]
    };

    vertex VertexOut videoVertex(uint vid [[vertex_id]], constant ViewportUniforms &u [[buffer(0)]]) {
        const float2 pos[4] = {
            float2(-1.0, -1.0),
            float2( 1.0, -1.0),
            float2(-1.0,  1.0),
            float2( 1.0,  1.0)
        };
        const float2 uv[4] = {
            float2(0.0, 1.0),
            float2(1.0, 1.0),
            float2(0.0, 0.0),
            float2(1.0, 0.0)
        };
        VertexOut out;
        out.position = float4(pos[vid] * u.scale + u.offset, 0.0, 1.0);
        out.texCoord = uv[vid];
        return out;
    }

    // BT.709 limited-range NV12 -> sRGB RGB
    fragment float4 videoFragmentSDR(
        VertexOut in [[stage_in]],
        texture2d<float> lumaTex [[texture(0)]],
        texture2d<float> chromaTex [[texture(1)]]
    ) {
        constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);
        float y = (lumaTex.sample(s, in.texCoord).r - (16.0 / 255.0)) * (255.0 / 219.0);
        float2 cbcr = chromaTex.sample(s, in.texCoord).rg - float2(128.0 / 255.0);
        float cb = cbcr.x * (255.0 / 224.0);
        float cr = cbcr.y * (255.0 / 224.0);

        float r = y + 1.5748 * cr;
        float g = y - 0.187324 * cb - 0.468124 * cr;
        float b = y + 1.8556 * cb;
        return float4(saturate(float3(r, g, b)), 1.0);
    }

    // BT.2020 limited-range 10-bit P010 -> BT.2020 PQ RGB (rendered into itur_2100_PQ EDR layer)
    fragment float4 videoFragmentHDR10(
        VertexOut in [[stage_in]],
        texture2d<float> lumaTex [[texture(0)]],
        texture2d<float> chromaTex [[texture(1)]]
    ) {
        constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);
        // P010 stores 10-bit sample in upper bits of 16-bit unorm (64/1023..940/1023 limited range).
        float y = (lumaTex.sample(s, in.texCoord).r - (64.0 / 1023.0)) * (1023.0 / 876.0);
        float2 cbcr = chromaTex.sample(s, in.texCoord).rg - float2(512.0 / 1023.0);
        float cb = cbcr.x * (1023.0 / 896.0);
        float cr = cbcr.y * (1023.0 / 896.0);

        // ITU-R BT.2020 NCL YCbCr -> R'G'B' (PQ encoded)
        float r = y + 1.4746 * cr;
        float g = y - 0.164553 * cb - 0.571353 * cr;
        float b = y + 1.8814 * cb;
        return float4(saturate(float3(r, g, b)), 1.0);
    }

    vertex VertexOut cursorVertex(uint vid [[vertex_id]], constant CursorUniforms &c [[buffer(0)]]) {
        const float2 unit[4] = {
            float2(0.0, 1.0),
            float2(1.0, 1.0),
            float2(0.0, 0.0),
            float2(1.0, 0.0)
        };
        float2 p = float2(
            c.rectNDC.x + unit[vid].x * c.rectNDC.z,
            c.rectNDC.y - unit[vid].y * c.rectNDC.w
        );
        VertexOut out;
        out.position = float4(p, 0.0, 1.0);
        out.texCoord = unit[vid];
        return out;
    }

    // Premultiplied BGRA cursor texture (alpha blended over video)
    fragment float4 cursorFragment(
        VertexOut in [[stage_in]],
        texture2d<float> cursorTex [[texture(0)]]
    ) {
        constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);
        return cursorTex.sample(s, in.texCoord);
    }
    """

    private struct ViewportUniforms {
        var scale: SIMD2<Float>
        var offset: SIMD2<Float>
    }

    private struct CursorUniforms {
        var rectNDC: SIMD4<Float>
    }

    private let metalLayer = CAMetalLayer()
    private var device: MTLDevice?
    private var commandQueue: MTLCommandQueue?
    private var textureCache: CVMetalTextureCache?
    private var sdrPipeline: MTLRenderPipelineState?
    private var hdrPipeline: MTLRenderPipelineState?
    private var cursorPipelineSDR: MTLRenderPipelineState?
    private var cursorPipelineHDR: MTLRenderPipelineState?

    private var lastFrame: DecodedFrameOutput?
    private var videoWidth: Int = 1920
    private var videoHeight: Int = 1080
    private var currentIsHDR10: Bool = false

    // Separate hardware cursor state + 120 ms local prediction
    private var cursorTexture: MTLTexture?
    private var cursorSourceWidth: Double = 1920
    private var cursorSourceHeight: Double = 1080
    private var cursorHostX: Double = 0
    private var cursorHostY: Double = 0
    private var cursorLogicalWidth: Double = 0
    private var cursorLogicalHeight: Double = 0
    private var cursorHotX: Double = 0
    private var cursorHotY: Double = 0
    private var cursorVisible: Bool = false

    private var predictedNormX: Double = 0
    private var predictedNormY: Double = 0
    private var predictedTimestamp: CFAbsoluteTime = 0
    private var systemCursorHidden: Bool = false

    public var onInputEvent: ((NSEvent) -> Void)?
    public var onViewSizeChanged: ((CGSize, CGFloat) -> Void)?
    private var trackingArea: NSTrackingArea?

    private var displayLink: CADisplayLink?
    private let displayLinkProxy = DisplayLinkProxy()
    private var needsRender: Bool = false
    private var idleTicks: Int = 0

    public override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer = metalLayer
        setupMetal()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        wantsLayer = true
        layer = metalLayer
        setupMetal()
    }

    public override var acceptsFirstResponder: Bool { true }
    public override var isOpaque: Bool { true }

    private func setupMetal() {
        guard let dev = MTLCreateSystemDefaultDevice(),
              let queue = dev.makeCommandQueue() else {
            return
        }
        self.device = dev
        self.commandQueue = queue
        CVMetalTextureCacheCreate(kCFAllocatorDefault, nil, dev, nil, &textureCache)

        metalLayer.device = dev
        metalLayer.framebufferOnly = true
        metalLayer.maximumDrawableCount = 3
        metalLayer.displaySyncEnabled = true
        metalLayer.presentsWithTransaction = false
        configureLayer(isHDR10: false)

        guard let library = try? dev.makeLibrary(source: Self.shaderSource, options: nil),
              let vVideo = library.makeFunction(name: "videoVertex"),
              let fSDR = library.makeFunction(name: "videoFragmentSDR"),
              let fHDR = library.makeFunction(name: "videoFragmentHDR10"),
              let vCur = library.makeFunction(name: "cursorVertex"),
              let fCur = library.makeFunction(name: "cursorFragment") else {
            return
        }

        sdrPipeline = makePipeline(device: dev, vertex: vVideo, fragment: fSDR, pixelFormat: .bgra8Unorm, blend: false)
        hdrPipeline = makePipeline(device: dev, vertex: vVideo, fragment: fHDR, pixelFormat: .rgba16Float, blend: false)
        cursorPipelineSDR = makePipeline(device: dev, vertex: vCur, fragment: fCur, pixelFormat: .bgra8Unorm, blend: true)
        cursorPipelineHDR = makePipeline(device: dev, vertex: vCur, fragment: fCur, pixelFormat: .rgba16Float, blend: true)
    }

    private func makePipeline(
        device: MTLDevice,
        vertex: MTLFunction,
        fragment: MTLFunction,
        pixelFormat: MTLPixelFormat,
        blend: Bool
    ) -> MTLRenderPipelineState? {
        let desc = MTLRenderPipelineDescriptor()
        desc.vertexFunction = vertex
        desc.fragmentFunction = fragment
        desc.colorAttachments[0].pixelFormat = pixelFormat
        if blend {
            // Premultiplied BGRA alpha blending: dst = src + dst * (1 - src.a)
            desc.colorAttachments[0].isBlendingEnabled = true
            desc.colorAttachments[0].sourceRGBBlendFactor = .one
            desc.colorAttachments[0].destinationRGBBlendFactor = .oneMinusSourceAlpha
            desc.colorAttachments[0].sourceAlphaBlendFactor = .one
            desc.colorAttachments[0].destinationAlphaBlendFactor = .oneMinusSourceAlpha
        }
        return try? device.makeRenderPipelineState(descriptor: desc)
    }

    private func configureLayer(isHDR10: Bool) {
        currentIsHDR10 = isHDR10
        if isHDR10 {
            metalLayer.pixelFormat = .rgba16Float
            metalLayer.wantsExtendedDynamicRangeContent = true
            metalLayer.colorspace = CGColorSpace(name: CGColorSpace.itur_2100_PQ)
        } else {
            metalLayer.pixelFormat = .bgra8Unorm
            metalLayer.wantsExtendedDynamicRangeContent = false
            metalLayer.colorspace = CGColorSpace(name: CGColorSpace.sRGB)
        }
    }

    public override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        displayLink?.invalidate()
        displayLink = nil
        guard window != nil else { return }
        displayLinkProxy.owner = self
        let link = displayLink(target: displayLinkProxy, selector: #selector(DisplayLinkProxy.tick(_:)))
        link.isPaused = true
        link.add(to: .main, forMode: .common)
        displayLink = link
        if lastFrame != nil {
            scheduleRender()
        }
    }

    private func scheduleRender() {
        needsRender = true
        idleTicks = 0
        if let link = displayLink, link.isPaused {
            link.isPaused = false
        }
    }

    fileprivate func displayLinkTick(_ link: CADisplayLink) {
        if needsRender {
            needsRender = false
            idleTicks = 0
            renderCurrentFrame()
        } else {
            idleTicks += 1
            if idleTicks >= 16 {
                link.isPaused = true
            }
        }
    }

    public override func layout() {
        super.layout()
        updateDrawableSize()
    }

    public override func viewDidChangeBackingProperties() {
        super.viewDidChangeBackingProperties()
        updateDrawableSize()
    }

    private func updateDrawableSize() {
        let scale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0
        metalLayer.contentsScale = scale
        let pixelSize = CGSize(width: max(1, bounds.width * scale), height: max(1, bounds.height * scale))
        if metalLayer.drawableSize != pixelSize {
            metalLayer.drawableSize = pixelSize
            onViewSizeChanged?(bounds.size, scale)
            scheduleRender()
        }
    }

    public override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let trackingArea { removeTrackingArea(trackingArea) }
        let area = NSTrackingArea(
            rect: bounds,
            options: [.activeInKeyWindow, .mouseMoved, .mouseEnteredAndExited, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        trackingArea = area
    }

    /// Queues a newly decoded VideoToolbox frame for presentation on the next display VSync.
    public func presentFrame(_ frame: DecodedFrameOutput) {
        lastFrame = frame
        videoWidth = CVPixelBufferGetWidth(frame.pixelBuffer)
        videoHeight = CVPixelBufferGetHeight(frame.pixelBuffer)
        if frame.isHDR10 != currentIsHDR10 {
            configureLayer(isHDR10: frame.isHDR10)
        }
        scheduleRender()
    }

    /// Updates remote cursor position and optional premultiplied BGRA bitmap from 0x0334.
    public func applyRemoteCursor(_ update: RemoteCursorPayload) {
        cursorSourceWidth = max(1, Double(update.sourceWidth))
        cursorSourceHeight = max(1, Double(update.sourceHeight))
        cursorHostX = Double(update.x)
        cursorHostY = Double(update.y)

        if update.hasShape, let bgra = update.bgra, update.bitmapWidth > 0, update.bitmapHeight > 0 {
            cursorLogicalWidth = Double(update.logicalWidth)
            cursorLogicalHeight = Double(update.logicalHeight)
            cursorHotX = Double(update.hotX)
            cursorHotY = Double(update.hotY)

            // Hidden cursor convention: 1x1 transparent pixel [0, 0, 0, 0].
            if update.bitmapWidth == 1 && update.bitmapHeight == 1 && bgra.count >= 4 && bgra[3] == 0 {
                cursorVisible = false
                cursorTexture = nil
            } else if let dev = device {
                let desc = MTLTextureDescriptor.texture2DDescriptor(
                    pixelFormat: .bgra8Unorm,
                    width: Int(update.bitmapWidth),
                    height: Int(update.bitmapHeight),
                    mipmapped: false
                )
                desc.usage = .shaderRead
                if let tex = dev.makeTexture(descriptor: desc) {
                    bgra.withUnsafeBytes { raw in
                        if let ptr = raw.baseAddress {
                            tex.replace(
                                region: MTLRegionMake2D(0, 0, Int(update.bitmapWidth), Int(update.bitmapHeight)),
                                mipmapLevel: 0,
                                withBytes: ptr,
                                bytesPerRow: Int(update.bitmapWidth) * 4
                            )
                        }
                    }
                    cursorTexture = tex
                    cursorVisible = true
                }
            }
            updateSystemCursorVisibility()
        }
        scheduleRender()
    }

    /// Records local mouse prediction (valid for 120 ms until host cursor echoes within 1.5 px).
    public func updateLocalCursorPrediction(normX: UInt16, normY: UInt16) {
        predictedNormX = Double(normX) / 65535.0
        predictedNormY = Double(normY) / 65535.0
        predictedTimestamp = CFAbsoluteTimeGetCurrent()
        if cursorVisible {
            scheduleRender()
        }
    }

    public func clearCursor() {
        cursorVisible = false
        cursorTexture = nil
        if systemCursorHidden {
            NSCursor.unhide()
            systemCursorHidden = false
        }
    }

    private func updateSystemCursorVisibility() {
        let shouldHide = cursorVisible && (window?.isKeyWindow ?? false)
        if shouldHide && !systemCursorHidden {
            NSCursor.hide()
            systemCursorHidden = true
        } else if !shouldHide && systemCursorHidden {
            NSCursor.unhide()
            systemCursorHidden = false
        }
    }

    /// Computes letterboxed aspect-fit video rect inside view bounds (AppKit origin = bottom-left).
    public func videoRectInBounds() -> CGRect {
        guard bounds.width > 0, bounds.height > 0, videoWidth > 0, videoHeight > 0 else {
            return bounds
        }
        let viewAspect = bounds.width / bounds.height
        let videoAspect = CGFloat(videoWidth) / CGFloat(videoHeight)
        if videoAspect > viewAspect {
            let h = bounds.width / videoAspect
            return CGRect(x: 0, y: (bounds.height - h) * 0.5, width: bounds.width, height: h)
        } else {
            let w = bounds.height * videoAspect
            return CGRect(x: (bounds.width - w) * 0.5, y: 0, width: w, height: bounds.height)
        }
    }

    /// Converts an AppKit view point (bottom-left origin) into protocol 0..65535 top-left coordinates.
    public func normalizedCoordinates(for viewPoint: NSPoint) -> (UInt16, UInt16) {
        let vr = videoRectInBounds()
        guard vr.width > 0, vr.height > 0 else { return (0, 0) }
        let nx = min(max((viewPoint.x - vr.minX) / vr.width, 0.0), 1.0)
        // Flip Y: AppKit bottom-left -> protocol top-left.
        let ny = min(max((vr.maxY - viewPoint.y) / vr.height, 0.0), 1.0)
        return (
            UInt16((nx * 65535.0).rounded()),
            UInt16((ny * 65535.0).rounded())
        )
    }

    private func renderCurrentFrame() {
        guard let frame = lastFrame,
              let queue = commandQueue,
              let cache = textureCache,
              let drawable = metalLayer.nextDrawable() else {
            return
        }

        let pb = frame.pixelBuffer
        let lumaFmt: MTLPixelFormat = frame.isHDR10 ? .r16Unorm : .r8Unorm
        let chromaFmt: MTLPixelFormat = frame.isHDR10 ? .rg16Unorm : .rg8Unorm

        let yW = CVPixelBufferGetWidthOfPlane(pb, 0)
        let yH = CVPixelBufferGetHeightOfPlane(pb, 0)
        let uvW = CVPixelBufferGetWidthOfPlane(pb, 1)
        let uvH = CVPixelBufferGetHeightOfPlane(pb, 1)

        var yTexRef: CVMetalTexture?
        var uvTexRef: CVMetalTexture?
        guard CVMetalTextureCacheCreateTextureFromImage(kCFAllocatorDefault, cache, pb, nil, lumaFmt, yW, yH, 0, &yTexRef) == kCVReturnSuccess,
              CVMetalTextureCacheCreateTextureFromImage(kCFAllocatorDefault, cache, pb, nil, chromaFmt, uvW, uvH, 1, &uvTexRef) == kCVReturnSuccess,
              let yTexRef, let uvTexRef,
              let yTex = CVMetalTextureGetTexture(yTexRef),
              let uvTex = CVMetalTextureGetTexture(uvTexRef) else {
            return
        }

        let rpd = MTLRenderPassDescriptor()
        rpd.colorAttachments[0].texture = drawable.texture
        rpd.colorAttachments[0].loadAction = .clear
        rpd.colorAttachments[0].storeAction = .store
        rpd.colorAttachments[0].clearColor = MTLClearColor(red: 0, green: 0, blue: 0, alpha: 1)

        guard let cmdBuf = queue.makeCommandBuffer(),
              let enc = cmdBuf.makeRenderCommandEncoder(descriptor: rpd) else {
            return
        }

        let drawableW = Double(drawable.texture.width)
        let drawableH = Double(drawable.texture.height)
        let viewAspect = drawableW / max(1.0, drawableH)
        let vidAspect = Double(yW) / max(1.0, Double(yH))
        let scaleX: Float = vidAspect > viewAspect ? 1.0 : Float(vidAspect / viewAspect)
        let scaleY: Float = vidAspect > viewAspect ? Float(viewAspect / vidAspect) : 1.0

        if let pipe = frame.isHDR10 ? hdrPipeline : sdrPipeline {
            var uniforms = ViewportUniforms(scale: SIMD2<Float>(scaleX, scaleY), offset: .zero)
            enc.setRenderPipelineState(pipe)
            enc.setVertexBytes(&uniforms, length: MemoryLayout<ViewportUniforms>.stride, index: 0)
            enc.setFragmentTexture(yTex, index: 0)
            enc.setFragmentTexture(uvTex, index: 1)
            enc.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        }

        // Composite separate hardware cursor in the same Metal pass.
        if cursorVisible, let curTex = cursorTexture,
           let curPipe = frame.isHDR10 ? cursorPipelineHDR : cursorPipelineSDR {
            let now = CFAbsoluteTimeGetCurrent()
            let hostNormX = cursorHostX / cursorSourceWidth
            let hostNormY = cursorHostY / cursorSourceHeight
            let distPx = hypot((predictedNormX - hostNormX) * cursorSourceWidth, (predictedNormY - hostNormY) * cursorSourceHeight)
            let usePredicted = (now - predictedTimestamp) < 0.120 && distPx > 1.5
            let cx = usePredicted ? (predictedNormX * cursorSourceWidth) : cursorHostX
            let cy = usePredicted ? (predictedNormY * cursorSourceHeight) : cursorHostY

            let leftNorm = (cx - cursorHotX) / cursorSourceWidth
            let topNorm = (cy - cursorHotY) / cursorSourceHeight
            let wNorm = cursorLogicalWidth / cursorSourceWidth
            let hNorm = cursorLogicalHeight / cursorSourceHeight

            let ndcX = Float((-1.0 + 2.0 * leftNorm) * Double(scaleX))
            let ndcTopY = Float((1.0 - 2.0 * topNorm) * Double(scaleY))
            let ndcW = Float(2.0 * wNorm * Double(scaleX))
            let ndcH = Float(2.0 * hNorm * Double(scaleY))

            var curUniforms = CursorUniforms(rectNDC: SIMD4<Float>(ndcX, ndcTopY, ndcW, ndcH))
            enc.setRenderPipelineState(curPipe)
            enc.setVertexBytes(&curUniforms, length: MemoryLayout<CursorUniforms>.stride, index: 0)
            enc.setFragmentTexture(curTex, index: 0)
            enc.drawPrimitives(type: .triangleStrip, vertexStart: 0, vertexCount: 4)
        }

        enc.endEncoding()
        cmdBuf.present(drawable)
        cmdBuf.commit()
        CVMetalTextureCacheFlush(cache, 0)
    }

    // Forward all AppKit input events cleanly to InputController.
    public override func keyDown(with event: NSEvent) { onInputEvent?(event) }
    public override func keyUp(with event: NSEvent) { onInputEvent?(event) }
    public override func flagsChanged(with event: NSEvent) { onInputEvent?(event) }
    public override func mouseMoved(with event: NSEvent) { onInputEvent?(event) }
    public override func mouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        onInputEvent?(event)
    }
    public override func mouseUp(with event: NSEvent) { onInputEvent?(event) }
    public override func mouseDragged(with event: NSEvent) { onInputEvent?(event) }
    public override func rightMouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        onInputEvent?(event)
    }
    public override func rightMouseUp(with event: NSEvent) { onInputEvent?(event) }
    public override func rightMouseDragged(with event: NSEvent) { onInputEvent?(event) }
    public override func otherMouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        onInputEvent?(event)
    }
    public override func otherMouseUp(with event: NSEvent) { onInputEvent?(event) }
    public override func otherMouseDragged(with event: NSEvent) { onInputEvent?(event) }
    public override func scrollWheel(with event: NSEvent) { onInputEvent?(event) }

    public override func mouseEntered(with event: NSEvent) {
        updateSystemCursorVisibility()
    }

    public override func mouseExited(with event: NSEvent) {
        if systemCursorHidden {
            NSCursor.unhide()
            systemCursorHidden = false
        }
    }
}
