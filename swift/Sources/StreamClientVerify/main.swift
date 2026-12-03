import AppKit
import Carbon.HIToolbox
import CoreMedia
import CoreVideo
import Foundation
import StreamClientKit
import VideoToolbox

struct VerifyFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

func check(_ cond: Bool, _ msg: String) throws {
    if !cond { throw VerifyFailure(message: msg) }
}

func checkEqual<T: Equatable>(_ a: T, _ b: T, _ msg: String) throws {
    if a != b { throw VerifyFailure(message: "\(msg): expected \(b), got \(a)") }
}

@MainActor
private final class RecordingSink: InputTransportSink {
    struct KeyEvent: Equatable { let usage: UInt16; let pressed: Bool; let modifiers: UInt8 }
    struct ButtonEvent: Equatable { let x: UInt16; let y: UInt16; let button: UInt8; let pressed: Bool }
    struct ScrollEvent: Equatable { let vertical: Int16; let horizontal: Int16 }

    var keys: [KeyEvent] = []
    var buttons: [ButtonEvent] = []
    var scrolls: [ScrollEvent] = []

    func sendKey(usage: UInt16, pressed: Bool, modifiers: UInt8) {
        keys.append(KeyEvent(usage: usage, pressed: pressed, modifiers: modifiers))
    }
    func sendPointerMove(x: UInt16, y: UInt16) {}
    func sendPointerButton(x: UInt16, y: UInt16, button: UInt8, pressed: Bool) {
        buttons.append(ButtonEvent(x: x, y: y, button: button, pressed: pressed))
    }
    func sendScroll(at: (UInt16, UInt16)?, vertical: Int16, horizontal: Int16) {
        scrolls.append(ScrollEvent(vertical: vertical, horizontal: horizontal))
    }
}

@MainActor
func testInputMappingAndFocusLossRelease() throws {
    let sink = RecordingSink()
    let ctrl = InputController()
    ctrl.sink = sink
    ctrl.preset = .swapCmdCtrl

    ctrl.handleKeyEdge(macKeyCode: UInt16(kVK_Command), pressed: true)
    try checkEqual(sink.keys.last, .init(usage: 0xE0, pressed: true, modifiers: 0x01), "Cmd swapped to LCtrl")

    ctrl.handleKeyEdge(macKeyCode: UInt16(kVK_ANSI_A), pressed: true)
    try checkEqual(sink.keys.last, .init(usage: 0x04, pressed: true, modifiers: 0x01), "A pressed with LCtrl")

    let before = sink.keys.count
    ctrl.handleKeyEdge(macKeyCode: UInt16(kVK_ANSI_A), pressed: true)
    try checkEqual(sink.keys.count, before, "duplicate press suppressed")

    try checkEqual(InputController.mapOtherMouseButton(2), 2, "Middle mouse button")
    try checkEqual(InputController.mapOtherMouseButton(3), 4, "Back mouse button")
    try checkEqual(InputController.mapOtherMouseButton(4), 5, "Forward mouse button")

    ctrl.handleScroll(deltaY: 1.0, deltaX: 0.0, isPrecise: false, isDirectionInverted: false, at: (1000, 2000))
    try checkEqual(sink.scrolls.last, .init(vertical: 120, horizontal: 0), "scroll up = +120")

    ctrl.handleScroll(deltaY: 1.0, deltaX: 0.0, isPrecise: false, isDirectionInverted: true, at: (1000, 2000))
    try checkEqual(sink.scrolls.last, .init(vertical: -120, horizontal: 0), "inverted scroll = -120")

    ctrl.sendButton(3, pressed: true, at: (500, 600))
    ctrl.releaseAllHeldInputs()
    try check(ctrl.heldUsages.isEmpty, "all keys released on focus loss")
    try check(ctrl.heldButtons.isEmpty, "all buttons released on focus loss")
    try checkEqual(ctrl.currentModifiers, 0, "modifiers cleared")
    try checkEqual(sink.buttons.last, .init(x: 500, y: 600, button: 3, pressed: false), "right button released")

    for ev in sink.keys where (0xE0...0xE7).contains(ev.usage) {
        let bit = UInt8(1 << (ev.usage - 0xE0))
        try checkEqual((ev.modifiers & bit) != 0, ev.pressed, "modifier mask matches pressed")
    }
}

func testP256SPKIAndLowSDERSignatures() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("stream-verify-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }

    let identity = try KeychainClientIdentity.loadOrCreate(
        alias: "verify-key",
        useKeychain: false,
        fallbackDirectory: dir
    )
    try checkEqual(identity.spkiDER.count, 91, "SPKI must be 91 bytes")
    let prefix: [UInt8] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ]
    try checkEqual(Array(identity.spkiDER.prefix(27)), prefix, "canonical P-256 SPKI prefix")

    for i in 0..<50 {
        let sig = try identity.signLowSDER(Data("transcript-\(i)".utf8))
        try check((8...72).contains(sig.count), "DER signature length")
        let renorm = try CoreBridge.normalizeP256DERSignature(sig)
        try checkEqual(sig, renorm, "signature must already be low-S canonical DER")
    }

    let reloaded = try KeychainClientIdentity.loadOrCreate(
        alias: "verify-key",
        useKeychain: false,
        fallbackDirectory: dir
    )
    try checkEqual(identity.spkiDER, reloaded.spkiDER, "reloaded key SPKI matches")
}

func testPairingURIBridgeAndHostStore() throws {
    let hostId = Data(repeating: 0x22, count: 16)
    let token = Data(repeating: 0x33, count: 16)
    let secret = Data(repeating: 0x44, count: 32)
    let pin = Data(repeating: 0x55, count: 32)
    var frag = Data([1])
    frag.append(hostId)
    frag.append(token)
    frag.append(secret)
    frag.append(pin)

    let b64u: (Data) -> String = { d in
        d.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
    let uuid = "22222222-2222-2222-2222-222222222222"
    let uri = "sunshine://pair/v1/\(uuid)?port=47990&host=\(b64u(Data("10.0.0.15".utf8)))#\(b64u(frag))"
    let parsed = try CoreBridge.parsePairingURI(uri)
    try checkEqual(parsed.hostUUID, uuid, "UUID")
    try checkEqual(parsed.hostHint, "10.0.0.15", "host hint")
    try checkEqual(parsed.port, 47990, "port")
    try checkEqual(parsed.hostPin, pin, "SPKI pin")

    var rejected = false
    do {
        _ = try CoreBridge.parsePairingURI(uri.replacingOccurrences(of: uuid, with: "11111111-1111-1111-1111-111111111111"))
    } catch {
        rejected = true
    }
    try check(rejected, "tampered host UUID must be rejected")
}

@MainActor
func testHostStoreAndMetalCoords() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("stream-store-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }

    let store = HostStore(baseDirectory: dir, useKeychain: false)
    let r1 = HostRoute(label: "WAN", host: "wan.example.com", port: 47990, priority: 0, readySequence: 1)
    let r2 = HostRoute(label: "LAN", host: "192.168.1.20", port: 47990, priority: 1, readySequence: 5)
    let r3 = HostRoute(label: "Off", host: "10.0.0.2", port: 47990, enabled: false, priority: 0, readySequence: 99)
    let host = PairedHost(
        hostId: Data(repeating: 0xAB, count: 16),
        hostUUID: "abababab-abab-abab-abab-abababababab",
        hostPin: Data(repeating: 0xCD, count: 32),
        principalId: Data(repeating: 0xEF, count: 16),
        keyAlias: "test-alias",
        displayName: "Linux Niri",
        credentialEpoch: 1,
        authGeneration: 1,
        permissions: 0x19,
        instanceVisibility: 1,
        routes: [r1, r2, r3]
    )
    store.upsertHost(host)
    let reloaded = HostStore(baseDirectory: dir, useKeychain: false)
    try checkEqual(reloaded.hosts.count, 1, "reloaded host count")
    try checkEqual(reloaded.hosts[0].orderedEnabledRoutes.map(\.label), ["LAN", "WAN"], "route readySequence priority")

    let view = MetalVideoView(frame: NSRect(x: 0, y: 0, width: 1920, height: 1080))
    let tl = view.normalizedCoordinates(for: NSPoint(x: 0, y: 1080))
    let br = view.normalizedCoordinates(for: NSPoint(x: 1920, y: 0))
    try checkEqual(tl.0, 0, "top-left X")
    try checkEqual(tl.1, 0, "top-left Y")
    try checkEqual(br.0, 65535, "bottom-right X")
    try checkEqual(br.1, 65535, "bottom-right Y")
}

func encodeSingleAnnexBKeyframe(
    width: Int,
    height: Int,
    codecType: CMVideoCodecType,
    isHDR10: Bool
) throws -> Data {
    var session: VTCompressionSession?
    let st = VTCompressionSessionCreate(
        allocator: kCFAllocatorDefault,
        width: Int32(width),
        height: Int32(height),
        codecType: codecType,
        encoderSpecification: nil,
        imageBufferAttributes: nil,
        compressedDataAllocator: nil,
        outputCallback: nil,
        refcon: nil,
        compressionSessionOut: &session
    )
    guard st == noErr, let session else { throw VerifyFailure(message: "VTCompressionSessionCreate: \(st)") }
    defer { VTCompressionSessionInvalidate(session) }

    VTSessionSetProperty(session, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
    VTSessionSetProperty(session, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
    if codecType == kCMVideoCodecType_HEVC && isHDR10 {
        VTSessionSetProperty(session, key: kVTCompressionPropertyKey_ProfileLevel, value: kVTProfileLevel_HEVC_Main10_AutoLevel)
    }
    VTCompressionSessionPrepareToEncodeFrames(session)

    let pixFmt: OSType = isHDR10
        ? kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
        : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
    var pb: CVPixelBuffer?
    guard CVPixelBufferCreate(kCFAllocatorDefault, width, height, pixFmt, nil, &pb) == kCVReturnSuccess, let pb else {
        throw VerifyFailure(message: "CVPixelBufferCreate failed")
    }
    CVPixelBufferLockBaseAddress(pb, [])
    if let base0 = CVPixelBufferGetBaseAddressOfPlane(pb, 0) {
        memset(base0, 0x80, CVPixelBufferGetBytesPerRowOfPlane(pb, 0) * CVPixelBufferGetHeightOfPlane(pb, 0))
    }
    if let base1 = CVPixelBufferGetBaseAddressOfPlane(pb, 1) {
        memset(base1, 0x80, CVPixelBufferGetBytesPerRowOfPlane(pb, 1) * CVPixelBufferGetHeightOfPlane(pb, 1))
    }
    CVPixelBufferUnlockBaseAddress(pb, [])

    final class Box: @unchecked Sendable { var data = Data() }
    let box = Box()

    let encSt = VTCompressionSessionEncodeFrame(
        session,
        imageBuffer: pb,
        presentationTimeStamp: CMTime(value: 0, timescale: 60),
        duration: CMTime(value: 1, timescale: 60),
        frameProperties: [kVTEncodeFrameOptionKey_ForceKeyFrame: true] as CFDictionary,
        infoFlagsOut: nil
    ) { status, _, sampleBuffer in
        guard status == noErr, let sampleBuffer, let formatDesc = CMSampleBufferGetFormatDescription(sampleBuffer) else { return }
        let sc: [UInt8] = [0, 0, 0, 1]
        var out = Data()
        if codecType == kCMVideoCodecType_HEVC {
            for idx in 0..<3 {
                var ptr: UnsafePointer<UInt8>?
                var len = 0
                if CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                    formatDesc, parameterSetIndex: idx,
                    parameterSetPointerOut: &ptr, parameterSetSizeOut: &len,
                    parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil
                ) == noErr, let ptr, len > 0 {
                    out.append(contentsOf: sc)
                    out.append(ptr, count: len)
                }
            }
        } else {
            for idx in 0..<2 {
                var ptr: UnsafePointer<UInt8>?
                var len = 0
                if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                    formatDesc, parameterSetIndex: idx,
                    parameterSetPointerOut: &ptr, parameterSetSizeOut: &len,
                    parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil
                ) == noErr, let ptr, len > 0 {
                    out.append(contentsOf: sc)
                    out.append(ptr, count: len)
                }
            }
        }
        if let dataBuf = CMSampleBufferGetDataBuffer(sampleBuffer) {
            var totalLen = 0
            var dataPtr: UnsafeMutablePointer<CChar>?
            if CMBlockBufferGetDataPointer(dataBuf, atOffset: 0, lengthAtOffsetOut: nil, totalLengthOut: &totalLen, dataPointerOut: &dataPtr) == kCMBlockBufferNoErr,
               let dataPtr {
                let raw = UnsafeRawBufferPointer(start: dataPtr, count: totalLen)
                var offset = 0
                while offset + 4 <= totalLen {
                    let naluLen = Int(UInt32(raw[offset]) << 24 | UInt32(raw[offset + 1]) << 16 | UInt32(raw[offset + 2]) << 8 | UInt32(raw[offset + 3]))
                    offset += 4
                    guard offset + naluLen <= totalLen else { break }
                    out.append(contentsOf: sc)
                    out.append(raw.baseAddress!.advanced(by: offset).assumingMemoryBound(to: UInt8.self), count: naluLen)
                    offset += naluLen
                }
            }
        }
        box.data = out
    }
    guard encSt == noErr else { throw VerifyFailure(message: "VTCompressionSessionEncodeFrame: \(encSt)") }
    VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid)
    return box.data
}

func testVideoToolboxHardwareRoundTrips() throws {
    let cases: [(String, CMVideoCodecType, UInt16, Bool, OSType)] = [
        ("H.264 8-bit SDR (NV12)", kCMVideoCodecType_H264, 1, false, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
        ("HEVC Main 8-bit SDR (NV12)", kCMVideoCodecType_HEVC, 2, false, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
        ("HEVC Main 10 HDR10 (P010)", kCMVideoCodecType_HEVC, 2, true, kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange),
    ]
    for (label, cmCodec, protoCodec, isHDR10, expectedFmt) in cases {
        let annexB = try encodeSingleAnnexBKeyframe(width: 640, height: 360, codecType: cmCodec, isHDR10: isHDR10)
        try check(annexB.count > 32, "\(label): encoded Annex-B non-empty")
        let dec = VideoToolboxDecoder()
        guard let out = dec.decodeAccessUnitSync(frameId: 1, isKeyFrame: true, codec: protoCodec, isHDR10: isHDR10, annexB: annexB) else {
            throw VerifyFailure(message: "\(label): hardware decode returned nil")
        }
        try checkEqual(CVPixelBufferGetWidth(out.pixelBuffer), 640, "\(label): width")
        try checkEqual(CVPixelBufferGetHeight(out.pixelBuffer), 360, "\(label): height")
        try checkEqual(CVPixelBufferGetPixelFormatType(out.pixelBuffer), expectedFmt, "\(label): pixel format")
        print("  [OK] VideoToolbox HW decode: \(label) (\(annexB.count) B Annex-B -> 640x360)")
    }
}

final class LiveStatsBox: @unchecked Sendable {
    private let lock = NSLock()
    var h264Decoded = 0
    var hevcDecoded = 0
    var totalVideoFrames = 0
    var audioBlocks = 0
    var cursorUpdates = 0
    var cursorWithShape = 0
    var lastWidth = 0
    var lastHeight = 0
    let decoder = VideoToolboxDecoder()

    func onVideo(frameId: UInt32, isKey: Bool, codec: UInt16, isHDR10: Bool, annexB: Data) {
        lock.lock()
        totalVideoFrames += 1
        let decoded = decoder.decodeAccessUnitSync(
            frameId: frameId,
            isKeyFrame: isKey,
            codec: codec,
            isHDR10: isHDR10,
            annexB: annexB
        )
        if let out = decoded {
            lastWidth = CVPixelBufferGetWidth(out.pixelBuffer)
            lastHeight = CVPixelBufferGetHeight(out.pixelBuffer)
            if codec == 2 { hevcDecoded += 1 } else { h264Decoded += 1 }
        }
        lock.unlock()
    }

    func onAudio() {
        lock.lock()
        audioBlocks += 1
        lock.unlock()
    }

    func onCursor(_ c: RemoteCursorPayload) {
        lock.lock()
        cursorUpdates += 1
        if c.hasShape { cursorWithShape += 1 }
        lock.unlock()
    }

    func snapshot() -> (Int, Int, Int, Int, Int, Int, Int, Int) {
        lock.lock()
        defer { lock.unlock() }
        return (totalVideoFrames, h264Decoded, hevcDecoded, audioBlocks, cursorUpdates, cursorWithShape, lastWidth, lastHeight)
    }
}

@MainActor
func runLivePairAndVerify(uri: String, lanHost: String?, lanPort: UInt16?) async throws {
    print("1. Parsing pairing URI...")
    let inv = try CoreBridge.parsePairingURI(uri)
    guard let publicHost = inv.hostHint, !publicHost.isEmpty else {
        throw VerifyFailure(message: "Pairing URI missing host hint")
    }
    print("   hostUUID=\(inv.hostUUID) entry=\(publicHost):\(inv.port) pin=\(inv.fingerprintShort)")

    let store = HostStore(useKeychain: false)
    let identity = try store.identityFor(hostId: inv.hostId, hostPin: inv.hostPin)

    print("2. Pairing over QUIC (sunshine-pair/1) -> \(publicHost):\(inv.port)...")
    let paired = try CoreBridge.pair(
        uri: uri,
        hostOverride: nil,
        portOverride: nil,
        clientName: store.settings.clientName,
        identity: identity
    )
    print("   PAIRED! principal=\(paired.principalId.hexString) perms=0x\(String(paired.permissions, radix: 16)) gen=\(paired.authGen)")

    var routes = [
        HostRoute(label: "Public", host: publicHost, port: inv.port, priority: 0, readySequence: 1)
    ]
    if let lanHost, let lanPort {
        routes.append(HostRoute(label: "LAN", host: lanHost, port: lanPort, priority: 1, readySequence: 0))
    }

    var host = PairedHost(
        hostId: inv.hostId,
        hostUUID: inv.hostUUID,
        hostPin: inv.hostPin,
        principalId: paired.principalId,
        keyAlias: identity.alias,
        displayName: "Remote Host",
        credentialEpoch: paired.epoch,
        authGeneration: paired.authGen,
        permissions: paired.permissions,
        instanceVisibility: paired.visibility,
        routes: routes
    )
    // Set sensible defaults for home public upload (~2.6 Mbps); user can adjust for LAN in Settings.
    store.settings.preferredWidth = 1280
    store.settings.preferredHeight = 720
    store.settings.preferredFPS = 30
    store.settings.bitrateKbps = 2200
    store.settings.preferHEVC = true
    store.settings.showStatsOverlay = true
    store.upsertHost(host)
    print("   Saved to \(store.baseDirectory.path)/store.json (\(routes.count) routes)")

    let box = LiveStatsBox()
    let cbs = StreamClientCallbacks()
    cbs.onVideoFrame = { fid, isKey, codec, isHDR10, _, _, annexB in
        box.onVideo(frameId: fid, isKey: isKey, codec: codec, isHDR10: isHDR10, annexB: annexB)
    }
    cbs.onAudioPCM = { _, _, _ in box.onAudio() }
    cbs.onCursor = { c in box.onCursor(c) }

    print("3. Connecting cold 1-RTT QUIC (sunshine-stream/1)...")
    let handle = StreamClientHandle(callbacks: cbs)
    let publicOnly = [routes[0]]
    try handle.connect(host: host, routes: publicOnly, identity: identity, settings: store.settings)

    let info = try handle.fetchHostInfo()
    print("   HOST_INFO: name=\(info.name) ver=\(info.version) caps=0x\(String(info.negotiatedCaps, radix: 16)) avail=\(info.availableSessions)/\(info.maxSessions)")
    store.updateHostInfo(hostUUID: host.hostUUID, info: info)
    host.displayName = info.name

    let catalog = try handle.fetchDisplays()
    print("   DISPLAY_LIST_EXTENDED: rev=\(catalog.revision) ext=0x\(String(catalog.selectedExtensions, radix: 16)) count=\(catalog.displays.count)")
    for d in catalog.displays {
        print("     - \(d.name): \(d.subtitle)")
    }
    guard let firstDisplay = catalog.displays.first else {
        throw VerifyFailure(message: "No displays returned by host")
    }
    store.recordLastDisplay(hostUUID: host.hostUUID, displayIdHex: firstDisplay.displayIdHex)

    print("4. Starting H.264 VA-API stream (1280x720 @ 30fps, 2200kbps)...")
    let p1 = try handle.startStream(
        displayId: firstDisplay.displayId,
        catalogRevision: catalog.revision,
        width: 1280,
        height: 720,
        fpsNum: 30,
        fpsDen: 1,
        bitrateKbps: 2200,
        preferHEVC: false,
        hdr10: false
    )
    print("   Negotiated: \(p1.codecLabel) \(p1.width)x\(p1.height) @ \(p1.fpsNum)/\(p1.fpsDen)fps \(p1.bitrateKbps)kbps FEC=\(p1.initialFecPct)%")
    try await Task.sleep(nanoseconds: 2_800_000_000)

    let s1 = box.snapshot()
    let st1 = handle.getStats()
    print("   After 2.8s H.264: rxFrames=\(s1.0) vtH264=\(s1.1) (\(s1.6)x\(s1.7)) audioBlocks=\(s1.3) cursor=\(s1.4) (shapes=\(s1.5)) rtt=\(String(format: "%.1f", st1?.rttMs ?? 0))ms fecRec=\(st1?.videoFecRecovered ?? 0)")
    try check(s1.1 > 0, "Expected >0 VideoToolbox HW decoded H.264 frames from remote VA-API host")
    try check(s1.3 > 0, "Expected >0 decoded PipeWire Opus audio blocks")

    print("5. Seamless switch to HEVC VA-API (1280x720 @ 30fps, 2200kbps)...")
    let p2 = try handle.switchDisplay(
        displayId: firstDisplay.displayId,
        catalogRevision: catalog.revision,
        width: 1280,
        height: 720,
        fpsNum: 30,
        fpsDen: 1,
        bitrateKbps: 2200,
        preferHEVC: true,
        hdr10: false
    )
    print("   Switched: \(p2.codecLabel) \(p2.width)x\(p2.height) wire=\(p2.wireId)")
    try await Task.sleep(nanoseconds: 2_500_000_000)

    let s2 = box.snapshot()
    let st2 = handle.getStats()
    print("   After 2.5s HEVC: vtHEVC=\(s2.2) (\(s2.6)x\(s2.7)) audioBlocks=\(s2.3) cursor=\(s2.4) rtt=\(String(format: "%.1f", st2?.rttMs ?? 0))ms")
    try check(s2.2 > 0, "Expected >0 VideoToolbox HW decoded HEVC frames from remote VA-API host")

    try handle.stopStream()
    handle.closeAndFree()
    print("   Stopped & disconnected cleanly.")

    print("6. Testing TLS 1.3 0-RTT (HELLO_FIRST) reconnect over \(publicHost):\(inv.port)...")
    let handle2 = StreamClientHandle(callbacks: StreamClientCallbacks())
    try handle2.connect(host: host, routes: publicOnly, identity: identity, settings: store.settings)
    let st3 = handle2.getStats()
    let info2 = try handle2.fetchHostInfo()
    print("   Reconnect OK! 0-RTT=\(st3?.isResumed0RTT ?? false) rtt=\(String(format: "%.1f", st3?.rttMs ?? 0))ms host=\(info2.name)")
    handle2.closeAndFree()
    print("ALL LIVE END-TO-END CHECKS PASSED!")
}

@MainActor
func runLiveStreamVerifyExisting(hostFilter: String? = nil) async throws {
    let store = HostStore(useKeychain: false)
    let matchedHost: PairedHost? = if let hostFilter {
        store.hosts.first { $0.displayName.localizedCaseInsensitiveContains(hostFilter) || $0.hostUUID.localizedCaseInsensitiveContains(hostFilter) }
    } else {
        store.hosts.first
    }
    guard var host = matchedHost else {
        throw VerifyFailure(message: "No matching paired host in \(store.baseDirectory.path)/store.json")
    }
    let identity = try store.identityFor(host: host)
    guard let publicRoute = host.orderedEnabledRoutes.first else {
        throw VerifyFailure(message: "No enabled route on host \(host.displayName)")
    }
    print("Using paired host '\(host.displayName)' (\(host.hostUUID)) via \(publicRoute.host):\(publicRoute.port)")

    let box = LiveStatsBox()
    let cbs = StreamClientCallbacks()
    cbs.onVideoFrame = { fid, isKey, codec, isHDR10, _, _, annexB in
        box.onVideo(frameId: fid, isKey: isKey, codec: codec, isHDR10: isHDR10, annexB: annexB)
    }
    cbs.onAudioPCM = { _, _, _ in box.onAudio() }
    cbs.onCursor = { c in box.onCursor(c) }

    print("1. Connecting cold 1-RTT QUIC (sunshine-stream/1)...")
    let handle = StreamClientHandle(callbacks: cbs)
    let publicOnly = [publicRoute]
    try handle.connect(host: host, routes: publicOnly, identity: identity, settings: store.settings)

    let info = try handle.fetchHostInfo()
    print("   HOST_INFO: name=\(info.name) ver=\(info.version) caps=0x\(String(info.negotiatedCaps, radix: 16)) avail=\(info.availableSessions)/\(info.maxSessions)")
    store.updateHostInfo(hostUUID: host.hostUUID, info: info)
    host.displayName = info.name

    let catalog = try handle.fetchDisplays()
    print("   DISPLAY_LIST_EXTENDED: rev=\(catalog.revision) ext=0x\(String(catalog.selectedExtensions, radix: 16)) count=\(catalog.displays.count)")
    for d in catalog.displays {
        print("     - \(d.name): \(d.subtitle)")
    }
    guard let firstDisplay = catalog.displays.first else {
        throw VerifyFailure(message: "No displays returned by host")
    }
    store.recordLastDisplay(hostUUID: host.hostUUID, displayIdHex: firstDisplay.displayIdHex)

    print("2. Starting HEVC QVBR stream (1920x1080 @ 30fps, 2200kbps — auto XRandR 1080p)...")
    let p1 = try handle.startStream(
        displayId: firstDisplay.displayId,
        catalogRevision: catalog.revision,
        width: 1920,
        height: 1080,
        fpsNum: 30,
        fpsDen: 1,
        bitrateKbps: 2200,
        preferHEVC: true,
        hdr10: false
    )
    print("   Negotiated: \(p1.codecLabel) \(p1.width)x\(p1.height) @ \(p1.fpsNum)/\(p1.fpsDen)fps \(p1.bitrateKbps)kbps FEC=\(p1.initialFecPct)%")
    try await Task.sleep(nanoseconds: 3_000_000_000)

    let s1 = box.snapshot()
    let st1 = handle.getStats()
    let decoded1 = s1.1 + s1.2
    print("   After 3.0s 1080p \(p1.codecLabel): rxFrames=\(s1.0) vtH264=\(s1.1) vtHEVC=\(s1.2) (\(s1.6)x\(s1.7)) audioBlocks=\(s1.3) plc=\(st1?.audioConcealed ?? 0) idrReq=\(st1?.videoIdrRequests ?? 0) fecRec=\(st1?.videoFecRecovered ?? 0) rtt=\(String(format: "%.1f", st1?.rttMs ?? 0))ms")
    try check(decoded1 > 0 && s1.6 == 1920 && s1.7 == 1080, "Expected >0 1920x1080 VideoToolbox HW decoded frames")
    try check(s1.3 > 0, "Expected >0 decoded PipeWire Opus audio blocks")

    print("3. Seamless switch to 1920x1200 @ 60fps (2200kbps)...")
    let p2 = try handle.switchDisplay(
        displayId: firstDisplay.displayId,
        catalogRevision: catalog.revision,
        width: 1920,
        height: 1200,
        fpsNum: 60,
        fpsDen: 1,
        bitrateKbps: 2200,
        preferHEVC: true,
        hdr10: false
    )
    print("   Switched: \(p2.codecLabel) \(p2.width)x\(p2.height) @ \(p2.fpsNum)fps wire=\(p2.wireId)")
    try await Task.sleep(nanoseconds: 3_000_000_000)

    let s2 = box.snapshot()
    let st2 = handle.getStats()
    let decoded2 = s2.1 + s2.2
    print("   After 3.0s 1200p60 \(p2.codecLabel): rxFrames=\(s2.0 - s1.0) vtH264=\(s2.1 - s1.1) vtHEVC=\(s2.2 - s1.2) (\(s2.6)x\(s2.7)) audioBlocks=\(s2.3) plc=\(st2?.audioConcealed ?? 0) idrReq=\(st2?.videoIdrRequests ?? 0) fecRec=\(st2?.videoFecRecovered ?? 0) rtt=\(String(format: "%.1f", st2?.rttMs ?? 0))ms")
    try check(decoded2 > decoded1 && s2.6 == 1920 && s2.7 == 1200, "Expected >0 1920x1200 VideoToolbox HW decoded frames")

    try handle.stopStream()
    handle.closeAndFree()
    print("   Stopped & disconnected cleanly.")

    print("4. Testing TLS 1.3 0-RTT (HELLO_FIRST) reconnect over \(publicRoute.host):\(publicRoute.port)...")
    let handle2 = StreamClientHandle(callbacks: StreamClientCallbacks())
    try handle2.connect(host: host, routes: publicOnly, identity: identity, settings: store.settings)
    let st3 = handle2.getStats()
    let info2 = try handle2.fetchHostInfo()
    print("   Reconnect OK! 0-RTT=\(st3?.isResumed0RTT ?? false) rtt=\(String(format: "%.1f", st3?.rttMs ?? 0))ms host=\(info2.name)")
    try check(st3?.isResumed0RTT == true, "Expected TLS 1.3 0-RTT resumption on reconnect")
    handle2.closeAndFree()
    print("ALL LIVE END-TO-END CHECKS PASSED!")
}

@main
struct VerifyRunner {
    static func main() async {
        let args = CommandLine.arguments
        if args.contains("--live-test") {
            let hostFilter: String? = if let hIdx = args.firstIndex(of: "--host"), hIdx + 1 < args.count {
                args[hIdx + 1]
            } else {
                nil
            }
            do {
                try await runLiveStreamVerifyExisting(hostFilter: hostFilter)
                return
            } catch {
                fputs("LIVE VERIFY FAILED: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }
        if let idx = args.firstIndex(of: "--live-pair"), idx + 1 < args.count {
            let uri = args[idx + 1]
            var lanHost: String?
            var lanPort: UInt16?
            if let lIdx = args.firstIndex(of: "--lan"), lIdx + 1 < args.count {
                let parts = args[lIdx + 1].split(separator: ":")
                if parts.count == 2, let p = UInt16(parts[1]) {
                    lanHost = String(parts[0])
                    lanPort = p
                }
            }
            do {
                try await runLivePairAndVerify(uri: uri, lanHost: lanHost, lanPort: lanPort)
                return
            } catch {
                fputs("LIVE VERIFY FAILED: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }

        let tests: [(String, () async throws -> Void)] = [
            ("InputMappingAndFocusLossRelease", { try await MainActor.run { try testInputMappingAndFocusLossRelease() } }),
            ("P256SPKIAndLowSDERSignatures", { try testP256SPKIAndLowSDERSignatures() }),
            ("PairingURIBridgeAndHostStore", { try testPairingURIBridgeAndHostStore() }),
            ("HostStoreAndMetalCoords", { try await MainActor.run { try testHostStoreAndMetalCoords() } }),
            ("VideoToolboxHardwareRoundTrips", { try testVideoToolboxHardwareRoundTrips() }),
        ]
        var passed = 0
        for (name, fn) in tests {
            do {
                try await fn()
                print("PASS \(name)")
                passed += 1
            } catch {
                fputs("FAIL \(name): \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }
        print("All \(passed)/\(tests.count) Swift & VideoToolbox hardware verification tests passed.")
    }
}
