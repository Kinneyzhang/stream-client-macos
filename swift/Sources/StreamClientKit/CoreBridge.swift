import CStreamClientCore
import Foundation

public enum CoreBridgeError: LocalizedError, Sendable {
    case message(String)

    public var errorDescription: String? {
        switch self {
        case .message(let m): return m
        }
    }
}

public protocol ClientIdentitySigner: AnyObject, Sendable {
    var spkiDER: Data { get }
    func signLowSDER(_ transcript: Data) throws -> Data
}

private final class SignContextBox: @unchecked Sendable {
    let signer: any ClientIdentitySigner
    init(_ signer: any ClientIdentitySigner) { self.signer = signer }
}

private func cSignTrampoline(
    ctx: UnsafeMutableRawPointer?,
    transcript: UnsafePointer<UInt8>?,
    transcriptLen: Int,
    sigOut: UnsafeMutablePointer<UInt8>?,
    sigCap: Int,
    sigLenOut: UnsafeMutablePointer<Int>?
) -> Bool {
    guard let ctx, let transcript, let sigOut, let sigLenOut else { return false }
    let box = Unmanaged<SignContextBox>.fromOpaque(ctx).takeUnretainedValue()
    let data = Data(bytes: transcript, count: transcriptLen)
    guard let der = try? box.signer.signLowSDER(data), der.count <= sigCap else {
        return false
    }
    der.copyBytes(to: sigOut, count: der.count)
    sigLenOut.pointee = der.count
    return true
}

private func readErrBuf(_ buf: [CChar]) -> String {
    let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
    return String(decoding: bytes, as: UTF8.self)
}

private func fixedCString<T>(_ tuple: T) -> String {
    withUnsafeBytes(of: tuple) { raw in
        let bytes = raw.prefix { $0 != 0 }
        return String(decoding: bytes, as: UTF8.self)
    }
}

public enum CoreBridge {
    public static func sha256(_ data: Data) -> Data {
        var out = [UInt8](repeating: 0, count: 32)
        data.withUnsafeBytes { raw in
            let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            sc_sha256(ptr, raw.count, &out)
        }
        return Data(out)
    }

    public static func normalizeP256DERSignature(_ der: Data) throws -> Data {
        var out = [UInt8](repeating: 0, count: 72)
        var outLen: Int = 0
        let ok = der.withUnsafeBytes { raw in
            guard let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            return sc_normalize_p256_der_signature(ptr, raw.count, &out, out.count, &outLen)
        }
        guard ok, outLen >= 8 else {
            throw CoreBridgeError.message("Failed to normalize ECDSA P-256 signature to low-S DER")
        }
        return Data(out[0..<outLen])
    }

    public static func parsePairingURI(_ uri: String) throws -> ParsedPairingInvitation {
        var info = ScPairingInfo()
        var err = [CChar](repeating: 0, count: 512)
        let ok = uri.withCString { cURI in
            sc_parse_pairing_uri(cURI, &info, &err, err.count)
        }
        guard ok else {
            throw CoreBridgeError.message(readErrBuf(err))
        }
        let hostId = withUnsafeBytes(of: info.host_id) { Data($0) }
        let hostPin = withUnsafeBytes(of: info.host_pin) { Data($0) }
        let hostUUID = fixedCString(info.host_uuid)
        let hint = info.has_host_hint ? fixedCString(info.host_hint) : nil
        return ParsedPairingInvitation(
            hostId: hostId,
            hostUUID: hostUUID,
            hostHint: hint,
            port: info.port,
            hostPin: hostPin
        )
    }

    public static func pair(
        uri: String,
        hostOverride: String?,
        portOverride: UInt16?,
        clientName: String,
        identity: any ClientIdentitySigner
    ) throws -> (principalId: Data, hostId: Data, permissions: UInt64, epoch: UInt64, authGen: UInt64, visibility: UInt8) {
        var result = ScPairingResult()
        var err = [CChar](repeating: 0, count: 512)
        let signBox = SignContextBox(identity)
        let unmanaged = Unmanaged.passRetained(signBox)
        defer { unmanaged.release() }

        let spki = identity.spkiDER
        let ok: Bool = uri.withCString { cURI in
            clientName.withCString { cName in
                spki.withUnsafeBytes { spkiRaw in
                    let spkiPtr = spkiRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    if let hostOverride, !hostOverride.isEmpty {
                        return hostOverride.withCString { cHost in
                            sc_pair(
                                cURI,
                                cHost,
                                portOverride ?? 0,
                                cName,
                                spkiPtr,
                                spkiRaw.count,
                                unmanaged.toOpaque(),
                                cSignTrampoline,
                                &result,
                                &err,
                                err.count
                            )
                        }
                    } else {
                        return sc_pair(
                            cURI,
                            nil,
                            portOverride ?? 0,
                            cName,
                            spkiPtr,
                            spkiRaw.count,
                            unmanaged.toOpaque(),
                            cSignTrampoline,
                            &result,
                            &err,
                            err.count
                        )
                    }
                }
            }
        }
        guard ok else {
            throw CoreBridgeError.message(readErrBuf(err))
        }
        let principalId = withUnsafeBytes(of: result.principal_id) { Data($0) }
        let hostId = withUnsafeBytes(of: result.host_id) { Data($0) }
        return (
            principalId,
            hostId,
            result.permissions,
            result.credential_epoch,
            result.auth_generation,
            result.instance_visibility
        )
    }

    public static func verifyRoute(host: String, port: UInt16, hostPin: Data) throws {
        guard hostPin.count == 32 else {
            throw CoreBridgeError.message("Invalid host pin length")
        }
        var err = [CChar](repeating: 0, count: 512)
        let ok = host.withCString { cHost in
            hostPin.withUnsafeBytes { pinRaw in
                sc_verify_route(
                    cHost,
                    port,
                    pinRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    &err,
                    err.count
                )
            }
        }
        guard ok else {
            throw CoreBridgeError.message(readErrBuf(err))
        }
    }

    public static func clearTicketCache(hostId: Data) {
        guard hostId.count == 16 else { return }
        hostId.withUnsafeBytes { raw in
            sc_clear_ticket_cache(raw.baseAddress?.assumingMemoryBound(to: UInt8.self))
        }
    }
}

public final class StreamClientCallbacks: @unchecked Sendable {
    public var onState: (@Sendable (SessionPhase) -> Void)?
    public var onVideoProfile: (@Sendable (VideoProfileInfo) -> Void)?
    public var onVideoFrame: (@Sendable (_ frameId: UInt32, _ isKey: Bool, _ codec: UInt16, _ isHDR10: Bool, _ width: UInt16, _ height: UInt16, _ annexB: Data) -> Void)?
    public var onAudioPCM: (@Sendable (_ sampleIndex: UInt64, _ pcm: UnsafeBufferPointer<Int16>, _ decoderReset: Bool) -> Void)?
    public var onCursor: (@Sendable (RemoteCursorPayload) -> Void)?
    public var onRouteReady: (@Sendable (_ routeIndex: Int32, _ host: String, _ port: UInt16) -> Void)?

    public init() {}
}

public final class StreamClientHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var raw: OpaquePointer?
    private let callbacksBox: StreamClientCallbacks
    private var unmanagedSelf: Unmanaged<StreamClientCallbacks>?

    public init(callbacks: StreamClientCallbacks) {
        self.callbacksBox = callbacks
        let u = Unmanaged.passRetained(callbacks)
        self.unmanagedSelf = u

        let cbs = ScEventCallbacks(
            on_state: { ctx, state, code, detail in
                guard let ctx else { return }
                let box = Unmanaged<StreamClientCallbacks>.fromOpaque(ctx).takeUnretainedValue()
                let detailStr = detail.map { String(cString: $0) } ?? ""
                let phase: SessionPhase
                switch state {
                case 0: phase = .disconnected
                case 1: phase = .connecting
                case 2: phase = .admitted
                case 3: phase = .streaming
                case 4: phase = .switching
                default: phase = .error(detailStr.isEmpty ? "Error code \(code)" : detailStr)
                }
                box.onState?(phase)
            },
            on_video_profile: { ctx, profilePtr in
                guard let ctx, let p = profilePtr?.pointee else { return }
                let box = Unmanaged<StreamClientCallbacks>.fromOpaque(ctx).takeUnretainedValue()
                let info = VideoProfileInfo(
                    codec: p.codec,
                    profileIDC: p.profile_idc,
                    bitDepth: p.bit_depth,
                    chroma: p.chroma,
                    dynamicRange: p.dynamic_range,
                    width: p.width,
                    height: p.height,
                    fpsNum: p.fps_num,
                    fpsDen: p.fps_den,
                    bitrateKbps: p.bitrate_kbps,
                    initialFecPct: p.initial_fec_pct,
                    maxFecPct: p.max_fec_pct,
                    generation: p.generation,
                    wireId: p.wire_id
                )
                box.onVideoProfile?(info)
            },
            on_video_frame: { ctx, framePtr in
                guard let ctx, let f = framePtr?.pointee, let dataPtr = f.data, f.len > 0 else { return }
                let box = Unmanaged<StreamClientCallbacks>.fromOpaque(ctx).takeUnretainedValue()
                let copy = Data(bytes: dataPtr, count: f.len)
                box.onVideoFrame?(f.frame_id, f.is_key, f.codec, f.dynamic_range == 1, f.width, f.height, copy)
            },
            on_audio_pcm: { ctx, blockPtr in
                guard let ctx, let b = blockPtr?.pointee, let pcm = b.pcm, b.frame_count > 0 else { return }
                let box = Unmanaged<StreamClientCallbacks>.fromOpaque(ctx).takeUnretainedValue()
                let buf = UnsafeBufferPointer(start: pcm, count: b.frame_count * 2)
                box.onAudioPCM?(b.sample_index, buf, b.decoder_reset)
            },
            on_cursor: { ctx, curPtr in
                guard let ctx, let c = curPtr?.pointee else { return }
                let box = Unmanaged<StreamClientCallbacks>.fromOpaque(ctx).takeUnretainedValue()
                let bgra: Data? = (c.has_shape && c.bgra != nil && c.bgra_len > 0)
                    ? Data(bytes: c.bgra!, count: c.bgra_len)
                    : nil
                let payload = RemoteCursorPayload(
                    wireId: c.wire_id,
                    sourceWidth: c.source_width,
                    sourceHeight: c.source_height,
                    x: c.x,
                    y: c.y,
                    hasShape: c.has_shape,
                    logicalWidth: c.width,
                    logicalHeight: c.height,
                    hotX: c.hot_x,
                    hotY: c.hot_y,
                    bitmapWidth: c.bitmap_width,
                    bitmapHeight: c.bitmap_height,
                    bgra: bgra
                )
                box.onCursor?(payload)
            },
            on_route_ready: { ctx, idx, hostPtr, port in
                guard let ctx, let hostPtr else { return }
                let box = Unmanaged<StreamClientCallbacks>.fromOpaque(ctx).takeUnretainedValue()
                box.onRouteReady?(idx, String(cString: hostPtr), port)
            }
        )
        self.raw = sc_client_new(cbs, u.toOpaque())
    }

    deinit {
        closeAndFree()
    }

    public func closeAndFree() {
        lock.lock()
        let ptr = raw
        raw = nil
        let u = unmanagedSelf
        unmanagedSelf = nil
        lock.unlock()

        if let ptr {
            sc_client_free(ptr)
        }
        u?.release()
    }

    private func withRaw<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        lock.lock()
        let ptr = raw
        lock.unlock()
        guard let ptr else {
            throw CoreBridgeError.message("Stream client has been closed")
        }
        return try body(ptr)
    }

    public func connect(
        host: PairedHost,
        routes: [HostRoute],
        identity: any ClientIdentitySigner,
        settings: StreamSettings
    ) throws {
        guard !routes.isEmpty else {
            throw CoreBridgeError.message("No enabled routes configured")
        }
        let hostId = host.hostIdBytes
        let hostPin = host.hostPinBytes
        let principalId = host.principalIdBytes
        let spki = identity.spkiDER
        guard hostId.count == 16, hostPin.count == 32, principalId.count == 16 else {
            throw CoreBridgeError.message("Corrupted host binding identifiers")
        }

        let signBox = SignContextBox(identity)
        let signUnmanaged = Unmanaged.passRetained(signBox)
        defer { signUnmanaged.release() }

        let cHostStrings = routes.map { strdup($0.host) }
        defer { cHostStrings.forEach { free($0) } }
        let cRoutes: [ScRoute] = zip(cHostStrings, routes).map { ptr, route in
            ScRoute(host: UnsafePointer(ptr), port: route.port)
        }

        var err = [CChar](repeating: 0, count: 512)
        let ok = try withRaw { ptr in
            cRoutes.withUnsafeBufferPointer { routeBuf in
                hostId.withUnsafeBytes { hidRaw in
                    hostPin.withUnsafeBytes { pinRaw in
                        principalId.withUnsafeBytes { pidRaw in
                            spki.withUnsafeBytes { spkiRaw in
                                "StreamClient-macOS/0.1.0".withCString { cVer in
                                    sc_client_connect(
                                        ptr,
                                        routeBuf.baseAddress,
                                        routeBuf.count,
                                        hidRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                        pinRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                        pidRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                        host.credentialEpoch,
                                        host.authGeneration,
                                        spkiRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                        spkiRaw.count,
                                        settings.enable0RTT,
                                        settings.enableAudio,
                                        settings.enableMicrophone && host.canSendInput,
                                        host.canSendInput,
                                        cVer,
                                        signUnmanaged.toOpaque(),
                                        cSignTrampoline,
                                        &err,
                                        err.count
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        guard ok else {
            throw CoreBridgeError.message(readErrBuf(err))
        }
    }

    public func fetchHostInfo() throws -> HostInfoSnapshot {
        var info = ScHostInfo()
        var err = [CChar](repeating: 0, count: 512)
        let ok = try withRaw { ptr in
            sc_client_fetch_host_info(ptr, &info, &err, err.count)
        }
        guard ok else { throw CoreBridgeError.message(readErrBuf(err)) }
        return HostInfoSnapshot(
            hostId: withUnsafeBytes(of: info.host_id) { Data($0) },
            name: fixedCString(info.name),
            version: fixedCString(info.version),
            port: info.port,
            negotiatedCaps: info.negotiated_caps,
            maxSessions: info.max_sessions,
            availableSessions: info.available_sessions,
            permissions: info.permissions,
            authGeneration: info.auth_generation,
            visibility: info.visibility
        )
    }

    public func fetchDisplays() throws -> DisplayCatalog {
        var revision: UInt64 = 0
        var selectedExt: UInt64 = 0
        var count: Int = 0
        var rawDisplays = [ScDisplayInfo](repeating: ScDisplayInfo(), count: 32)
        var err = [CChar](repeating: 0, count: 512)
        let ok = try withRaw { ptr in
            rawDisplays.withUnsafeMutableBufferPointer { buf in
                sc_client_fetch_displays(
                    ptr,
                    &revision,
                    &selectedExt,
                    buf.baseAddress,
                    buf.count,
                    &count,
                    &err,
                    err.count
                )
            }
        }
        guard ok else { throw CoreBridgeError.message(readErrBuf(err)) }
        let displays = rawDisplays.prefix(count).map { d -> DisplayTarget in
            let idData = withUnsafeBytes(of: d.display_id) { Data($0) }
            return DisplayTarget(
                displayId: idData,
                displayIdHex: idData.hexString,
                name: fixedCString(d.name),
                width: d.width,
                height: d.height,
                refreshNum: d.refresh_num,
                refreshDen: d.refresh_den,
                originX: d.origin_x,
                originY: d.origin_y,
                flags: d.flags
            )
        }
        return DisplayCatalog(revision: revision, selectedExtensions: selectedExt, displays: displays)
    }

    public func startStream(
        displayId: Data,
        catalogRevision: UInt64,
        width: UInt16,
        height: UInt16,
        fpsNum: UInt32,
        fpsDen: UInt32,
        bitrateKbps: UInt32,
        preferHEVC: Bool,
        hdr10: Bool
    ) throws -> VideoProfileInfo {
        var cfg = ScVideoConfig(
            width: width,
            height: height,
            fps_num: fpsNum,
            fps_den: fpsDen,
            bitrate_kbps: bitrateKbps,
            prefer_hevc: preferHEVC,
            hdr10: hdr10
        )
        var profile = ScVideoProfile()
        var err = [CChar](repeating: 0, count: 512)
        let ok = try withRaw { ptr in
            displayId.withUnsafeBytes { didRaw in
                sc_client_start_stream(
                    ptr,
                    didRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    catalogRevision,
                    &cfg,
                    &profile,
                    &err,
                    err.count
                )
            }
        }
        guard ok else { throw CoreBridgeError.message(readErrBuf(err)) }
        return Self.mapProfile(profile)
    }

    public func switchDisplay(
        displayId: Data,
        catalogRevision: UInt64,
        width: UInt16,
        height: UInt16,
        fpsNum: UInt32,
        fpsDen: UInt32,
        bitrateKbps: UInt32,
        preferHEVC: Bool,
        hdr10: Bool
    ) throws -> VideoProfileInfo {
        var cfg = ScVideoConfig(
            width: width,
            height: height,
            fps_num: fpsNum,
            fps_den: fpsDen,
            bitrate_kbps: bitrateKbps,
            prefer_hevc: preferHEVC,
            hdr10: hdr10
        )
        var profile = ScVideoProfile()
        var err = [CChar](repeating: 0, count: 512)
        let ok = try withRaw { ptr in
            displayId.withUnsafeBytes { didRaw in
                sc_client_switch_display(
                    ptr,
                    didRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    catalogRevision,
                    &cfg,
                    &profile,
                    &err,
                    err.count
                )
            }
        }
        guard ok else { throw CoreBridgeError.message(readErrBuf(err)) }
        return Self.mapProfile(profile)
    }

    public func stopStream() throws {
        var err = [CChar](repeating: 0, count: 512)
        let ok = try withRaw { ptr in
            sc_client_stop_stream(ptr, &err, err.count)
        }
        guard ok else { throw CoreBridgeError.message(readErrBuf(err)) }
    }

    @discardableResult
    public func requestIDR() -> Bool {
        (try? withRaw { sc_client_request_idr($0) }) ?? false
    }

    @discardableResult
    public func sendKey(usagePage: UInt16 = 0x07, usage: UInt16, pressed: Bool, modifiers: UInt8) -> Bool {
        (try? withRaw { sc_client_send_key($0, usagePage, usage, pressed, modifiers) }) ?? false
    }

    @discardableResult
    public func sendPointerMove(x: UInt16, y: UInt16) -> Bool {
        (try? withRaw { sc_client_send_pointer_move($0, x, y) }) ?? false
    }

    @discardableResult
    public func sendPointerButton(x: UInt16, y: UInt16, button: UInt8, pressed: Bool) -> Bool {
        (try? withRaw { sc_client_send_pointer_button($0, x, y, button, pressed) }) ?? false
    }

    @discardableResult
    public func sendScroll(at: (UInt16, UInt16)?, vertical: Int16, horizontal: Int16) -> Bool {
        (try? withRaw {
            sc_client_send_scroll($0, at != nil, at?.0 ?? 0, at?.1 ?? 0, vertical, horizontal)
        }) ?? false
    }

    @discardableResult
    public func sendMicPCM(_ samples: [Int16]) -> Bool {
        guard samples.count == 960 else { return false }
        return (try? withRaw { ptr in
            samples.withUnsafeBufferPointer { buf in
                sc_client_send_mic_pcm(ptr, buf.baseAddress, buf.count)
            }
        }) ?? false
    }

    @discardableResult
    public func setMicBitrate(_ bitrateBps: Int32) -> Bool {
        (try? withRaw { sc_client_set_mic_bitrate($0, bitrateBps) }) ?? false
    }

    @discardableResult
    public func followRoute() -> Bool {
        (try? withRaw { sc_client_follow_route($0) }) ?? false
    }

    public func getStats() -> StreamStatsSnapshot? {
        var s = ScStats()
        let ok = (try? withRaw { sc_client_get_stats($0, &s) }) ?? false
        guard ok else { return nil }
        return StreamStatsSnapshot(
            rttMs: s.rtt_ms,
            dgramMaxSize: s.dgram_max_size,
            videoFramesReceived: s.video_frames_received,
            videoFecRecovered: s.video_fec_recovered,
            videoIdrRequests: s.video_idr_requests,
            audioBlocksEmitted: s.audio_blocks_emitted,
            audioFecRecovered: s.audio_fec_recovered,
            audioConcealed: s.audio_concealed,
            micPacketsSent: s.mic_packets_sent,
            isResumed0RTT: s.is_resumed_0rtt,
            activeRouteIndex: s.active_route_index,
            negotiatedCaps: s.negotiated_caps,
            selectedExtensions: s.selected_extensions,
            permissions: s.permissions
        )
    }

    public func disconnect() {
        _ = try? withRaw { sc_client_disconnect($0) }
    }

    private static func mapProfile(_ p: ScVideoProfile) -> VideoProfileInfo {
        VideoProfileInfo(
            codec: p.codec,
            profileIDC: p.profile_idc,
            bitDepth: p.bit_depth,
            chroma: p.chroma,
            dynamicRange: p.dynamic_range,
            width: p.width,
            height: p.height,
            fpsNum: p.fps_num,
            fpsDen: p.fps_den,
            bitrateKbps: p.bitrate_kbps,
            initialFecPct: p.initial_fec_pct,
            maxFecPct: p.max_fec_pct,
            generation: p.generation,
            wireId: p.wire_id
        )
    }
}
