import AppKit
import Combine
import CoreGraphics
import Foundation

/// Coordinates a live streaming session: Rust QUIC core, VideoToolbox hardware decoder,
/// Metal EDR/cursor renderer, CoreAudio output & mic capture, HID input, and NWPathMonitor migration.
@MainActor
public final class StreamSessionController: ObservableObject, InputTransportSink {
    @Published public private(set) var phase: SessionPhase = .disconnected
    @Published public private(set) var activeHost: PairedHost?
    @Published public private(set) var hostInfo: HostInfoSnapshot?
    @Published public private(set) var catalog: DisplayCatalog?
    @Published public private(set) var activeDisplay: DisplayTarget?
    @Published public private(set) var activeProfile: VideoProfileInfo?
    @Published public private(set) var stats = StreamStatsSnapshot()
    @Published public var micEnabled: Bool = false
    @Published public var shortcutCaptureEnabled: Bool = false
    @Published public var statusBanner: String?

    public let hostStore: HostStore
    public let videoView = MetalVideoView(frame: NSRect(x: 0, y: 0, width: 1280, height: 720))
    public let inputController = InputController()

    private let decoder = VideoToolboxDecoder()
    private let audioEngine = StreamAudioEngine()
    private let networkMonitor = NetworkRouteMonitor()
    private var clientHandle: StreamClientHandle?
    private var statsTimer: Timer?
    private var reconnectTask: Task<Void, Never>?
    private var userRequestedStop = false

    public init(hostStore: HostStore) {
        self.hostStore = hostStore
        self.inputController.sink = self
        self.inputController.preset = hostStore.settings.keyMappingPreset

        videoView.onInputEvent = { [weak self] event in
            guard let self else { return }
            let loc = self.videoView.convert(event.locationInWindow, from: nil)
            let norm = self.videoView.normalizedCoordinates(for: loc)
            self.inputController.handleNSEvent(event, normalizedPoint: norm)
        }
        inputController.onPointerPredicted = { [weak self] nx, ny in
            self?.videoView.updateLocalCursorPrediction(normX: nx, normY: ny)
        }
        inputController.onShortcutCaptureToggled = { [weak self] active in
            self?.shortcutCaptureEnabled = active
        }
        inputController.onEscapeHatchTriggered = { [weak self] in
            self?.statusBanner = "Shortcut capture released (Ctrl+Opt+Shift+Esc)"
        }

        decoder.onDecodedFrame = { [weak self] frame in
            DispatchQueue.main.async { [weak self] in
                self?.videoView.presentFrame(frame)
            }
        }
        decoder.onRequestIDR = { [weak self] in
            Task { @MainActor [weak self] in
                self?.clientHandle?.requestIDR()
            }
        }
        audioEngine.onMicFrame20ms = { [weak self] chunk in
            Task { @MainActor [weak self] in
                self?.clientHandle?.sendMicPCM(chunk)
            }
        }
        networkMonitor.onRouteChanged = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, self.hostStore.settings.enableRouteMigration else { return }
                if self.clientHandle?.followRoute() == true {
                    self.statusBanner = "Migrated QUIC path after network change"
                }
            }
        }
    }

    public func connectAndFetchDisplays(host: PairedHost) async throws -> DisplayCatalog {
        disconnect(userInitiated: true)
        userRequestedStop = false
        activeHost = host
        phase = .connecting
        statusBanner = nil

        let settings = hostStore.settings
        let identity = try hostStore.identityFor(host: host)
        let routes = host.orderedEnabledRoutes
        guard !routes.isEmpty else {
            phase = .error("No enabled routes for \(host.displayName)")
            throw CoreBridgeError.message("No enabled routes configured")
        }

        let callbacks = makeCallbacks(hostUUID: host.hostUUID)
        let handle = StreamClientHandle(callbacks: callbacks)
        clientHandle = handle

        let (info, cat) = try await Task.detached(priority: .userInitiated) {
            try handle.connect(host: host, routes: routes, identity: identity, settings: settings)
            let info = try handle.fetchHostInfo()
            let cat = try handle.fetchDisplays()
            return (info, cat)
        }.value

        hostStore.updateHostInfo(hostUUID: host.hostUUID, info: info)
        hostInfo = info
        catalog = cat
        phase = .admitted
        if settings.enableRouteMigration {
            networkMonitor.start()
        }
        startStatsPolling()
        return cat
    }

    public func startStreaming(display: DisplayTarget, window: NSWindow?) async throws {
        guard let handle = clientHandle, let cat = catalog else {
            throw CoreBridgeError.message("Not connected to host")
        }
        let req = buildVideoConfig(for: display, window: window)
        inputController.preset = hostStore.settings.keyMappingPreset

        if hostStore.settings.enableAudio {
            try? audioEngine.startPlayback()
        }

        let profile = try await Task.detached(priority: .userInitiated) {
            try handle.startStream(
                displayId: display.displayId,
                catalogRevision: cat.revision,
                width: req.width,
                height: req.height,
                fpsNum: req.fpsNum,
                fpsDen: req.fpsDen,
                bitrateKbps: req.bitrateKbps,
                preferHEVC: req.preferHEVC,
                hdr10: req.hdr10
            )
        }.value

        activeDisplay = display
        activeProfile = profile
        phase = .streaming
        if let h = activeHost {
            hostStore.recordLastDisplay(hostUUID: h.hostUUID, displayIdHex: display.displayIdHex)
        }

        if hostStore.settings.enableMicrophone && (activeHost?.canSendInput ?? false) {
            setMicrophone(enabled: true)
        }
        if hostStore.settings.enableSystemShortcutCapture {
            _ = inputController.setSystemShortcutCapture(enabled: true, for: window)
        }
    }

    public func switchDisplay(to display: DisplayTarget, window: NSWindow?) async throws {
        guard let handle = clientHandle else {
            throw CoreBridgeError.message("Not connected to host")
        }
        inputController.releaseAllHeldInputs()
        phase = .switching

        let freshCatalog = try await Task.detached(priority: .userInitiated) {
            try handle.fetchDisplays()
        }.value
        catalog = freshCatalog

        let req = buildVideoConfig(for: display, window: window)
        let profile = try await Task.detached(priority: .userInitiated) {
            try handle.switchDisplay(
                displayId: display.displayId,
                catalogRevision: freshCatalog.revision,
                width: req.width,
                height: req.height,
                fpsNum: req.fpsNum,
                fpsDen: req.fpsDen,
                bitrateKbps: req.bitrateKbps,
                preferHEVC: req.preferHEVC,
                hdr10: req.hdr10
            )
        }.value

        decoder.reset()
        audioEngine.resetPlaybackBuffer()
        videoView.clearCursor()
        activeDisplay = display
        activeProfile = profile
        phase = .streaming
        if let h = activeHost {
            hostStore.recordLastDisplay(hostUUID: h.hostUUID, displayIdHex: display.displayIdHex)
        }
    }

    public func setMicrophone(enabled: Bool) {
        if enabled {
            do {
                clientHandle?.setMicBitrate(hostStore.settings.micBitrateBps)
                try audioEngine.startMicrophone()
                micEnabled = true
            } catch {
                micEnabled = false
                statusBanner = "Microphone unavailable: \(error.localizedDescription)"
            }
        } else {
            audioEngine.stopMicrophone()
            micEnabled = false
        }
    }

    public func toggleShortcutCapture(window: NSWindow?) {
        let target = !shortcutCaptureEnabled
        if !inputController.setSystemShortcutCapture(enabled: target, for: window) {
            statusBanner = "Grant Accessibility permission in System Settings → Privacy & Security"
        }
    }

    public func requestIDR() {
        clientHandle?.requestIDR()
    }

    public func disconnect(userInitiated: Bool = true) {
        userRequestedStop = userInitiated
        reconnectTask?.cancel()
        reconnectTask = nil
        statsTimer?.invalidate()
        statsTimer = nil
        networkMonitor.stop()
        inputController.releaseAllHeldInputs()
        inputController.stopEventTap()
        audioEngine.stopMicrophone()
        audioEngine.stopPlayback()
        micEnabled = false
        videoView.clearCursor()
        decoder.reset()

        if let handle = clientHandle {
            clientHandle = nil
            Task.detached {
                _ = try? handle.stopStream()
                handle.disconnect()
                handle.closeAndFree()
            }
        }
        activeDisplay = nil
        activeProfile = nil
        if userInitiated {
            phase = .disconnected
        }
    }

    // MARK: - InputTransportSink

    public func sendKey(usage: UInt16, pressed: Bool, modifiers: UInt8) {
        clientHandle?.sendKey(usagePage: 0x07, usage: usage, pressed: pressed, modifiers: modifiers)
    }

    public func sendPointerMove(x: UInt16, y: UInt16) {
        clientHandle?.sendPointerMove(x: x, y: y)
    }

    public func sendPointerButton(x: UInt16, y: UInt16, button: UInt8, pressed: Bool) {
        clientHandle?.sendPointerButton(x: x, y: y, button: button, pressed: pressed)
    }

    public func sendScroll(at: (UInt16, UInt16)?, vertical: Int16, horizontal: Int16) {
        clientHandle?.sendScroll(at: at, vertical: vertical, horizontal: horizontal)
    }

    // MARK: - Helpers

    private func buildVideoConfig(
        for display: DisplayTarget,
        window: NSWindow?
    ) -> (width: UInt16, height: UInt16, fpsNum: UInt32, fpsDen: UInt32, bitrateKbps: UInt32, preferHEVC: Bool, hdr10: Bool) {
        let s = hostStore.settings
        let screen = window?.screen ?? NSScreen.main
        let hdrCapableMac = (screen?.maximumPotentialExtendedDynamicRangeColorComponentValue ?? 1.0) > 1.0
        let wantHDR = s.enableHDR10 && display.isHDRReady && hdrCapableMac

        if display.isVirtual {
            let refreshHz = currentScreenRefreshMilliHz(screen: screen)
            switch s.virtualDisplaySizing {
            case .windowBackingPixels:
                let scale = window?.backingScaleFactor ?? screen?.backingScaleFactor ?? 2.0
                let size = videoView.bounds.size
                let rawW = size.width > 100 ? Int((size.width * scale).rounded()) : Int(s.preferredWidth)
                let rawH = size.height > 100 ? Int((size.height * scale).rounded()) : Int(s.preferredHeight)
                let w = UInt16(min(max(rawW & ~1, 320), 8192))
                let h = UInt16(min(max(rawH & ~1, 240), 8192))
                return (w, h, refreshHz, 1000, s.bitrateKbps, s.preferHEVC, false)
            case .monitorNativeMode:
                let scale = screen?.backingScaleFactor ?? 2.0
                let frame = screen?.frame.size ?? CGSize(width: 1920, height: 1080)
                let w = UInt16(min(max(Int((frame.width * scale).rounded()) & ~1, 320), 8192))
                let h = UInt16(min(max(Int((frame.height * scale).rounded()) & ~1, 240), 8192))
                return (w, h, refreshHz, 1000, s.bitrateKbps, s.preferHEVC, false)
            case .fixedPreference:
                return (s.preferredWidth, s.preferredHeight, s.preferredFPS, 1, s.bitrateKbps, s.preferHEVC, false)
            }
        }

        return (s.preferredWidth, s.preferredHeight, s.preferredFPS, 1, s.bitrateKbps, s.preferHEVC, wantHDR)
    }

    private func currentScreenRefreshMilliHz(screen: NSScreen?) -> UInt32 {
        if let screen,
           let idNum = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber {
            let displayID = CGDirectDisplayID(idNum.uint32Value)
            if let mode = CGDisplayCopyDisplayMode(displayID), mode.refreshRate >= 10, mode.refreshRate <= 240 {
                return UInt32((mode.refreshRate * 1000.0).rounded())
            }
        }
        return UInt32(max(10, min(240, hostStore.settings.preferredFPS))) * 1000
    }

    private func makeCallbacks(hostUUID: String) -> StreamClientCallbacks {
        let cb = StreamClientCallbacks()
        cb.onState = { [weak self] newPhase in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.phase = newPhase
                if case .error = newPhase, !self.userRequestedStop {
                    self.scheduleAutoReconnect()
                }
            }
        }
        cb.onVideoProfile = { [weak self] profile in
            Task { @MainActor [weak self] in
                self?.activeProfile = profile
            }
        }
        cb.onVideoFrame = { [weak self] frameId, isKey, codec, isHDR10, _, _, annexB in
            self?.decoder.decodeAccessUnit(
                frameId: frameId,
                isKeyFrame: isKey,
                codec: codec,
                isHDR10: isHDR10,
                annexB: annexB
            )
        }
        cb.onAudioPCM = { [weak self] _, pcm, reset in
            self?.audioEngine.enqueuePlaybackPCM(pcm, decoderReset: reset)
        }
        cb.onCursor = { [weak self] cursor in
            Task { @MainActor [weak self] in
                self?.videoView.applyRemoteCursor(cursor)
            }
        }
        cb.onRouteReady = { [weak self] _, host, port in
            Task { @MainActor [weak self] in
                self?.hostStore.recordRouteReady(hostUUID: hostUUID, host: host, port: port)
            }
        }
        return cb
    }

    private func startStatsPolling() {
        statsTimer?.invalidate()
        statsTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, let s = self.clientHandle?.getStats() else { return }
                self.stats = s
            }
        }
    }

    private func scheduleAutoReconnect() {
        guard reconnectTask == nil, let host = activeHost, let lastDisplay = activeDisplay else { return }
        reconnectTask = Task { @MainActor [weak self] in
            defer { self?.reconnectTask = nil }
            for delayMs in [500, 1000, 2000] {
                try? await Task.sleep(for: .milliseconds(delayMs))
                guard let self, !self.userRequestedStop, !Task.isCancelled else { return }
                self.statusBanner = "Reconnecting..."
                do {
                    let cat = try await self.connectAndFetchDisplays(host: host)
                    if let target = cat.displays.first(where: { $0.displayIdHex == lastDisplay.displayIdHex }) ?? cat.displays.first {
                        try await self.startStreaming(display: target, window: self.videoView.window)
                        self.statusBanner = "Reconnected"
                        return
                    }
                } catch {
                    self.statusBanner = "Reconnect attempt failed: \(error.localizedDescription)"
                }
            }
        }
    }
}
