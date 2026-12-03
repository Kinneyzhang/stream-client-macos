import AppKit
import Combine
import StreamClientKit
import SwiftUI

private struct MetalVideoContainer: NSViewRepresentable {
    let view: MetalVideoView
    func makeNSView(context: Context) -> MetalVideoView { view }
    func updateNSView(_ nsView: MetalVideoView, context: Context) {}
}

struct StreamWindowContentView: View {
    @ObservedObject var controller: StreamSessionController
    @ObservedObject var hostStore: HostStore

    var body: some View {
        ZStack(alignment: .topLeading) {
            MetalVideoContainer(view: controller.videoView)

            // Optional real-time performance & protocol stats HUD (toggle via titlebar or Cmd+Shift+S)
            if hostStore.settings.showStatsOverlay {
                VStack(alignment: .leading, spacing: 3) {
                    if let p = controller.activeProfile {
                        Text(String(
                            format: "%@ · %d×%d @ %d/%d fps · %.1f Mbps",
                            p.codecLabel, p.width, p.height, p.fpsNum, p.fpsDen,
                            Double(p.bitrateKbps) / 1000.0
                        ))
                        .fontWeight(.semibold)
                    }
                    let s = controller.stats
                    Text(String(
                        format: "RTT: %.1f ms · MTU: %d B · 0-RTT: %@",
                        s.rttMs, s.dgramMaxSize, s.isResumed0RTT ? "Yes" : "No"
                    ))
                    Text("Video: \(s.videoFramesReceived) frames · FEC repaired: \(s.videoFecRecovered) · IDR: \(s.videoIdrRequests)")
                    Text("Audio: \(s.audioBlocksEmitted) blk · FEC: \(s.audioFecRecovered) · PLC: \(s.audioConcealed) · Mic TX: \(s.micPacketsSent)")
                    if controller.shortcutCaptureEnabled {
                        Text("Shortcut Grab ACTIVE (Ctrl+Opt+Shift+Esc to release)")
                            .foregroundStyle(.orange)
                    }
                }
                .font(.caption.monospaced())
                .padding(10)
                .background(.black.opacity(0.72), in: RoundedRectangle(cornerRadius: 8))
                .foregroundStyle(.white)
                .padding(12)
                .allowsHitTesting(false)
            }

            if let banner = controller.statusBanner {
                Text(banner)
                    .font(.caption)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(.black.opacity(0.75), in: Capsule())
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
                    .padding(.bottom, 14)
                    .allowsHitTesting(false)
            }
        }
    }
}

private extension NSToolbarItem.Identifier {
    static let qualityMenu = NSToolbarItem.Identifier("dev.stream.toolbar.quality")
    static let micToggle = NSToolbarItem.Identifier("dev.stream.toolbar.mic")
    static let shortcutToggle = NSToolbarItem.Identifier("dev.stream.toolbar.shortcuts")
    static let statsToggle = NSToolbarItem.Identifier("dev.stream.toolbar.stats")
    static let requestIDR = NSToolbarItem.Identifier("dev.stream.toolbar.idr")
}

@MainActor
final class StreamWindowManager: NSObject, NSWindowDelegate, NSToolbarDelegate, NSMenuDelegate {
    private let controller: StreamSessionController
    private(set) var window: NSWindow?
    private var baseTitle: String = "StreamClient"
    private var cancellables: Set<AnyCancellable> = []

    private var micItem: NSToolbarItem?
    private var shortcutItem: NSToolbarItem?
    private var statsItem: NSToolbarItem?
    private let qualityMenu = NSMenu(title: "Quality")

    init(controller: StreamSessionController) {
        self.controller = controller
        super.init()
        qualityMenu.delegate = self
    }

    func openStreamWindow(title: String) {
        baseTitle = title
        if let existing = window {
            updateWindowTitleAndToolbar()
            existing.makeKeyAndOrderFront(nil)
            existing.makeFirstResponder(controller.videoView)
            return
        }

        // Standard titled window (no .fullSizeContentView) so 100% of the remote desktop
        // sits cleanly below the native macOS titlebar with zero clipping or overlay bar.
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1440, height: 900),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = title
        win.backgroundColor = .black
        win.collectionBehavior = [.fullScreenPrimary]
        win.toolbarStyle = .unifiedCompact
        win.delegate = self
        win.center()

        let toolbar = NSToolbar(identifier: "dev.stream.windowToolbar")
        toolbar.delegate = self
        toolbar.displayMode = .iconOnly
        toolbar.allowsUserCustomization = false
        win.toolbar = toolbar

        let root = StreamWindowContentView(
            controller: controller,
            hostStore: controller.hostStore
        )
        win.contentView = NSHostingView(rootView: root)
        win.makeKeyAndOrderFront(nil)
        win.makeFirstResponder(controller.videoView)
        window = win

        observeState()
        updateWindowTitleAndToolbar()
    }

    func closeStreamWindow() {
        cancellables.removeAll()
        controller.disconnect(userInitiated: true)
        window?.close()
        window = nil
    }

    func windowDidResignKey(_ notification: Notification) {
        controller.inputController.releaseAllHeldInputs()
    }

    func windowWillClose(_ notification: Notification) {
        cancellables.removeAll()
        controller.disconnect(userInitiated: true)
        window = nil
    }

    private func observeState() {
        cancellables.removeAll()
        controller.$activeProfile
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.updateWindowTitleAndToolbar() }
            .store(in: &cancellables)
        controller.$activeDisplay
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.updateWindowTitleAndToolbar() }
            .store(in: &cancellables)
        controller.$micEnabled
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.updateWindowTitleAndToolbar() }
            .store(in: &cancellables)
        controller.$shortcutCaptureEnabled
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.updateWindowTitleAndToolbar() }
            .store(in: &cancellables)
        controller.hostStore.$settings
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.updateWindowTitleAndToolbar() }
            .store(in: &cancellables)
    }

    private func updateWindowTitleAndToolbar() {
        guard let win = window else { return }
        let hostName = controller.activeHost?.displayName ?? baseTitle
        let dispName = controller.activeDisplay?.name
        if let p = controller.activeProfile {
            let prefix = dispName.map { "\(hostName) — \($0)" } ?? hostName
            win.title = "\(prefix) · \(p.width)×\(p.height) \(p.fpsNum)p"
        } else if let dispName {
            win.title = "\(hostName) — \(dispName)"
        } else {
            win.title = baseTitle
        }

        if let micItem {
            let sym = controller.micEnabled ? "mic.fill" : "mic.slash"
            micItem.image = NSImage(systemSymbolName: sym, accessibilityDescription: "Microphone")
            micItem.isEnabled = controller.activeHost?.canSendInput ?? false
        }
        if let shortcutItem {
            let sym = controller.shortcutCaptureEnabled ? "keyboard.fill" : "keyboard"
            shortcutItem.image = NSImage(systemSymbolName: sym, accessibilityDescription: "Shortcut Capture")
            shortcutItem.isEnabled = controller.activeHost?.canSendInput ?? false
        }
        if let statsItem {
            let active = controller.hostStore.settings.showStatsOverlay
            let sym = active ? "chart.bar.xaxis.ascending" : "chart.bar.xaxis"
            statsItem.image = NSImage(systemSymbolName: sym, accessibilityDescription: "Stats Overlay")
                ?? NSImage(systemSymbolName: "chart.bar.xaxis", accessibilityDescription: "Stats Overlay")
        }
    }

    // MARK: - NSToolbarDelegate

    func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [.flexibleSpace, .qualityMenu, .micToggle, .shortcutToggle, .statsToggle, .requestIDR]
    }

    func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        [.flexibleSpace, .qualityMenu, .micToggle, .shortcutToggle, .statsToggle, .requestIDR]
    }

    func toolbar(
        _ toolbar: NSToolbar,
        itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier,
        willBeInsertedIntoToolbar flag: Bool
    ) -> NSToolbarItem? {
        switch itemIdentifier {
        case .qualityMenu:
            let item = NSMenuToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Quality"
            item.toolTip = "切换分辨率、帧率、码率、编码与显示器（无需断开）"
            item.image = NSImage(systemSymbolName: "slider.horizontal.3", accessibilityDescription: "Quality")
            item.showsIndicator = true
            item.menu = qualityMenu
            return item

        case .micToggle:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Mic"
            item.toolTip = "Toggle Microphone Uplink (48 kHz Mono Opus)"
            item.image = NSImage(systemSymbolName: "mic.slash", accessibilityDescription: "Microphone")
            item.isBordered = true
            item.target = self
            item.action = #selector(toggleMicAction)
            micItem = item
            return item

        case .shortcutToggle:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Shortcuts"
            item.toolTip = "Capture macOS System Shortcuts (Release: Ctrl+Opt+Shift+Esc)"
            item.image = NSImage(systemSymbolName: "keyboard", accessibilityDescription: "Shortcuts")
            item.isBordered = true
            item.target = self
            item.action = #selector(toggleShortcutsAction)
            shortcutItem = item
            return item

        case .statsToggle:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Stats"
            item.toolTip = "Toggle Performance Stats HUD (Cmd+Shift+S)"
            item.image = NSImage(systemSymbolName: "chart.bar.xaxis", accessibilityDescription: "Stats")
            item.isBordered = true
            item.target = self
            item.action = #selector(toggleStatsAction)
            statsItem = item
            return item

        case .requestIDR:
            let item = NSToolbarItem(itemIdentifier: itemIdentifier)
            item.label = "Keyframe"
            item.toolTip = "Request Keyframe (IDR)"
            item.image = NSImage(systemSymbolName: "arrow.clockwise", accessibilityDescription: "Keyframe")
            item.isBordered = true
            item.target = self
            item.action = #selector(requestIDRAction)
            return item

        default:
            return nil
        }
    }

    // MARK: - NSMenuDelegate (Quality & Display Menu)

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let s = controller.hostStore.settings

        if let displays = controller.catalog?.displays, displays.count > 1 {
            let hdr = NSMenuItem(title: "显示器", action: nil, keyEquivalent: "")
            hdr.isEnabled = false
            menu.addItem(hdr)
            for disp in displays {
                let mi = NSMenuItem(title: disp.name, action: #selector(selectDisplayAction(_:)), keyEquivalent: "")
                mi.target = self
                mi.representedObject = disp
                mi.state = (disp.id == controller.activeDisplay?.id) ? .on : .off
                menu.addItem(mi)
            }
            menu.addItem(.separator())
        }

        let resHdr = NSMenuItem(title: "分辨率（自动匹配远端 X11 模式）", action: nil, keyEquivalent: "")
        resHdr.isEnabled = false
        menu.addItem(resHdr)

        let fitItem = NSMenuItem(
            title: "适配当前窗口比例（零黑边）",
            action: #selector(fitWindowAspectAction),
            keyEquivalent: ""
        )
        fitItem.target = self
        menu.addItem(fitItem)

        for (title, w, h) in [
            ("1920 × 1200（MacBook 16:10 推荐）", UInt16(1920), UInt16(1200)),
            ("1920 × 1080（16:9 清晰）", UInt16(1920), UInt16(1080)),
            ("2560 × 1600（MacBook 16:10 高清）", UInt16(2560), UInt16(1600)),
            ("2560 × 1440（16:9 高清）", UInt16(2560), UInt16(1440)),
            ("3840 × 2160（原生 4K）", UInt16(3840), UInt16(2160)),
            ("1280 × 720（极速省流）", UInt16(1280), UInt16(720)),
        ] {
            let mi = NSMenuItem(title: title, action: #selector(selectResolutionAction(_:)), keyEquivalent: "")
            mi.target = self
            mi.representedObject = [w, h]
            mi.state = (s.preferredWidth == w && s.preferredHeight == h) ? .on : .off
            menu.addItem(mi)
        }

        menu.addItem(.separator())
        let fpsHdr = NSMenuItem(title: "帧率", action: nil, keyEquivalent: "")
        fpsHdr.isEnabled = false
        menu.addItem(fpsHdr)
        for fps in [UInt32(30), UInt32(60)] {
            let mi = NSMenuItem(title: "\(fps) fps", action: #selector(selectFPSAction(_:)), keyEquivalent: "")
            mi.target = self
            mi.tag = Int(fps)
            mi.state = (s.preferredFPS == fps) ? .on : .off
            menu.addItem(mi)
        }

        menu.addItem(.separator())
        let brHdr = NSMenuItem(title: "码率上限", action: nil, keyEquivalent: "")
        brHdr.isEnabled = false
        menu.addItem(brHdr)
        for (title, kbps) in [
            ("2.2 Mbps（公网推荐）", 2200),
            ("4 Mbps", 4000),
            ("8 Mbps", 8000),
            ("20 Mbps（局域网）", 20_000),
            ("40 Mbps（局域网 4K）", 40_000),
        ] {
            let mi = NSMenuItem(title: title, action: #selector(selectBitrateAction(_:)), keyEquivalent: "")
            mi.target = self
            mi.tag = kbps
            mi.state = (Int(s.bitrateKbps) == kbps) ? .on : .off
            menu.addItem(mi)
        }

        menu.addItem(.separator())
        let codecHdr = NSMenuItem(title: "编码格式", action: nil, keyEquivalent: "")
        codecHdr.isEnabled = false
        menu.addItem(codecHdr)
        for (title, hevc) in [("HEVC (H.265)", true), ("H.264", false)] {
            let mi = NSMenuItem(title: title, action: #selector(selectCodecAction(_:)), keyEquivalent: "")
            mi.target = self
            mi.tag = hevc ? 1 : 0
            mi.state = (s.preferHEVC == hevc) ? .on : .off
            menu.addItem(mi)
        }
    }

    // MARK: - Actions

    @objc private func toggleMicAction() {
        controller.setMicrophone(enabled: !controller.micEnabled)
    }

    @objc private func toggleShortcutsAction() {
        controller.toggleShortcutCapture(window: window)
    }

    @objc private func toggleStatsAction() {
        controller.hostStore.settings.showStatsOverlay.toggle()
        controller.hostStore.save()
    }

    @objc private func requestIDRAction() {
        controller.requestIDR()
    }

    @objc private func selectDisplayAction(_ sender: NSMenuItem) {
        guard let disp = sender.representedObject as? DisplayTarget else { return }
        Task {
            try? await controller.switchDisplay(to: disp, window: window)
        }
    }

    @objc private func fitWindowAspectAction() {
        let size = controller.videoView.bounds.size
        guard size.width > 100, size.height > 100 else { return }
        let baseW = max(1280.0, min(2560.0, Double(controller.hostStore.settings.preferredWidth)))
        let rawH = (baseW * Double(size.height) / Double(size.width)).rounded()
        let w = UInt16(min(max(Int(baseW) & ~1, 640), 3840))
        let h = UInt16(min(max(Int(rawH) & ~1, 480), 2160))
        controller.hostStore.settings.preferredWidth = w
        controller.hostStore.settings.preferredHeight = h
        controller.hostStore.save()
        applyLiveSwitch()
    }

    @objc private func selectResolutionAction(_ sender: NSMenuItem) {
        guard let pair = sender.representedObject as? [UInt16], pair.count == 2 else { return }
        controller.hostStore.settings.preferredWidth = pair[0]
        controller.hostStore.settings.preferredHeight = pair[1]
        controller.hostStore.save()
        applyLiveSwitch()
    }

    @objc private func selectFPSAction(_ sender: NSMenuItem) {
        controller.hostStore.settings.preferredFPS = UInt32(sender.tag)
        controller.hostStore.save()
        applyLiveSwitch()
    }

    @objc private func selectBitrateAction(_ sender: NSMenuItem) {
        controller.hostStore.settings.bitrateKbps = UInt32(sender.tag)
        controller.hostStore.save()
        applyLiveSwitch()
    }

    @objc private func selectCodecAction(_ sender: NSMenuItem) {
        controller.hostStore.settings.preferHEVC = (sender.tag == 1)
        controller.hostStore.save()
        applyLiveSwitch()
    }

    private func applyLiveSwitch() {
        guard let display = controller.activeDisplay else { return }
        Task {
            try? await controller.switchDisplay(to: display, window: window)
        }
    }
}
