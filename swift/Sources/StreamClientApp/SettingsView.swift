import StreamClientKit
import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var hostStore: HostStore
    @State private var axTrusted = InputController.hasAccessibilityPermission(prompt: false)

    private static let resolutions: [(String, UInt16, UInt16)] = [
        ("1280 × 720 (720p 16:9)", 1280, 720),
        ("1920 × 1080 (1080p 16:9)", 1920, 1080),
        ("1920 × 1200 (16:10 MacBook)", 1920, 1200),
        ("2560 × 1440 (1440p 16:9)", 2560, 1440),
        ("2560 × 1600 (16:10 MacBook)", 2560, 1600),
        ("3840 × 2160 (4K 16:9)", 3840, 2160),
    ]

    var body: some View {
        TabView {
            videoTab
                .tabItem { Label("Video", systemImage: "film") }
            audioTab
                .tabItem { Label("Audio & Mic", systemImage: "speaker.wave.2") }
            inputTab
                .tabItem { Label("Input", systemImage: "keyboard") }
            networkTab
                .tabItem { Label("Network", systemImage: "network") }
        }
        .padding(16)
        .onChange(of: hostStore.settings) { _, _ in
            hostStore.save()
        }
    }

    private var videoTab: some View {
        Form {
            Picker("Preferred Resolution", selection: Binding(
                get: { "\(hostStore.settings.preferredWidth)x\(hostStore.settings.preferredHeight)" },
                set: { val in
                    let parts = val.split(separator: "x")
                    if parts.count == 2, let w = UInt16(parts[0]), let h = UInt16(parts[1]) {
                        hostStore.settings.preferredWidth = w
                        hostStore.settings.preferredHeight = h
                    }
                }
            )) {
                ForEach(Self.resolutions, id: \.0) { item in
                    Text(item.0).tag("\(item.1)x\(item.2)")
                }
            }

            Picker("Frame Rate", selection: $hostStore.settings.preferredFPS) {
                Text("30 fps").tag(UInt32(30))
                Text("60 fps").tag(UInt32(60))
                Text("90 fps").tag(UInt32(90))
                Text("120 fps").tag(UInt32(120))
            }

            VStack(alignment: .leading) {
                HStack {
                    Text("Bitrate Ceiling")
                    Spacer()
                    Text("\(hostStore.settings.bitrateKbps / 1000) Mbps")
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                Slider(
                    value: Binding(
                        get: { Double(hostStore.settings.bitrateKbps) / 1000.0 },
                        set: { hostStore.settings.bitrateKbps = UInt32($0.rounded()) * 1000 }
                    ),
                    in: 2...150,
                    step: 2
                )
            }

            Toggle("Prefer HEVC (H.265) Hardware Decode", isOn: $hostStore.settings.preferHEVC)
            Toggle("Enable HDR10 (HEVC Main 10 + Metal EDR/PQ)", isOn: $hostStore.settings.enableHDR10)

            Picker("Virtual Display Sizing", selection: $hostStore.settings.virtualDisplaySizing) {
                ForEach(VirtualDisplaySizingMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
        }
        .formStyle(.grouped)
    }

    private var audioTab: some View {
        Form {
            Toggle("Enable 48 kHz Stereo Opus Audio", isOn: $hostStore.settings.enableAudio)
            Toggle("Auto-Enable Microphone Uplink (48 kHz Mono Opus)", isOn: $hostStore.settings.enableMicrophone)
            Picker("Microphone Bitrate", selection: $hostStore.settings.micBitrateBps) {
                Text("32 kbps").tag(Int32(32_000))
                Text("64 kbps (Recommended)").tag(Int32(64_000))
                Text("96 kbps").tag(Int32(96_000))
                Text("128 kbps").tag(Int32(128_000))
            }
        }
        .formStyle(.grouped)
    }

    private var inputTab: some View {
        Form {
            Picker("Modifier Key Mapping", selection: $hostStore.settings.keyMappingPreset) {
                ForEach(KeyMappingPreset.allCases) { preset in
                    Text(preset.title).tag(preset)
                }
            }

            Toggle("Capture macOS System Shortcuts (Cmd+Tab, Cmd+Space, etc.)", isOn: $hostStore.settings.enableSystemShortcutCapture)

            HStack {
                Label(
                    axTrusted ? "Accessibility permission granted" : "Accessibility permission required for shortcut capture",
                    systemImage: axTrusted ? "checkmark.seal.fill" : "exclamationmark.triangle"
                )
                .foregroundStyle(axTrusted ? .green : .orange)
                Spacer()
                Button("Check / Request") {
                    axTrusted = InputController.hasAccessibilityPermission(prompt: true)
                }
            }
            Text("Emergency release shortcut while grabbed: Ctrl + Option + Shift + Esc")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .formStyle(.grouped)
    }

    private var networkTab: some View {
        Form {
            TextField("Client Name (shown on host)", text: $hostStore.settings.clientName)
            Toggle("Enable 0-RTT Session Resumption (volatile memory only)", isOn: $hostStore.settings.enable0RTT)
            Toggle("Automatic QUIC Path Migration on Network Change (NWPathMonitor)", isOn: $hostStore.settings.enableRouteMigration)
            Toggle("Show Stats Overlay by Default", isOn: $hostStore.settings.showStatsOverlay)
        }
        .formStyle(.grouped)
    }
}
