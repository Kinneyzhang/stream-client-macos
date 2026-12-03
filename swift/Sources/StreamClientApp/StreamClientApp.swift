import AppKit
import StreamClientKit
import SwiftUI

@MainActor
final class AppCoordinator: ObservableObject {
    let hostStore = HostStore()
    lazy var sessionController = StreamSessionController(hostStore: hostStore)
    lazy var windowManager = StreamWindowManager(controller: sessionController)

    @Published var pendingDeepLinkURI: String?
    @Published var showPairSheet: Bool = false

    func handleIncomingURL(_ url: URL) {
        if url.scheme == "sunshine" {
            pendingDeepLinkURI = url.absoluteString
            showPairSheet = true
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    weak var coordinator: AppCoordinator?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        guard let first = urls.first else { return }
        Task { @MainActor [weak self] in
            self?.coordinator?.handleIncomingURL(first)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

@main
struct StreamClientMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var coordinator = AppCoordinator()

    var body: some Scene {
        WindowGroup("StreamClient") {
            HostListView(coordinator: coordinator)
                .environmentObject(coordinator.hostStore)
                .environmentObject(coordinator.sessionController)
                .frame(minWidth: 760, minHeight: 500)
                .onAppear {
                    appDelegate.coordinator = coordinator
                }
        }
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Pair New Host…") {
                    coordinator.showPairSheet = true
                }
                .keyboardShortcut("n", modifiers: .command)
            }
            CommandMenu("Stream") {
                Button("Toggle Stats Overlay") {
                    coordinator.hostStore.settings.showStatsOverlay.toggle()
                    coordinator.hostStore.save()
                }
                .keyboardShortcut("s", modifiers: [.command, .shift])

                Button("Toggle System Shortcut Capture") {
                    coordinator.sessionController.toggleShortcutCapture(window: coordinator.windowManager.window)
                }
                .keyboardShortcut("k", modifiers: [.command, .shift])

                Button("Request Keyframe (IDR)") {
                    coordinator.sessionController.requestIDR()
                }
                .keyboardShortcut("r", modifiers: [.command, .shift])

                Divider()

                Button("Disconnect Stream") {
                    coordinator.windowManager.closeStreamWindow()
                }
                .keyboardShortcut(".", modifiers: .command)
            }
        }

        Settings {
            SettingsView()
                .environmentObject(coordinator.hostStore)
                .frame(width: 540, height: 460)
        }
    }
}
