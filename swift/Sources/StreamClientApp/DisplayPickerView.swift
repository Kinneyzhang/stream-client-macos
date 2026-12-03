import StreamClientKit
import SwiftUI

struct DisplayPickerSheet: View {
    @Environment(\.dismiss) private var dismiss
    let host: PairedHost
    @ObservedObject var controller: StreamSessionController
    let windowManager: StreamWindowManager

    @State private var launchingId: String?
    @State private var launchError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Select Display on \(host.displayName)")
                        .font(.title3.weight(.semibold))
                    if let cat = controller.catalog {
                        HStack(spacing: 8) {
                            if cat.supportsSeparateCursor {
                                Label("Separate Cursor", systemImage: "cursorarrow")
                            }
                            if cat.supportsVirtualDisplay {
                                Label("Virtual Display Ready", systemImage: "sparkles.rectangle.stack")
                            }
                            if controller.stats.isResumed0RTT {
                                Label("0-RTT Resumed", systemImage: "bolt.fill")
                                    .foregroundStyle(.green)
                            }
                        }
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Button("Disconnect") {
                    controller.disconnect(userInitiated: true)
                    dismiss()
                }
            }

            if let displays = controller.catalog?.displays, !displays.isEmpty {
                List(displays) { display in
                    HStack {
                        Image(systemName: display.isVirtual ? "rectangle.dashed.badge.record" : "display")
                            .font(.title2)
                            .foregroundStyle(display.isVirtual ? Color.purple : Color.accentColor)
                            .frame(width: 30)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(display.name).font(.headline)
                                if display.isHDRReady {
                                    Text("HDR10")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(.orange.opacity(0.2), in: RoundedRectangle(cornerRadius: 4))
                                }
                                if display.isVirtual {
                                    Text("VIRTUAL")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(.purple.opacity(0.2), in: RoundedRectangle(cornerRadius: 4))
                                }
                            }
                            Text(display.subtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(launchingId == display.id ? "Starting…" : "Stream") {
                            launch(display)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(launchingId != nil)
                    }
                    .padding(.vertical, 4)
                }
                .frame(height: 260)
            } else {
                Text("No displays reported by host.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 120)
            }

            if let launchError {
                Label(launchError, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
                    .font(.callout)
            }
        }
        .padding(20)
        .frame(width: 520)
    }

    private func launch(_ display: DisplayTarget) {
        launchingId = display.id
        launchError = nil
        Task {
            do {
                windowManager.openStreamWindow(title: "\(host.displayName) — \(display.name)")
                try await controller.startStreaming(display: display, window: windowManager.window)
                dismiss()
            } catch {
                launchingId = nil
                launchError = error.localizedDescription
                windowManager.closeStreamWindow()
            }
        }
    }
}
