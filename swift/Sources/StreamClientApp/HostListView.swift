import AppKit
import StreamClientKit
import SwiftUI

struct HostListView: View {
    @ObservedObject var coordinator: AppCoordinator
    @EnvironmentObject var hostStore: HostStore
    @EnvironmentObject var sessionController: StreamSessionController

    @State private var selectedHostID: String?
    @State private var activeDisplayPickerHost: PairedHost?
    @State private var activeRoutesHost: PairedHost?
    @State private var busyMessage: String?
    @State private var errorAlert: String?

    var selectedHost: PairedHost? {
        hostStore.hosts.first { $0.id == selectedHostID } ?? hostStore.hosts.first
    }

    var body: some View {
        NavigationSplitView {
            List(hostStore.hosts, selection: $selectedHostID) { host in
                VStack(alignment: .leading, spacing: 3) {
                    Text(host.displayName)
                        .font(.headline)
                    if let first = host.orderedEnabledRoutes.first {
                        Text("\(first.host):\(first.port)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("No enabled routes")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
                .padding(.vertical, 3)
                .tag(host.id)
            }
            .navigationTitle("Paired Hosts")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        coordinator.showPairSheet = true
                    } label: {
                        Label("Pair Host", systemImage: "plus")
                    }
                }
            }
        } detail: {
            if let host = selectedHost {
                hostDetail(host)
            } else {
                emptyState
            }
        }
        .sheet(isPresented: $coordinator.showPairSheet) {
            PairingSheetView(
                initialURI: coordinator.pendingDeepLinkURI ?? "",
                hostStore: hostStore
            ) { paired in
                selectedHostID = paired.id
                coordinator.pendingDeepLinkURI = nil
            }
        }
        .sheet(item: $activeRoutesHost) { host in
            RouteManagerSheet(host: host, hostStore: hostStore)
        }
        .sheet(item: $activeDisplayPickerHost) { host in
            DisplayPickerSheet(
                host: host,
                controller: sessionController,
                windowManager: coordinator.windowManager
            )
        }
        .overlay(alignment: .bottom) {
            if let busyMessage {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(busyMessage).font(.callout)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.ultraThinMaterial, in: Capsule())
                .padding(.bottom, 16)
            }
        }
        .alert("Connection Error", isPresented: Binding(
            get: { errorAlert != nil },
            set: { if !$0 { errorAlert = nil } }
        )) {
            Button("OK") { errorAlert = nil }
        } message: {
            Text(errorAlert ?? "")
        }
    }

    private var emptyState: some View {
        VStack(spacing: 14) {
            Image(systemName: "display.2")
                .font(.system(size: 46))
                .foregroundStyle(.secondary)
            Text("No Paired Stream Hosts")
                .font(.title2.weight(.semibold))
            Text("Run `stream-host invite --state-dir ... --host <IP> --port 47990` on your Linux host and paste the `sunshine://pair/v1/...` invitation link.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 420)
            Button("Pair Host…") {
                coordinator.showPairSheet = true
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
        }
        .padding(32)
    }

    private func hostDetail(_ host: PairedHost) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(host.displayName)
                            .font(.largeTitle.weight(.semibold))
                        Text("Host ID: \(host.hostUUID)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                        Text("SPKI Pin: \(String(host.hostPinHex.prefix(32)).uppercased())…")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Label(
                        host.canSendInput ? "Full Control" : "View Only",
                        systemImage: host.canSendInput ? "keyboard" : "eye"
                    )
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(.quaternary, in: Capsule())
                }

                HStack(spacing: 12) {
                    Button {
                        quickConnect(host: host, resumeLastDisplay: true)
                    } label: {
                        Label(
                            host.lastDisplayIdHex != nil ? "Resume Last Display" : "Connect & Stream",
                            systemImage: "play.fill"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(busyMessage != nil || host.orderedEnabledRoutes.isEmpty)

                    Button {
                        quickConnect(host: host, resumeLastDisplay: false)
                    } label: {
                        Label("Choose Display…", systemImage: "rectangle.3.group")
                    }
                    .controlSize(.large)
                    .disabled(busyMessage != nil || host.orderedEnabledRoutes.isEmpty)

                    Button {
                        activeRoutesHost = host
                    } label: {
                        Label("Routes (\(host.routes.count))", systemImage: "network")
                    }
                    .controlSize(.large)
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    Text("Configured Routes")
                        .font(.headline)
                    ForEach(host.orderedEnabledRoutes) { route in
                        HStack {
                            Image(systemName: "circle.fill")
                                .font(.system(size: 7))
                                .foregroundStyle(.green)
                            Text(route.label).fontWeight(.medium)
                            Text("\(route.host):\(route.port)")
                                .font(.body.monospaced())
                                .foregroundStyle(.secondary)
                            Spacer()
                            if let ready = route.lastReadyAt {
                                Text("Ready \(ready, style: .relative) ago")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(8)
                        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 8))
                    }
                }

                Divider()

                HStack {
                    Spacer()
                    Button(role: .destructive) {
                        hostStore.removeHost(host)
                        selectedHostID = hostStore.hosts.first?.id
                    } label: {
                        Label("Remove Paired Host", systemImage: "trash")
                    }
                }
            }
            .padding(24)
        }
    }

    private func quickConnect(host: PairedHost, resumeLastDisplay: Bool) {
        busyMessage = "Connecting to \(host.displayName)…"
        Task {
            do {
                let catalog = try await sessionController.connectAndFetchDisplays(host: host)
                busyMessage = nil
                if resumeLastDisplay,
                   let lastId = host.lastDisplayIdHex,
                   let target = catalog.displays.first(where: { $0.displayIdHex == lastId }) {
                    coordinator.windowManager.openStreamWindow(title: "\(host.displayName) — \(target.name)")
                    try await sessionController.startStreaming(display: target, window: coordinator.windowManager.window)
                } else {
                    activeDisplayPickerHost = host
                }
            } catch {
                busyMessage = nil
                errorAlert = error.localizedDescription
            }
        }
    }
}

// MARK: - Pairing Sheet (Zero-Network Review Before Confirm)

struct PairingSheetView: View {
    @Environment(\.dismiss) private var dismiss
    let hostStore: HostStore
    let onPaired: (PairedHost) -> Void

    @State private var uriText: String
    @State private var parsed: ParsedPairingInvitation?
    @State private var parseError: String?
    @State private var hostOverride: String = ""
    @State private var portOverride: String = ""
    @State private var hostLabel: String = ""
    @State private var isPairing: Bool = false
    @State private var pairError: String?

    init(initialURI: String, hostStore: HostStore, onPaired: @escaping (PairedHost) -> Void) {
        self._uriText = State(initialValue: initialURI)
        self.hostStore = hostStore
        self.onPaired = onPaired
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Pair with Stream Host")
                .font(.title2.weight(.semibold))

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Invitation URI (`sunshine://pair/v1/...`)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Paste from Clipboard") {
                        if let s = NSPasteboard.general.string(forType: .string) {
                            uriText = s.trimmingCharacters(in: .whitespacesAndNewlines)
                            parseInput()
                        }
                    }
                    .controlSize(.small)
                }
                TextField("sunshine://pair/v1/…", text: $uriText)
                    .textFieldStyle(.roundedBorder)
                    .font(.body.monospaced())
                    .onChange(of: uriText) { _, _ in parseInput() }
                    .onAppear { if !uriText.isEmpty { parseInput() } }
            }

            if let parseError {
                Label(parseError, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange)
                    .font(.callout)
            }

            if let inv = parsed {
                GroupBox("Invitation Review (No network I/O until confirmed)") {
                    VStack(alignment: .leading, spacing: 8) {
                        LabeledContent("Host UUID", value: inv.hostUUID)
                            .font(.caption.monospaced())
                        LabeledContent("SPKI Fingerprint", value: inv.fingerprintShort)
                            .font(.caption.monospaced())
                        TextField("Host Address / IP", text: $hostOverride)
                            .textFieldStyle(.roundedBorder)
                        TextField("UDP Port", text: $portOverride)
                            .textFieldStyle(.roundedBorder)
                        TextField("Display Name (optional)", text: $hostLabel)
                            .textFieldStyle(.roundedBorder)
                    }
                    .padding(6)
                }
            }

            if let pairError {
                Label(pairError, systemImage: "xmark.octagon")
                    .foregroundStyle(.red)
                    .font(.callout)
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button(isPairing ? "Pairing…" : "Confirm & Pair") {
                    performPair()
                }
                .buttonStyle(.borderedProminent)
                .disabled(parsed == nil || hostOverride.trimmingCharacters(in: .whitespaces).isEmpty || isPairing)
            }
        }
        .padding(22)
        .frame(width: 520)
    }

    private func parseInput() {
        pairError = nil
        let trimmed = uriText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            parsed = nil
            parseError = nil
            return
        }
        do {
            let inv = try CoreBridge.parsePairingURI(trimmed)
            parsed = inv
            parseError = nil
            if hostOverride.isEmpty { hostOverride = inv.hostHint ?? "" }
            if portOverride.isEmpty { portOverride = String(inv.port) }
        } catch {
            parsed = nil
            parseError = error.localizedDescription
        }
    }

    private func performPair() {
        guard let inv = parsed else { return }
        let hostAddr = hostOverride.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = UInt16(portOverride.trimmingCharacters(in: .whitespacesAndNewlines)) ?? inv.port
        let clientName = hostStore.settings.clientName
        let uriCopy = uriText.trimmingCharacters(in: .whitespacesAndNewlines)
        isPairing = true
        pairError = nil

        Task {
            do {
                let identity = try hostStore.identityFor(hostId: inv.hostId, hostPin: inv.hostPin)
                let res = try await Task.detached(priority: .userInitiated) {
                    try CoreBridge.pair(
                        uri: uriCopy,
                        hostOverride: hostAddr,
                        portOverride: port,
                        clientName: clientName,
                        identity: identity
                    )
                }.value

                let route = HostRoute(label: "Paired", host: hostAddr, port: port, enabled: true, priority: 0)
                let name = hostLabel.trimmingCharacters(in: .whitespacesAndNewlines)
                let pairedHost = PairedHost(
                    hostId: res.hostId,
                    hostUUID: inv.hostUUID,
                    hostPin: inv.hostPin,
                    principalId: res.principalId,
                    keyAlias: identity.alias,
                    displayName: name.isEmpty ? hostAddr : name,
                    credentialEpoch: res.epoch,
                    authGeneration: res.authGen,
                    permissions: res.permissions,
                    instanceVisibility: res.visibility,
                    routes: [route]
                )
                hostStore.upsertHost(pairedHost)
                isPairing = false
                onPaired(pairedHost)
                dismiss()
            } catch {
                isPairing = false
                pairError = error.localizedDescription
            }
        }
    }
}

// MARK: - Route Manager Sheet (Up to 8 Routes + Pinned TLS Verify)

struct RouteManagerSheet: View {
    @Environment(\.dismiss) private var dismiss
    let host: PairedHost
    @ObservedObject var hostStore: HostStore

    @State private var routes: [HostRoute]
    @State private var newLabel: String = "LAN"
    @State private var newHost: String = ""
    @State private var newPort: String = "47990"
    @State private var verifyingRouteID: UUID?
    @State private var verifyStatus: String?

    init(host: PairedHost, hostStore: HostStore) {
        self.host = host
        self.hostStore = hostStore
        self._routes = State(initialValue: host.routes)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Routes for \(host.displayName)")
                .font(.title3.weight(.semibold))
            Text("Enabled routes are raced using Happy-Eyeballs (most recently ready route first, up to \(HostStore.maxRoutesPerHost) routes).")
                .font(.caption)
                .foregroundStyle(.secondary)

            List {
                ForEach($routes) { $route in
                    HStack(spacing: 10) {
                        Toggle("", isOn: $route.enabled).labelsHidden()
                        TextField("Label", text: $route.label).frame(width: 90)
                        TextField("Host / IP", text: $route.host).font(.body.monospaced())
                        TextField("Port", value: $route.port, format: .number).frame(width: 68)
                        Button(verifyingRouteID == route.id ? "Testing…" : "Verify Pin") {
                            verify(route: route)
                        }
                        .controlSize(.small)
                        .disabled(verifyingRouteID != nil)
                        Button(role: .destructive) {
                            routes.removeAll { $0.id == route.id }
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                    }
                }
            }
            .frame(height: 190)

            HStack {
                TextField("Label", text: $newLabel).frame(width: 90)
                TextField("New host or IP", text: $newHost)
                TextField("Port", text: $newPort).frame(width: 68)
                Button("Add Route") {
                    let h = newHost.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !h.isEmpty, let p = UInt16(newPort), p > 0, routes.count < HostStore.maxRoutesPerHost else { return }
                    routes.append(HostRoute(label: newLabel.isEmpty ? "Route" : newLabel, host: h, port: p, priority: routes.count))
                    newHost = ""
                }
                .disabled(routes.count >= HostStore.maxRoutesPerHost)
            }

            if let verifyStatus {
                Text(verifyStatus)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Save Routes") {
                    hostStore.updateRoutes(for: host.hostUUID, routes: routes)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 580)
    }

    private func verify(route: HostRoute) {
        verifyingRouteID = route.id
        verifyStatus = "Checking pinned TLS certificate on \(route.host):\(route.port)…"
        let pin = host.hostPinBytes
        Task {
            do {
                try await Task.detached(priority: .userInitiated) {
                    try CoreBridge.verifyRoute(host: route.host, port: route.port, hostPin: pin)
                }.value
                verifyStatus = "Verified: \(route.host):\(route.port) matches pinned SPKI."
            } catch {
                verifyStatus = "Verification failed: \(error.localizedDescription)"
            }
            verifyingRouteID = nil
        }
    }
}
