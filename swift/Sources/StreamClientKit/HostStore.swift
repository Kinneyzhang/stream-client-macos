import Combine
import Foundation

private struct PersistedStorePayload: Codable {
    var version: Int = 1
    var hosts: [PairedHost] = []
    var settings: StreamSettings = StreamSettings()
}

/// Durable storage for paired hosts, routes (max 8 per host), readySequence history,
/// last-streamed display, and user preferences under ~/Library/Application Support/StreamClient.
@MainActor
public final class HostStore: ObservableObject {
    public static let maxRoutesPerHost = 8

    @Published public var hosts: [PairedHost] = []
    @Published public var settings: StreamSettings = StreamSettings()

    public let baseDirectory: URL
    public let keysDirectory: URL
    private let storeURL: URL
    private let useKeychain: Bool

    public init(baseDirectory: URL? = nil, useKeychain: Bool = true) {
        let root: URL
        if let baseDirectory {
            root = baseDirectory
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
            root = appSupport.appendingPathComponent("StreamClient", isDirectory: true)
        }
        self.baseDirectory = root
        self.keysDirectory = root.appendingPathComponent("keys", isDirectory: true)
        self.storeURL = root.appendingPathComponent("store.json")
        self.useKeychain = useKeychain
        load()
    }

    public func load() {
        guard let data = try? Data(contentsOf: storeURL) else { return }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let payload = try? decoder.decode(PersistedStorePayload.self, from: data) else { return }
        self.hosts = payload.hosts
        self.settings = payload.settings
    }

    public func save() {
        do {
            try FileManager.default.createDirectory(
                at: baseDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            encoder.dateEncodingStrategy = .iso8601
            let payload = PersistedStorePayload(version: 1, hosts: hosts, settings: settings)
            let data = try encoder.encode(payload)
            try data.write(to: storeURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: storeURL.path)
        } catch {
            NSLog("HostStore.save failed: \(error.localizedDescription)")
        }
    }

    public func identityFor(hostId: Data, hostPin: Data) throws -> KeychainClientIdentity {
        let alias = KeychainClientIdentity.aliasFor(hostId: hostId, hostPin: hostPin)
        return try KeychainClientIdentity.loadOrCreate(
            alias: alias,
            useKeychain: useKeychain,
            fallbackDirectory: keysDirectory
        )
    }

    public func identityFor(host: PairedHost) throws -> KeychainClientIdentity {
        try KeychainClientIdentity.loadOrCreate(
            alias: host.keyAlias,
            useKeychain: useKeychain,
            fallbackDirectory: keysDirectory
        )
    }

    public func upsertHost(_ host: PairedHost) {
        if let idx = hosts.firstIndex(where: { $0.hostUUID == host.hostUUID }) {
            hosts[idx] = host
        } else {
            hosts.append(host)
        }
        save()
    }

    public func removeHost(_ host: PairedHost) {
        CoreBridge.clearTicketCache(hostId: host.hostIdBytes)
        KeychainClientIdentity.delete(alias: host.keyAlias, fallbackDirectory: keysDirectory)
        hosts.removeAll { $0.hostUUID == host.hostUUID }
        save()
    }

    public func recordRouteReady(hostUUID: String, host: String, port: UInt16) {
        guard let hIdx = hosts.firstIndex(where: { $0.hostUUID == hostUUID }) else { return }
        let nextSeq = (hosts[hIdx].routes.map(\.readySequence).max() ?? 0) + 1
        if let rIdx = hosts[hIdx].routes.firstIndex(where: { $0.host == host && $0.port == port }) {
            hosts[hIdx].routes[rIdx].readySequence = nextSeq
            hosts[hIdx].routes[rIdx].lastReadyAt = Date()
            save()
        }
    }

    public func recordLastDisplay(hostUUID: String, displayIdHex: String) {
        guard let hIdx = hosts.firstIndex(where: { $0.hostUUID == hostUUID }) else { return }
        hosts[hIdx].lastDisplayIdHex = displayIdHex
        save()
    }

    public func updateHostInfo(hostUUID: String, info: HostInfoSnapshot) {
        guard let hIdx = hosts.firstIndex(where: { $0.hostUUID == hostUUID }) else { return }
        if !info.name.isEmpty {
            hosts[hIdx].displayName = info.name
        }
        // Strictly monotonic authGeneration (never roll back).
        if info.authGeneration > hosts[hIdx].authGeneration {
            hosts[hIdx].authGeneration = info.authGeneration
        }
        hosts[hIdx].permissions = info.permissions
        hosts[hIdx].instanceVisibility = info.visibility
        save()
    }

    public func addRoute(to hostUUID: String, route: HostRoute) -> Bool {
        guard let hIdx = hosts.firstIndex(where: { $0.hostUUID == hostUUID }) else { return false }
        guard hosts[hIdx].routes.count < Self.maxRoutesPerHost else { return false }
        hosts[hIdx].routes.append(route)
        save()
        return true
    }

    public func updateRoutes(for hostUUID: String, routes: [HostRoute]) {
        guard let hIdx = hosts.firstIndex(where: { $0.hostUUID == hostUUID }) else { return }
        hosts[hIdx].routes = Array(routes.prefix(Self.maxRoutesPerHost))
        save()
    }
}
