import Foundation

public struct HostRoute: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: UUID
    public var label: String
    public var host: String
    public var port: UInt16
    public var enabled: Bool
    public var priority: Int
    public var readySequence: UInt64
    public var lastReadyAt: Date?

    public init(
        id: UUID = UUID(),
        label: String = "Default",
        host: String,
        port: UInt16 = 47990,
        enabled: Bool = true,
        priority: Int = 0,
        readySequence: UInt64 = 0,
        lastReadyAt: Date? = nil
    ) {
        self.id = id
        self.label = label
        self.host = host
        self.port = port
        self.enabled = enabled
        self.priority = priority
        self.readySequence = readySequence
        self.lastReadyAt = lastReadyAt
    }
}

public struct PairedHost: Codable, Identifiable, Equatable, Sendable {
    public var id: String { hostUUID }
    public var hostIdHex: String
    public var hostUUID: String
    public var hostPinHex: String
    public var principalIdHex: String
    public var keyAlias: String
    public var displayName: String
    public var credentialEpoch: UInt64
    public var authGeneration: UInt64
    public var permissions: UInt64
    public var instanceVisibility: UInt8
    public var routes: [HostRoute]
    public var lastDisplayIdHex: String?
    public var createdAt: Date

    public var hostIdBytes: Data { Data(hexString: hostIdHex) ?? Data() }
    public var hostPinBytes: Data { Data(hexString: hostPinHex) ?? Data() }
    public var principalIdBytes: Data { Data(hexString: principalIdHex) ?? Data() }

    public var canSendInput: Bool { (permissions & (1 << 3)) != 0 }
    public var canViewDisplays: Bool { (permissions & (1 << 4)) != 0 }

    /// Ordered routes for Happy-Eyeballs racing: highest readySequence first, then priority.
    public var orderedEnabledRoutes: [HostRoute] {
        routes
            .filter { $0.enabled && !$0.host.isEmpty && $0.port > 0 }
            .sorted { lhs, rhs in
                if lhs.readySequence != rhs.readySequence {
                    return lhs.readySequence > rhs.readySequence
                }
                if lhs.priority != rhs.priority {
                    return lhs.priority < rhs.priority
                }
                return lhs.id.uuidString < rhs.id.uuidString
            }
    }

    public init(
        hostId: Data,
        hostUUID: String,
        hostPin: Data,
        principalId: Data,
        keyAlias: String,
        displayName: String,
        credentialEpoch: UInt64,
        authGeneration: UInt64,
        permissions: UInt64,
        instanceVisibility: UInt8,
        routes: [HostRoute],
        lastDisplayIdHex: String? = nil,
        createdAt: Date = Date()
    ) {
        self.hostIdHex = hostId.hexString
        self.hostUUID = hostUUID
        self.hostPinHex = hostPin.hexString
        self.principalIdHex = principalId.hexString
        self.keyAlias = keyAlias
        self.displayName = displayName
        self.credentialEpoch = credentialEpoch
        self.authGeneration = authGeneration
        self.permissions = permissions
        self.instanceVisibility = instanceVisibility
        self.routes = routes
        self.lastDisplayIdHex = lastDisplayIdHex
        self.createdAt = createdAt
    }
}

public struct ParsedPairingInvitation: Equatable, Sendable {
    public let hostId: Data
    public let hostUUID: String
    public let hostHint: String?
    public let port: UInt16
    public let hostPin: Data

    public var fingerprintShort: String {
        let hex = hostPin.hexString.uppercased()
        return stride(from: 0, to: min(hex.count, 32), by: 4)
            .map { i in
                let start = hex.index(hex.startIndex, offsetBy: i)
                let end = hex.index(start, offsetBy: min(4, hex.distance(from: start, to: hex.endIndex)))
                return String(hex[start..<end])
            }
            .joined(separator: ":")
    }
}

public struct DisplayTarget: Identifiable, Equatable, Hashable, Sendable {
    public var id: String { displayIdHex }
    public let displayId: Data
    public let displayIdHex: String
    public let name: String
    public let width: UInt32
    public let height: UInt32
    public let refreshNum: UInt32
    public let refreshDen: UInt32
    public let originX: Int32
    public let originY: Int32
    public let flags: UInt32

    public var isPrimary: Bool { (flags & 1) != 0 }
    public var isHDRReady: Bool { (flags & 2) != 0 }
    public var isActive: Bool { (flags & 4) != 0 }
    public var isVirtual: Bool { (flags & 8) != 0 }

    public var refreshHz: Double {
        guard refreshDen > 0 else { return 0 }
        return Double(refreshNum) / Double(refreshDen)
    }

    public var subtitle: String {
        if isVirtual {
            return "On-demand virtual display (adapts to Mac window / monitor)"
        }
        let hz = refreshHz > 0 ? String(format: "%.0f Hz", refreshHz) : "?"
        let hdr = isHDRReady ? " · HDR10" : ""
        let prim = isPrimary ? " · Primary" : ""
        return "\(width)×\(height) @ \(hz)\(hdr)\(prim)"
    }
}

public struct DisplayCatalog: Equatable, Sendable {
    public let revision: UInt64
    public let selectedExtensions: UInt64
    public let displays: [DisplayTarget]

    public var supportsSeparateCursor: Bool { (selectedExtensions & (1 << 13)) != 0 }
    public var supportsVirtualDisplay: Bool { (selectedExtensions & (1 << 14)) != 0 }
}

public struct HostInfoSnapshot: Equatable, Sendable {
    public let hostId: Data
    public let name: String
    public let version: String
    public let port: UInt16
    public let negotiatedCaps: UInt64
    public let maxSessions: UInt32
    public let availableSessions: UInt32
    public let permissions: UInt64
    public let authGeneration: UInt64
    public let visibility: UInt8
}

public enum KeyMappingPreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case macOSNative = "macos_native"
    case swapCmdCtrl = "swap_cmd_ctrl"
    case cmdToCtrlOnly = "cmd_to_ctrl_only"
    case linuxMetaDirect = "linux_meta_direct"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .macOSNative: return "Direct (Cmd → Super, Ctrl → Ctrl)"
        case .swapCmdCtrl: return "Swap Cmd ↔ Ctrl (Linux desktop friendly)"
        case .cmdToCtrlOnly: return "Map Cmd → Ctrl (Ctrl stays Ctrl)"
        case .linuxMetaDirect: return "Direct + Swap Option/Cmd (PC keyboard layout)"
        }
    }
}

public enum VirtualDisplaySizingMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case windowBackingPixels = "window_backing"
    case monitorNativeMode = "monitor_native"
    case fixedPreference = "fixed_preference"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .windowBackingPixels: return "Match Stream Window (Retina pixels)"
        case .monitorNativeMode: return "Match Current Mac Display Mode"
        case .fixedPreference: return "Use Preferred Resolution & FPS"
        }
    }
}

public struct StreamSettings: Codable, Equatable, Sendable {
    public var preferredWidth: UInt16 = 1920
    public var preferredHeight: UInt16 = 1080
    public var preferredFPS: UInt32 = 60
    public var bitrateKbps: UInt32 = 20_000
    public var preferHEVC: Bool = true
    public var enableHDR10: Bool = true
    public var enableAudio: Bool = true
    public var enableMicrophone: Bool = false
    public var micBitrateBps: Int32 = 64_000
    public var enable0RTT: Bool = true
    public var enableRouteMigration: Bool = true
    public var enableSystemShortcutCapture: Bool = false
    public var showStatsOverlay: Bool = false
    public var keyMappingPreset: KeyMappingPreset = .macOSNative
    public var virtualDisplaySizing: VirtualDisplaySizingMode = .windowBackingPixels
    public var clientName: String = Host.current().localizedName ?? "Mac"

    public init() {}
}

public struct VideoProfileInfo: Equatable, Sendable {
    public let codec: UInt16
    public let profileIDC: UInt16
    public let bitDepth: UInt8
    public let chroma: UInt8
    public let dynamicRange: UInt8
    public let width: UInt16
    public let height: UInt16
    public let fpsNum: UInt32
    public let fpsDen: UInt32
    public let bitrateKbps: UInt32
    public let initialFecPct: UInt8
    public let maxFecPct: UInt8
    public let generation: UInt32
    public let wireId: UInt32

    public var isHEVC: Bool { codec == 2 }
    public var isHDR10: Bool { dynamicRange == 1 || bitDepth == 10 }
    public var codecLabel: String {
        if isHEVC {
            return isHDR10 ? "HEVC Main 10 (HDR10)" : "HEVC Main"
        }
        return "H.264"
    }
}

public struct RemoteCursorPayload: Sendable {
    public let wireId: UInt32
    public let sourceWidth: UInt32
    public let sourceHeight: UInt32
    public let x: Int32
    public let y: Int32
    public let hasShape: Bool
    public let logicalWidth: UInt16
    public let logicalHeight: UInt16
    public let hotX: Int32
    public let hotY: Int32
    public let bitmapWidth: UInt16
    public let bitmapHeight: UInt16
    public let bgra: Data?
}

public struct StreamStatsSnapshot: Equatable, Sendable {
    public var rttMs: Double = 0
    public var dgramMaxSize: UInt16 = 0
    public var videoFramesReceived: UInt64 = 0
    public var videoFecRecovered: UInt64 = 0
    public var videoIdrRequests: UInt64 = 0
    public var audioBlocksEmitted: UInt64 = 0
    public var audioFecRecovered: UInt64 = 0
    public var audioConcealed: UInt64 = 0
    public var micPacketsSent: UInt64 = 0
    public var isResumed0RTT: Bool = false
    public var activeRouteIndex: Int32 = -1
    public var negotiatedCaps: UInt64 = 0
    public var selectedExtensions: UInt64 = 0
    public var permissions: UInt64 = 0
}

public enum SessionPhase: Equatable, Sendable {
    case disconnected
    case connecting
    case admitted
    case streaming
    case switching
    case error(String)
}

public extension Data {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init?(hexString: String) {
        let chars = Array(hexString)
        guard chars.count % 2 == 0 else { return nil }
        var data = Data(capacity: chars.count / 2)
        for i in stride(from: 0, to: chars.count, by: 2) {
            guard let byte = UInt8(String(chars[i...i + 1]), radix: 16) else { return nil }
            data.append(byte)
        }
        self = data
    }
}
