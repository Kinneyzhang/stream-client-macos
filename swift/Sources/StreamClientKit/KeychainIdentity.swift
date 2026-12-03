import CryptoKit
import Foundation
import Security

/// Canonical 27-byte DER SubjectPublicKeyInfo prefix for uncompressed ECDSA P-256.
private let p256SPKIPrefix: [UInt8] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
]

/// ECDSA P-256 client identity backed by macOS Keychain (with 0600 file fallback for headless tests).
/// Emits exact 91-byte canonical DER SPKI and Low-S canonical DER signatures required by stream-host.
public final class KeychainClientIdentity: ClientIdentitySigner, @unchecked Sendable {
    public static let keychainService = "dev.stream.macos-client.identity.v1"

    public let alias: String
    public let spkiDER: Data
    private let privateKey: P256.Signing.PrivateKey

    public init(alias: String, privateKey: P256.Signing.PrivateKey) {
        self.alias = alias
        self.privateKey = privateKey
        let x963 = privateKey.publicKey.x963Representation // 65 bytes: 0x04 || X(32) || Y(32)
        var spki = Data(capacity: 91)
        spki.append(contentsOf: p256SPKIPrefix)
        spki.append(x963.dropFirst())
        self.spkiDER = spki
    }

    /// Deterministic alias matching the per-(hostId, hostPin) binding model.
    public static func aliasFor(hostId: Data, hostPin: Data) -> String {
        var input = Data("Artemis-Client-Credential-v1".utf8)
        input.append(hostId)
        input.append(hostPin)
        let digest = CoreBridge.sha256(input).hexString
        return "artemis-sunshine-v1-\(digest)"
    }

    public static func loadOrCreate(
        alias: String,
        useKeychain: Bool = true,
        fallbackDirectory: URL? = nil
    ) throws -> KeychainClientIdentity {
        if useKeychain, let raw = loadFromKeychain(account: alias),
           let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) {
            return KeychainClientIdentity(alias: alias, privateKey: key)
        }
        if let dir = fallbackDirectory, let raw = loadFromFile(alias: alias, dir: dir),
           let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) {
            return KeychainClientIdentity(alias: alias, privateKey: key)
        }

        let newKey = P256.Signing.PrivateKey()
        let raw = newKey.rawRepresentation
        var persisted = false
        if useKeychain {
            persisted = saveToKeychain(account: alias, secret: raw)
        }
        if !persisted, let dir = fallbackDirectory {
            try saveToFile(alias: alias, secret: raw, dir: dir)
        }
        return KeychainClientIdentity(alias: alias, privateKey: newKey)
    }

    public static func delete(alias: String, fallbackDirectory: URL? = nil) {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: keychainService,
            kSecAttrAccount: alias,
        ]
        SecItemDelete(query as CFDictionary)
        if let dir = fallbackDirectory {
            let fileURL = dir.appendingPathComponent("\(alias).key")
            try? FileManager.default.removeItem(at: fileURL)
        }
    }

    public func signLowSDER(_ transcript: Data) throws -> Data {
        let sig = try privateKey.signature(for: transcript)
        return try CoreBridge.normalizeP256DERSignature(sig.derRepresentation)
    }

    private static func loadFromKeychain(account: String) -> Data? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: keychainService,
            kSecAttrAccount: account,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var out: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        guard status == errSecSuccess, let data = out as? Data, data.count == 32 else {
            return nil
        }
        return data
    }

    private static func saveToKeychain(account: String, secret: Data) -> Bool {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: keychainService,
            kSecAttrAccount: account,
        ]
        SecItemDelete(query as CFDictionary)
        let attrs: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: keychainService,
            kSecAttrAccount: account,
            kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData: secret,
        ]
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    private static func loadFromFile(alias: String, dir: URL) -> Data? {
        let url = dir.appendingPathComponent("\(alias).key")
        guard let data = try? Data(contentsOf: url), data.count == 32 else { return nil }
        return data
    }

    private static func saveToFile(alias: String, secret: Data, dir: URL) throws {
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let url = dir.appendingPathComponent("\(alias).key")
        try secret.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}
