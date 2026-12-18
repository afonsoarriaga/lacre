import CryptoKit
import Foundation
import LocalAuthentication

/// A key on this Mac (D10), as stored: its recovery secret sealed with HPKE to a key in this
/// Mac's Secure Enclave. Nothing here is useful on another Mac.
public struct LockedMacKey: Codable, Equatable, Sendable {
    public var version = 1
    /// The Secure Enclave key's handle. Only this Mac's Secure Enclave can use it, after Touch ID
    /// or the Mac's password.
    public var enclaveKey: Data
    /// HPKE (P256-SHA256-AES-GCM-256): the sender's encapsulated key, and the sealed secret.
    public var encapsulatedKey: Data
    public var sealed: Data
    /// Fingerprints of the main key and the encryption subkey (public).
    public var fingerprints: [String]
}

public enum MacKeyLockError: Error, Equatable, Sendable {
    /// The user cancelled Touch ID or the password.
    case cancelled
    /// This Mac has no Secure Enclave.
    case notAvailable
    case failed(String)
}

/// Locks a key on this Mac with the Secure Enclave, and unlocks it for one operation at a time
/// (D10): Touch ID (or the Mac's password) every time, nothing remembered in between.
public enum MacKeyLock {
    static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256
    static let info = Data("Lacre key on this Mac, v1".utf8)

    /// Whether this Mac can keep a key (Apple silicon, or Intel with a T2 chip).
    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// What unlocks the key, for sentences: "Touch ID or your Mac's password", or "your Mac's
    /// password" on Macs without Touch ID. The key needs user presence, which either gives.
    public static var unlockName: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .touchID ? "Touch ID or your Mac's password" : "your Mac's password"
    }

    /// Lock `key` to this Mac: a new Secure Enclave key that needs Touch ID or the Mac's
    /// password for every use. Making it asks for nothing.
    public static func lock(_ key: MacKey) throws(MacKeyLockError) -> LockedMacKey {
        guard isAvailable else { throw .notAvailable }
        var error: Unmanaged<CFError>?
        guard
            let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error)
        else { throw .failed(error.map { String(describing: $0.takeRetainedValue()) } ?? "access control") }
        do {
            let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
            return try seal(key, to: enclave.publicKey, enclaveKey: enclave.dataRepresentation)
        } catch {
            throw .failed(String(describing: error))
        }
    }

    /// Ask for Touch ID or the Mac's password, then open the key for one operation. macOS shows
    /// "Lacre is trying to {reason}.", so `reason` reads like "decrypt this message".
    public static func unlock(_ locked: LockedMacKey, reason: String) async throws(MacKeyLockError) -> MacKey {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedReason = reason
        do {
            try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch let error as LAError {
            switch error.code {
            case .userCancel, .appCancel, .systemCancel, .userFallback: throw .cancelled
            default: throw .failed(error.localizedDescription)
            }
        } catch {
            throw .failed(error.localizedDescription)
        }
        do {
            let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: locked.enclaveKey, authenticationContext: context)
            return try open(locked, with: enclave)
        } catch let error as MacKeyLockError {
            throw error
        } catch {
            throw .failed(String(describing: error))
        }
    }

    /// Seal the key's secret to `publicKey` (the Secure Enclave's; a software key in tests).
    static func seal(_ key: MacKey, to publicKey: P256.KeyAgreement.PublicKey, enclaveKey: Data) throws -> LockedMacKey {
        var secret = key.secret()
        defer { secret.resetBytes(in: 0..<secret.count) }
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: suite, info: info)
        let sealed = try sender.seal(secret)
        return LockedMacKey(
            enclaveKey: enclaveKey, encapsulatedKey: sender.encapsulatedKey, sealed: sealed,
            fingerprints: key.fingerprints())
    }

    /// Open the sealed secret with `privateKey` (the Secure Enclave's; a software key in tests).
    static func open<K: HPKEDiffieHellmanPrivateKey>(_ locked: LockedMacKey, with privateKey: K) throws -> MacKey {
        var recipient = try HPKE.Recipient(
            privateKey: privateKey, ciphersuite: suite, info: info, encapsulatedKey: locked.encapsulatedKey)
        var secret = try recipient.open(locked.sealed)
        defer { secret.resetBytes(in: 0..<secret.count) }
        guard let key = macKeyFromSecret(secret: secret), key.fingerprints() == locked.fingerprints else {
            throw MacKeyLockError.failed("The key stored on this Mac is damaged.")
        }
        return key
    }
}

/// Stores the locked key in Application Support/Lacre/mac-key.json, readable only by the user.
public struct MacKeyStore: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    public static var standard: MacKeyStore {
        MacKeyStore(url: SetupStore.directory.appending(path: "mac-key.json"))
    }

    public func load() -> LockedMacKey? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder.lacre.decode(LockedMacKey.self, from: data)
    }

    public func save(_ locked: LockedMacKey) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder.lacre.encode(locked).write(to: url, options: [.atomic, .completeFileProtection])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path(percentEncoded: false))
    }

    /// Put on a YubiKey, or a new setup: the key is no longer on this Mac.
    public func delete() throws {
        if FileManager.default.fileExists(atPath: url.path(percentEncoded: false)) {
            try FileManager.default.removeItem(at: url)
        }
    }
}

/// The work a key on this Mac does, off the main actor (decrypting a big file takes a moment).
/// Each takes a key just unlocked by ``MacKeyLock/unlock(_:reason:)``. Throws `OperationError`.
public enum MacKeys {
    public static func decrypt(_ key: MacKey, input: Data, ownKey: String, contacts: [String]) async throws
        -> OpenedMessage
    {
        try await Task.detached(priority: .userInitiated) {
            try key.decrypt(input: input, ownKey: ownKey, contacts: contacts)
        }.value
    }

    public static func write(_ key: MacKey, text: String, ownKey: String, recipients: [String], encrypt: Bool)
        async throws -> String
    {
        try await Task.detached(priority: .userInitiated) {
            try key.write(text: text, ownKey: ownKey, recipients: recipients, encrypt: encrypt)
        }.value
    }

    public static func signFile(
        _ key: MacKey, data: Data, fileName: String, ownKey: String, recipients: [String], encrypt: Bool
    ) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try key.signFile(data: data, fileName: fileName, ownKey: ownKey, recipients: recipients, encrypt: encrypt)
        }.value
    }

    public static func signEmail(
        _ key: MacKey, email: Data, ownKey: String, recipients: [String], encrypt: Bool
    ) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try key.signEmail(email: email, ownKey: ownKey, recipients: recipients, encrypt: encrypt)
        }.value
    }

    public static func signArchive(
        _ key: MacKey, archive: Data, ownKey: String, recipients: [String], encrypt: Bool
    ) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try key.signArchive(archive: archive, ownKey: ownKey, recipients: recipients, encrypt: encrypt)
        }.value
    }

    public static func editMyKey(_ key: MacKey, ownKey: String, edit: MyKeyEdit) async throws -> String {
        try await Task.detached(priority: .userInitiated) {
            try key.editKey(ownKey: ownKey, edit: edit)
        }.value
    }
}
