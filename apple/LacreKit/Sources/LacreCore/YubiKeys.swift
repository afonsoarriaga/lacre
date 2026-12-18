import Foundation

/// Async wrappers for core calls that block on the YubiKey (PC/SC).
/// The generated bindings are synchronous; never call them on the main actor.
public enum YubiKeys {
    /// Scan readers and read each YubiKey's status. Read-only: SELECT and GET DATA, no PIN.
    public static func scan() async throws -> [ReaderState] {
        try await Task.detached(priority: .userInitiated) {
            try scanYubikeys()
        }.value
    }

    /// Change the PIN: exactly one attempt (UX §6). Throws `PinChangeError`.
    ///
    /// The PIN strings are handed straight to Rust, which zeroizes its copies. Callers should
    /// drop theirs as soon as this returns.
    public static func changePin(ident: String, current: String, new: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.changePin(ident: ident, current: current, new: new)
        }.value
    }

    /// Make the YubiKey forget an earlier PIN entry, like unplugging it. Throws `LockError`.
    public static func lock(reader: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            try lockYubikey(reader: reader)
        }.value
    }
}

extension YubiKeyInfo {
    /// Last four digits of the serial number, as shown in the UI ("ending in 1234").
    public var serialSuffix: String {
        String(String(serial).suffix(4))
    }

    /// What to call this model: "YubiKey 5" from the firmware version; "Ledger", "Nitrokey",
    /// "Security Key" for others.
    public var modelName: String {
        guard deviceName.kind == .yubiKey, manufacturer.hasPrefix("Yubico"),
            let major = firmware?.split(separator: ".").first
        else { return deviceName.title }
        return "YubiKey \(major)"
    }

    /// Fingerprints of the keys Lacre uses (signing, decryption), for matching the user's key.
    public var keyFingerprints: [String] {
        [signing.key?.fingerprint, decryption.key?.fingerprint].compactMap { $0 }
    }

    /// The card's login data, if it is an email address (used for the WKD lookup).
    public var loginEmail: String? {
        guard let login, login.contains("@"), !login.contains(" ") else { return nil }
        return login
    }

    /// The cardholder's name as people write it: cards store "Silva<<Ana" for "Ana Silva".
    public var cardholderDisplayName: String? {
        guard let raw = cardholderName?.trimmingCharacters(in: .whitespaces), !raw.isEmpty else { return nil }
        let parts = raw.components(separatedBy: "<<").map { $0.replacingOccurrences(of: "<", with: " ") }
        let name = parts.count == 2 ? "\(parts[1]) \(parts[0])" : parts.joined(separator: " ")
        return name.trimmingCharacters(in: .whitespaces)
    }

    /// Whether it holds the keys Lacre needs.
    public var hasKeys: Bool {
        decryption.key != nil || signing.key != nil
    }
}
