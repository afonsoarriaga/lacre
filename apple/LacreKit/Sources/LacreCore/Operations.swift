import Foundation

/// Relays "touch your YubiKey" from the Rust core (a background thread) to the app.
public final class PromptRelay: YubiKeyPrompts {
    private let onTouch: @Sendable () -> Void

    public init(onTouch: @escaping @Sendable () -> Void) {
        self.onTouch = onTouch
    }

    public func touchNeeded() {
        onTouch()
    }
}

extension YubiKeys {
    /// Decrypt on the YubiKey: one PIN attempt, then it is locked again. Throws
    /// `OperationError`. The PIN goes straight to Rust, which zeroizes its copy.
    public static func decrypt(
        ident: String, pin: String, input: Data, ownKey: String, contacts: [String],
        onTouch: @escaping @Sendable () -> Void
    ) async throws -> OpenedMessage {
        try await Task.detached(priority: .userInitiated) {
            try decryptMessage(
                ident: ident, pin: pin, input: input, ownKey: ownKey, contacts: contacts,
                prompts: PromptRelay(onTouch: onTouch))
        }.value
    }

    /// With `encrypt`: encrypt to `recipients` and you (just you if none), signed on the
    /// YubiKey. Without: sign only. One PIN attempt, then it is locked again. Throws
    /// `OperationError`.
    public static func write(
        ident: String, pin: String, text: String, ownKey: String, recipients: [String],
        encrypt: Bool, onTouch: @escaping @Sendable () -> Void
    ) async throws -> String {
        try await Task.detached(priority: .userInitiated) {
            try writeMessage(
                ident: ident, pin: pin, text: text, ownKey: ownKey, recipients: recipients,
                encrypt: encrypt, prompts: PromptRelay(onTouch: onTouch))
        }.value
    }

    /// A file on the YubiKey: with `encrypt`, a signed `.gpg`; without, a detached `.sig`.
    public static func signFile(
        ident: String, pin: String, data: Data, fileName: String, ownKey: String,
        recipients: [String], encrypt: Bool, onTouch: @escaping @Sendable () -> Void
    ) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.signFile(
                ident: ident, pin: pin, data: data, fileName: fileName, ownKey: ownKey,
                recipients: recipients, encrypt: encrypt, prompts: PromptRelay(onTouch: onTouch))
        }.value
    }

    /// An email from Apple Mail: signed on the YubiKey and, with `encrypt`, encrypted. One PIN
    /// attempt.
    public static func signEmail(
        ident: String, pin: String, email: Data, ownKey: String, recipients: [String], encrypt: Bool,
        onTouch: @escaping @Sendable () -> Void
    ) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.signEmail(
                ident: ident, pin: pin, email: email, ownKey: ownKey, recipients: recipients, encrypt: encrypt,
                prompts: PromptRelay(onTouch: onTouch))
        }.value
    }

    /// An archive from `makeArchive` (several files, or a message with files): signed on the
    /// YubiKey and, with `encrypt`, encrypted. One PIN attempt.
    public static func signArchive(
        ident: String, pin: String, archive: Data, ownKey: String, recipients: [String], encrypt: Bool,
        onTouch: @escaping @Sendable () -> Void
    ) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.signArchive(
                ident: ident, pin: pin, archive: archive, ownKey: ownKey, recipients: recipients,
                encrypt: encrypt, prompts: PromptRelay(onTouch: onTouch))
        }.value
    }

    /// Make your public key from the keys on the YubiKey (setup, when it can't be found), for
    /// "Name <email>", valid until `expiresAt`. One PIN attempt. Returns the key, armored.
    /// Throws `OperationError`.
    public static func makeMyKey(
        ident: String, pin: String, userId: String, expiresAt: Date, onTouch: @escaping @Sendable () -> Void
    ) async throws -> String {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.makeMyKey(
                ident: ident, pin: pin, userId: userId, expiresAt: expiresAt, prompts: PromptRelay(onTouch: onTouch))
        }.value
    }

    /// Change your key (renew, add or retire an email), signed on the YubiKey. One PIN
    /// attempt. Returns your updated public key. Throws `OperationError`.
    public static func editMyKey(
        ident: String, pin: String, ownKey: String, edit: MyKeyEdit, onTouch: @escaping @Sendable () -> Void
    ) async throws -> String {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.editMyKey(
                ident: ident, pin: pin, ownKey: ownKey, edit: edit, prompts: PromptRelay(onTouch: onTouch))
        }.value
    }
}
