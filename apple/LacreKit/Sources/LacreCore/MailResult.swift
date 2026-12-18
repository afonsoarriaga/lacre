import Foundation

/// An email as Lacre read it, for Mail (D27): rebuilt to show only what was encrypted or signed
/// (RebuiltEmail), and who signed it in words. Made by the app after you decrypt (with the PIN
/// or Touch ID), or by the extension for a signed email; Mail's extension turns it into Mail's
/// security information.
public struct MailResult: Codable, Sendable {
    public struct Signer: Codable, Sendable {
        public var name: String
        public var emails: [String]
        public var fingerprint: String
        public var isYou: Bool
        public var verified: Bool
        /// The email's From address, to say whose key it is in Mail's panel (UX §8a).
        public var sender: String? = nil

        /// The address the panel names: the sender's when it's on the key, else the key's own.
        public var address: String { senderOnKey ? sender ?? emails.first ?? name : emails.first ?? name }

        /// The From address is on the key (or there's none to compare).
        public var senderOnKey: Bool {
            guard let sender else { return true }
            return emails.contains { $0.caseInsensitiveCompare(sender) == .orderedSame }
        }
    }

    public var email: Data
    public var signers: [Signer]
    /// Why the signature can't be trusted, in a sentence.
    public var problem: String?
    /// The signer's key isn't in your contacts.
    public var unknownSigner: Bool
    /// The From address isn't on the signer's key (UX §8a), in a sentence.
    public var fromWarning: String?
    public var encrypted: Bool

    public static func make(
        _ opened: OpenedMessage, outer: Data, setup: SetupRecord, contacts: [Contact], encrypted: Bool
    ) -> MailResult {
        var signers: [Signer] = []
        var problem: String?
        var unknown = false
        var fromWarning: String?
        switch opened.signature {
        case .notSigned:
            break
        case .good(let signer, _, _):
            var who = describe(signer, setup: setup, contacts: contacts)
            who.sender = opened.email?.from.compactMap(\.email).first
            signers = [who]
            fromWarning = Self.fromWarning(opened.email, who: who)
        case .rejected(let signer, _, _, let reason):
            let who = describe(signer, setup: setup, contacts: contacts)
            problem = "Lacre doesn't accept \(who.isYou ? "your" : who.name + "'s") signature: \(rejection(reason)) Don't trust it."
        case .bad:
            problem = "The email was changed after it was signed, or the signature is damaged. Don't trust it."
        case .unknownSigner:
            unknown = true
            problem = "It was signed with a key that isn't in your Lacre contacts, so Lacre can't check it yet."
        }
        return MailResult(
            email: RebuiltEmail.make(opened, outer: outer), signers: signers, problem: problem,
            unknownSigner: unknown, fromWarning: fromWarning, encrypted: encrypted)
    }

    /// The same check as Lacre's window: every From address must be on the signer's key.
    private static func fromWarning(
        _ email: EmailContent?, who: Signer
    ) -> String? {
        let from = email?.from.compactMap(\.email) ?? []
        guard let address = from.first(where: { address in
            !who.emails.contains { $0.caseInsensitiveCompare(address) == .orderedSame }
        }) else { return nil }
        return "Key mismatch: key associated with \(who.emails.first ?? who.name), not the sender \(address)."
    }

    /// The signer, with every address on their key: Mail checks the From address against these
    /// itself, and must come to the same answer as `fromWarning`.
    private static func describe(_ signer: LacreCore.Signer, setup: SetupRecord, contacts: [Contact]) -> Signer {
        switch signer {
        case .you:
            return Signer(
                name: setup.name ?? setup.email ?? "You",
                emails: publicKeys(data: Data(setup.publicKey.utf8)).first?.emails ?? [setup.email].compactMap { $0 },
                fingerprint: setup.fingerprint, isYou: true, verified: true)
        case .contact(let index):
            guard Int(index) < contacts.count else {
                return Signer(name: "Someone", emails: [], fingerprint: "", isYou: false, verified: false)
            }
            let contact = contacts[Int(index)]
            return Signer(
                name: contact.displayName, emails: contact.key.emails, fingerprint: contact.fingerprint, isYou: false,
                verified: contact.verified)
        }
    }

    private static func rejection(_ reason: SignatureProblem) -> String {
        switch reason {
        case .notOnAMessage: "it isn't a signature on a message."
        case .weak: "it was made with an algorithm that's no longer safe."
        case .revoked: "it was made with a revoked key."
        case .keyExpired: "it's dated after the key expired."
        case .signatureExpired: "the signature itself has expired."
        case .badDate: "its date can't be right."
        case .ambiguous: "more than one key you have contains the key that made it."
        }
    }
}
