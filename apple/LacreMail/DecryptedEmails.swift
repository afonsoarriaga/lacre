import CryptoKit
import Foundation
import LacreCore
import MailKit

/// What Lacre decrypted or checked for Mail, kept in memory only (never on disk) while the
/// extension runs (D27). Mail asks again for each email it shows, and gets it from here; once the
/// extension quits, Mail shows the encrypted email again.
final class DecryptedEmails: @unchecked Sendable {
    static let shared = DecryptedEmails()
    private let lock = NSLock()
    private var emails: [String: Entry] = [:]

    /// What Lacre made for one email: for that exact copy of it, and how to make it again for
    /// another copy (the same email with other line endings).
    private struct Entry {
        var copy: Data
        var decoded: MEDecodedMessage
        var remake: @Sendable (Data) -> MEDecodedMessage
    }

    /// The email's hash, whatever its line endings: Mail hands over the same email with CRLF
    /// one time and LF the next.
    static func key(_ email: Data) -> String {
        hash(email.filter { $0 != UInt8(ascii: "\r") })
    }

    /// The hash of these exact bytes.
    static func hash(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// What Lacre made for `email`, for this copy of it.
    func get(_ email: Data) -> MEDecodedMessage? {
        let key = Self.key(email)
        return lock.withLock {
            guard var entry = emails[key] else { return nil }
            // Made again each time: the banner says whether you verified the signer as of now.
            entry.copy = email
            entry.decoded = entry.remake(email)
            emails[key] = entry
            return entry.decoded
        }
    }

    /// Decrypted (`result`) or not (`banner`), for `email` and any other copy of it.
    func put(_ email: Data, result: MailResult) {
        put(email) { copy in result.refitted(to: copy).decoded(outer: copy) }
    }

    func put(_ email: Data, banner: MEDecodedMessageBanner) {
        nonisolated(unsafe) let banner = banner
        put(email) { copy in
            let info = MEMessageSecurityInformation(signers: [], isEncrypted: false, signingError: nil, encryptionError: nil)
            return MEDecodedMessage(data: copy, securityInformation: info, context: copy, banner: banner)
        }
    }

    private func put(_ email: Data, remake: @escaping @Sendable (Data) -> MEDecodedMessage) {
        let entry = Entry(copy: email, decoded: remake(email), remake: remake)
        lock.withLock { emails[Self.key(email)] = entry }
    }

    /// For signed emails, checked again for each exact copy (`key` includes the contacts).
    func get(key: String) -> MEDecodedMessage? {
        lock.withLock { emails[key]?.decoded }
    }

    func put(_ decoded: MEDecodedMessage, key: String) {
        nonisolated(unsafe) let decoded = decoded
        lock.withLock { emails[key] = Entry(copy: Data(), decoded: decoded, remake: { _ in decoded }) }
    }
}

extension MailResult {
    /// The same result for another copy of the email (`RebuiltEmail.refit`).
    func refitted(to copy: Data) -> MailResult {
        var result = self
        result.email = RebuiltEmail.refit(email, to: copy)
        return result
    }

    /// In Mail's terms: the email to show, who signed it, or why the signature can't be trusted.
    /// Every email Lacre handled gets a banner saying how it turned out (UX §8a).
    func decoded(outer: Data) -> MEDecodedMessage {
        let current = signers.map { $0.asOfNow(ContactStore.standard.load()) }
        let signers = current.map { s in
            MEMessageSigner(
                emailAddresses: s.emails.map { MEEmailAddress(rawString: $0) }, signatureLabel: s.name,
                context: (try? JSONEncoder().encode(s)) ?? Data())
        }
        // A From address that isn't on the signer's key: Mail sees it too and shows its own
        // warning, which needs an error to show; without one, Mail stops.
        let error = (problem ?? fromWarning).map {
            NSError(domain: "io.github.afonsoarriaga.Lacre", code: 1, userInfo: [NSLocalizedDescriptionKey: $0])
        }
        let info = MEMessageSecurityInformation(
            signers: signers, isEncrypted: encrypted, signingError: error, encryptionError: nil)
        let title: String
        var dismissable = true
        if unknownSigner {
            title = "❓ Lacre can't check the signature yet: the signer's key isn't in your contacts."
        } else if let fromWarning {
            title = "⛔️ " + fromWarning
            dismissable = false
        } else if let problem {
            title = "⛔️ " + problem
            dismissable = false
        } else if encrypted {
            let signed = current.first.map { s in
                s.isYou ? "signed by you" : "signed by \(s.name) (\(s.verified ? "verified" : "not verified yet"))"
            }
            title = "🔓 Decrypted by Lacre · " + (signed ?? "not signed")
        } else if let s = current.first {
            title =
                s.isYou ? "✅ Signed by you"
                : s.verified ? "✅ Signed by \(s.name) · key verified" : "⚠️ Signed by \(s.name) · key not verified yet"
        } else {
            title = "✍️ This email is signed with OpenPGP."
        }
        let banner = MEDecodedMessageBanner(title: title, primaryActionTitle: "Open in Lacre", dismissable: dismissable)
        // The email, for the banner's Open in Lacre and for the note under Lacre's icon (which
        // Mail shows for every email anyway).
        return MEDecodedMessage(data: email, securityInformation: info, context: BannerAction.open(outer), banner: banner)
    }
}

/// What a banner's button does, carried with the email in the message context: Mail gives the
/// button only that. Decrypt (the email alone) or Open in Lacre (marked).
enum BannerAction {
    private static let openMark = Data("lacre-open\n".utf8)

    static func open(_ email: Data) -> Data { openMark + email }

    /// Whether the button opens Lacre, and the email.
    static func read(_ context: Data) -> (open: Bool, email: Data) {
        context.starts(with: openMark) ? (true, Data(context.dropFirst(openMark.count))) : (false, context)
    }
}

extension MailResult.Signer {
    /// The same signer with their name and whether you verified them as of now, from your
    /// contacts (you may have verified them since).
    func asOfNow(_ contacts: [Contact]) -> MailResult.Signer {
        guard !isYou, let contact = contacts.first(where: { $0.fingerprint == fingerprint }) else { return self }
        var signer = self
        signer.verified = contact.verified
        signer.name = contact.displayName
        return signer
    }
}
