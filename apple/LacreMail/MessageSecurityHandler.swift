import AppKit
import LacreCore
import MailKit
import os

private let log = Logger(subsystem: "io.github.afonsoarriaga.Lacre.Mail", category: "decode")

/// What Mail asks Lacre about each email (D27). An encrypted email shows a banner with Decrypt,
/// which sends it to the app (MailBridge): the app asks for the PIN or Touch ID, then Mail shows
/// the email decrypted. A signed one is checked at once, as no key is needed, and Mail shows who
/// signed it. Logs only the kind and size of a message, never its content.
nonisolated final class MessageSecurityHandler: NSObject, MEMessageSecurityHandler, @unchecked Sendable {
    static let shared = MessageSecurityHandler()

    // MARK: Reading

    nonisolated func decodedMessage(forMessageData data: Data) -> MEDecodedMessage? {
        if let decrypted = DecryptedEmails.shared.get(data) {
            log.info("showing what Lacre made (\(data.count) bytes, \(Self.lineEnding(data), privacy: .public))")
            return decrypted
        }
        guard let kind = OpenPGPKind(email: data) else { return nil }
        log.info("OpenPGP email (\(String(describing: kind), privacy: .public), \(data.count) bytes, \(Self.lineEnding(data), privacy: .public))")
        if kind == .signed, let checked = checkSigned(data) { return checked }
        let decrypt = kind == .encrypted && MailLink.isShared
        // Mail redraws only its main window after Decrypt (D27): an email in its own window
        // shows decrypted once opened again.
        let title =
            decrypt
            ? "🔐 Encrypted with OpenPGP · Opened in its own window? Mail won't refresh it: reopen after Decrypt."
            : kind == .encrypted ? "🔐 This email is encrypted with OpenPGP." : "✍️ This email is signed with OpenPGP."
        let banner = MEDecodedMessageBanner(
            title: title, primaryActionTitle: decrypt ? "Decrypt" : "Open in Lacre", dismissable: true)
        let info = MEMessageSecurityInformation(
            signers: [], isEncrypted: false, signingError: nil, encryptionError: nil)
        // The email itself, unchanged: Mail keeps showing it as it came, under the banner.
        return MEDecodedMessage(data: data, securityInformation: info, context: data, banner: banner)
    }

    /// A signed email, checked against you and your contacts: Mail shows only what was signed
    /// (UX §3.3a) and who signed it. Kept in memory for the same email and contacts, as Mail asks
    /// several times. `nil` if Lacre isn't set up or can't read it: Mail then shows the email as
    /// it came, with the banner.
    nonisolated private func checkSigned(_ data: Data) -> MEDecodedMessage? {
        guard let setup = SetupStore.standard.load() else { return nil }
        let contacts = ContactStore.standard.load()
        let key = "signed " + DecryptedEmails.hash(data) + " "
            // The keys themselves, not only their fingerprints: an update (a revocation, a new
            // expiry) checks the email again.
            + DecryptedEmails.hash(Data((contacts.map { $0.publicKey + ($0.verified ? "v" : "") } + [setup.publicKey]).joined().utf8))
        if let checked = DecryptedEmails.shared.get(key: key) { return checked }
        let opened: OpenedMessage
        do {
            opened = try checkSignedMessage(input: data, ownKey: setup.publicKey, contacts: contacts.map(\.publicKey))
        } catch {
            log.error("couldn't check a signed email (\(contacts.count) contacts)")
            return nil
        }
        let outcome: String =
            switch opened.signature {
            case .good: "good"
            case .unknownSigner: "unknown signer"
            case .bad: "bad"
            case .rejected: "rejected"
            case .notSigned: "not signed"
            }
        log.info("checked a signed email: \(outcome, privacy: .public), \(contacts.count) contacts")
        let checked = MailResult.make(opened, outer: data, setup: setup, contacts: contacts, encrypted: false)
            .decoded(outer: data)
        DecryptedEmails.shared.put(checked, key: key)
        return checked
    }

    /// For the logs: an email's line endings, never its content.
    nonisolated private static func lineEnding(_ data: Data) -> String {
        data.range(of: Data("\r\n".utf8)) != nil ? "CRLF" : "LF"
    }

    /// Decrypt: the app asks for the PIN or Touch ID and answers with the email (MailBridge).
    /// Mail then asks again and gets it from memory. A problem shows in the banner instead.
    nonisolated private static func decrypt(_ email: Data) {
        Thread.detachNewThread {
            let reply = MailBridge.decrypt(email) { bringLacreForward() }
            switch reply {
            case .decrypted(let result)?:
                DecryptedEmails.shared.put(email, result: result)
                log.info("decrypted by the app (\(email.count) bytes, \(Self.lineEnding(email), privacy: .public))")
            case .failed(let reason)?:
                DecryptedEmails.shared.put(
                    email, banner: MEDecodedMessageBanner(title: reason, primaryActionTitle: "Decrypt", dismissable: true))
                log.info("the app couldn't decrypt")
            case .cancelled?:
                log.info("cancelled")
            case .signed?, nil:
                log.error("no answer from the app")
            }
            // MailKit calls the completion handler even when none is given: pass one, or it crashes.
            MEExtensionManager.reloadVisibleMessages { _ in }
        }
    }

    nonisolated func primaryActionClicked(forMessageContext context: Data, completionHandler: @escaping (MEExtensionViewController?) -> Void) {
        // Decrypt needs the app group (a build signed with an Apple certificate); without it,
        // Open in Lacre.
        let (open, email) = BannerAction.read(context)
        if !open, OpenPGPKind(email: email) == .encrypted, MailLink.isShared {
            // No panel in Mail (it can't close itself): the app asks for the PIN.
            completionHandler(nil)
            Self.decrypt(email)
        } else {
            Self.open(email)
            completionHandler(nil)
        }
    }

    /// Open in Lacre: hands the email to the app as a file, as if dropped on its window.
    nonisolated static func open(_ email: Data) {
        removeOldCopies()
        do {
            let folder = MailLink.fromMail.appending(path: UUID().uuidString)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let file = folder.appending(path: EmailSubject.fileName(email))
            try email.write(to: file)
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            NSWorkspace.shared.open([file], withApplicationAt: lacreApp, configuration: config) { _, error in
                if let error { log.error("Couldn't open Lacre: \(error.localizedDescription, privacy: .public)") }
            }
        } catch {
            log.error("Couldn't save the email: \(error.localizedDescription, privacy: .public)")
        }
    }

    /// Copies handed to Lacre (MailLink.fromMail) are removed after a minute, once Lacre has read
    /// them. The email is already in Mail's store as it came (encrypted, or signed in clear), so
    /// a copy adds nothing new.
    nonisolated private static func removeOldCopies() {
        let fm = FileManager.default
        let old = Date.now.addingTimeInterval(-60)
        for folder in (try? fm.contentsOfDirectory(at: MailLink.fromMail, includingPropertiesForKeys: [.creationDateKey])) ?? [] {
            let created = (try? folder.resourceValues(forKeys: [.creationDateKey]).creationDate) ?? .distantPast
            if created < old { try? fm.removeItem(at: folder) }
        }
    }

    /// Starts Lacre, or brings it forward: an app can't come forward by itself while you're in
    /// Mail, but your click in Mail can bring it.
    nonisolated static func bringLacreForward() {
        let config = NSWorkspace.OpenConfiguration()
        config.activates = true
        NSWorkspace.shared.openApplication(at: lacreApp, configuration: config)
    }

    /// Lacre.app, which contains this extension (Lacre.app/Contents/PlugIns/LacreMail.appex).
    nonisolated private static var lacreApp: URL {
        Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    // MARK: Panels

    /// Clicking "Signed (…)" in Mail. Never `nil`: Mail then waits for ever.
    nonisolated func extensionViewController(signers messageSigners: [MEMessageSigner]) -> MEExtensionViewController? {
        // Whether you verified them as of now: you may have since the email was decrypted.
        let contacts = ContactStore.standard.load()
        let signers = messageSigners.compactMap { SignerInfo(context: $0.context) }.map { $0.asOfNow(contacts) }
        return SignerViewController.make(signers.map(PanelItem.signer))
    }

    /// Clicking Lacre's icon in an email's header. Never `nil` either.
    nonisolated func extensionViewController(messageContext context: Data) -> MEExtensionViewController? {
        let email = BannerAction.read(context).email
        let kind = OpenPGPKind(email: email)
        // What Lacre made: Mail shows a decrypted email as encrypted (a failure keeps the email
        // as it came); a checked signed email, with its signers or problem.
        let made = DecryptedEmails.shared.get(email)
        let item: PanelItem =
            if kind == .encrypted, made?.securityInformation.isEncrypted == true {
                .decrypted
            } else if kind == .encrypted {
                .encrypted
            } else if kind == .signed, let checked = checkSigned(email) {
                // As the signature turned out: good (Mail's Security line says who), or not.
                // Unknown signer: no signer, and its ❓ banner; a bad or rejected signature: no
                // signer, and a ⛔️ banner.
                checked.securityInformation.signers.isEmpty
                    ? (checked.banner?.title.hasPrefix("❓") == true ? .unknownSigner : .signatureProblem(checked.securityInformation.signingError))
                    : checked.securityInformation.signingError == nil ? .checked : .signatureProblem(checked.securityInformation.signingError)
            } else if kind == .signed {
                .signed
            } else {
                .about
            }
        return SignerViewController.make([item])
    }
}
