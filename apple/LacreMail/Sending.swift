import AppKit
import LacreCore
import MailKit
import os

private let log = Logger(subsystem: "io.github.afonsoarriaga.Lacre.Mail", category: "send")

/// Sending from Mail (D27): Mail's lock (encrypt) and seal (sign) in the compose window. The
/// lock is there when every recipient is in Lacre's contacts with a key that can be encrypted
/// to; the seal when Lacre is set up. Encrypting alone needs no key and is done here; signing
/// goes to the app, which asks for the PIN or Touch ID. Logs never hold the email.
extension MessageSecurityHandler {
    /// Who the email can be encrypted to, and who not.
    private struct Plan {
        var setup: SetupRecord?
        /// Contacts to encrypt to (you aren't among them: you're always added).
        var recipients: [Contact] = []
        /// Recipients with no key in Lacre that can be encrypted to, or several.
        var missing: [MEEmailAddress] = []
        /// Bcc recipients: an encrypted email names the keys it was encrypted to, so everyone
        /// would see who was Bcc'd. No lock with Bcc (security review, 2026-12).
        var bcc: [MEEmailAddress] = []
        var count = 0

        var canSign: Bool { setup != nil && MailLink.isShared }
        var canEncrypt: Bool { setup != nil && count > 0 && missing.isEmpty && bcc.isEmpty }

        init(_ message: MEMessage) {
            guard let setup = SetupStore.standard.load() else { return }
            self.setup = setup
            let contacts = ContactStore.standard.load()
            let yours = publicKeys(data: Data(setup.publicKey.utf8)).first?.emails ?? [setup.email].compactMap { $0 }
            func same(_ a: String, _ b: String) -> Bool { a.caseInsensitiveCompare(b) == .orderedSame }
            bcc = message.bccAddresses
            for address in message.allRecipientAddresses {
                count += 1
                let email = address.addressString ?? address.rawString
                if yours.contains(where: { same($0, email) }) { continue }
                // One key per address: the verified one, or the only one. Several keys for an
                // address and none or several verified: Lacre doesn't guess.
                let keys = contacts.filter { $0.canEncrypt && $0.emails.contains { same($0, email) } }
                let verified = keys.filter(\.verified)
                let contact = verified.count == 1 ? verified[0] : verified.isEmpty && keys.count == 1 ? keys[0] : nil
                if let contact {
                    if !recipients.contains(where: { $0.fingerprint == contact.fingerprint }) { recipients.append(contact) }
                } else {
                    missing.append(address)
                }
            }
        }
    }

    nonisolated func getEncodingStatus(
        for message: MEMessage, composeContext: MEComposeContext,
        completionHandler: @escaping (MEOutgoingMessageEncodingStatus) -> Void
    ) {
        let plan = Plan(message)
        completionHandler(
            MEOutgoingMessageEncodingStatus(
                canSign: plan.canSign, canEncrypt: plan.canEncrypt, securityError: nil,
                addressesFailingEncryption: plan.missing + plan.bcc))
    }

    nonisolated func encode(
        _ message: MEMessage, composeContext: MEComposeContext,
        completionHandler: @escaping (MEMessageEncodingResult) -> Void
    ) {
        nonisolated(unsafe) let done = completionHandler
        let sign = composeContext.shouldSign
        let encrypt = composeContext.shouldEncrypt
        // Mail also asks while you write, each time it saves the draft: only Send is signed or
        // encrypted. Drafts are Mail's (D27).
        log.info("encode asked (state \(message.state.rawValue), sign: \(sign), encrypt: \(encrypt))")
        guard sign || encrypt, message.state != .draft else {
            done(MEMessageEncodingResult(encodedMessage: nil, signingError: nil, encryptionError: nil))
            return
        }
        let plan = Plan(message)
        guard let email = message.rawData, let setup = plan.setup else {
            done(Self.failed("Set up Lacre first: open Lacre and follow the steps.", signing: sign))
            return
        }
        if encrypt, !plan.bcc.isEmpty {
            done(Self.failed("Lacre doesn't encrypt emails with Bcc: everyone would see who got it. Send it to them separately.", signing: false))
            return
        }
        if encrypt, !plan.canEncrypt {
            let names = plan.missing.map { $0.addressString ?? $0.rawString }
            done(Self.failed("Lacre has no key it can use for \(names.formatted(.list(type: .and))).", signing: false))
            return
        }
        guard sign else {
            // Encrypting alone: no key needed, so no PIN and no Lacre window.
            do {
                let out = try encryptEmail(email: email, ownKey: setup.publicKey, recipients: plan.recipients.map(\.publicKey))
                log.info("encrypted (\(out.count) bytes)")
                done(Self.encoded(out, like: email, signed: false, encrypted: true))
            } catch {
                done(Self.failed("Lacre couldn't encrypt this email.", signing: false))
            }
            return
        }
        let encryptTo = encrypt ? plan.recipients.map(\.fingerprint) : nil
        Thread.detachNewThread {
            switch MailBridge.sign(email, encryptTo: encryptTo, open: { Self.bringLacreForward() }) {
            case .signed(let out)?:
                log.info("signed by the app (\(out.count) bytes, encrypted: \(encrypt))")
                done(Self.encoded(out, like: email, signed: true, encrypted: encrypt))
            case .failed(let reason)?:
                done(Self.failed(reason, signing: true))
            case .cancelled?:
                done(Self.failed("Not sent: signing was cancelled in Lacre.", signing: true))
            case .decrypted?, nil:
                log.error("no answer from the app")
                done(Self.failed("Lacre didn't answer. Open Lacre, then send again.", signing: true))
            }
        }
    }

    /// The email for Mail, with the line endings of the one Mail handed over: Mail reads its own
    /// headers back from it (its document ID, to queue it), and with other line endings finds
    /// none and stops. Signatures are over CRLF whatever the email's line endings (RFC 3156).
    nonisolated private static func encoded(_ data: Data, like email: Data, signed: Bool, encrypted: Bool) -> MEMessageEncodingResult {
        let lf = email.range(of: Data("\r\n".utf8)) == nil
        let out = lf ? Data(String(decoding: data, as: UTF8.self).replacingOccurrences(of: "\r\n", with: "\n").utf8) : data
        log.info("encoded (\(lf ? "LF" : "CRLF", privacy: .public))")
        return MEMessageEncodingResult(
            encodedMessage: MEEncodedOutgoingMessage(rawData: out, isSigned: signed, isEncrypted: encrypted),
            signingError: nil, encryptionError: nil)
    }

    nonisolated private static func failed(_ reason: String, signing: Bool) -> MEMessageEncodingResult {
        let error = NSError(domain: "io.github.afonsoarriaga.Lacre", code: 2, userInfo: [NSLocalizedDescriptionKey: reason])
        return MEMessageEncodingResult(
            encodedMessage: nil, signingError: signing ? error : nil, encryptionError: signing ? nil : error)
    }
}
