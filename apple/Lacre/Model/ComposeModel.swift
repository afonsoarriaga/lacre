import LacreCore
import Foundation
import Observation

/// Writing a message (UX §4): recipients, text, and finding keys for new email addresses.
@Observable
final class ComposeModel {
    enum Finding: Equatable {
        case idle
        case searching(String)
        case notFound(String)
        /// The address is yours: messages are always encrypted to you anyway.
        case yourself
        case offline
        case serviceDown
    }

    /// The three choices at the top of Compose (UX §4).
    enum Mode: CaseIterable, Identifiable {
        case signAndEncrypt, encrypt, sign
        var id: Self { self }

        var title: String {
            switch self {
            case .signAndEncrypt: "Sign & Encrypt"
            case .encrypt: "Encrypt"
            case .sign: "Sign"
            }
        }

        /// Sign only: there's nobody to encrypt to.
        var encrypts: Bool { self != .sign }
    }

    /// A file sent with the message, like an email attachment.
    struct File: Equatable {
        var name: String
        var data: Data
    }

    var mode = Mode.signAndEncrypt
    var text: String
    /// Attached to the message (UX §4). With text or another file, all of it is sent as
    /// one archive (D18).
    var files: [File] = []
    /// Shown above the button when sending failed.
    var problem: String?
    private(set) var recipients: [Contact]
    /// What's being typed in To:.
    var query = ""
    private(set) var finding = Finding.idle

    @ObservationIgnored private let finder: KeyFinder
    @ObservationIgnored private let ownFingerprint: String?
    /// Your own addresses: typed in To:, they need no lookup (you're always a recipient).
    @ObservationIgnored private let ownEmails: [String]
    /// Adds found keys to the contacts and returns the updated list.
    @ObservationIgnored private let addKeys: ([ContactKey], Contact.Source) -> [Contact]
    /// Refreshes a contact's key and returns the contact as it is now.
    @ObservationIgnored private let refreshContact: (String) async -> Contact?
    /// Recipients being refreshed.
    private(set) var refreshing: Set<String> = []

    init(
        text: String, recipients: [Contact], ownFingerprint: String?, ownEmails: [String] = [],
        finder: KeyFinder,
        refresh: @escaping (String) async -> Contact?,
        addKeys: @escaping ([ContactKey], Contact.Source) -> [Contact]
    ) {
        self.text = text
        self.recipients = recipients
        self.ownFingerprint = ownFingerprint
        self.ownEmails = ownEmails
        self.finder = finder
        self.refreshContact = refresh
        self.addKeys = addKeys
    }

    /// "[Refresh]" on a blocked recipient (UX §4): look for a newer key and use it.
    func refresh(_ contact: Contact) {
        refreshing.insert(contact.fingerprint)
        Task {
            let updated = await refreshContact(contact.fingerprint)
            refreshing.remove(contact.fingerprint)
            guard let i = recipients.firstIndex(where: { $0.fingerprint == contact.fingerprint }) else { return }
            if let updated {
                recipients[i] = updated
            }
        }
    }

    /// Contacts matching what's typed, not already in To:.
    func suggestions(from contacts: [Contact]) -> [Contact] {
        contacts.filter { contact in
            contact.matches(query) && !recipients.contains { $0.fingerprint == contact.fingerprint }
        }
        .prefix(5)
        .map { $0 }
    }

    /// The typed text, if it is an email address no contact has: offer "Find Key for {email}".
    func emailToFind(in contacts: [Contact]) -> String? {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !queryIsYou, let at = q.firstIndex(of: "@"), q[at...].contains("."), !q.contains(" ") else {
            return nil
        }
        let known = contacts.contains { $0.email?.caseInsensitiveCompare(q) == .orderedSame }
        return known ? nil : q
    }

    /// One of your own addresses is typed in To: no lookup, just "That's you".
    var queryIsYou: Bool {
        let q = query.trimmingCharacters(in: .whitespaces)
        return ownEmails.contains { $0.caseInsensitiveCompare(q) == .orderedSame }
    }

    func add(_ contact: Contact) {
        if !recipients.contains(where: { $0.fingerprint == contact.fingerprint }) {
            recipients.append(contact)
        }
        query = ""
        finding = .idle
    }

    /// Typing again clears an old "No key found" (a search in progress continues).
    func queryChanged() {
        if case .searching = finding { return }
        finding = .idle
    }

    func remove(_ contact: Contact) {
        recipients.removeAll { $0.fingerprint == contact.fingerprint }
    }

    /// Look the email up, add them as a contact (not verified yet) and to To:.
    func findKey(for email: String) {
        finding = .searching(email)
        Task {
            let result = await finder.findKeys(email: email)
            guard finding == .searching(email) else { return }
            switch result {
            case .found(let keys, _) where keys.contains { $0.fingerprint == ownFingerprint }:
                finding = .yourself
            case .found(let keys, let source):
                // Newest first; Add Contact (in Contacts) offers a choice when there are several.
                let contacts = addKeys(Array(keys.prefix(1)), Contact.Source(source))
                if let contact = contacts.contact(withFingerprint: keys[0].fingerprint) {
                    add(contact)
                } else {
                    finding = .notFound(email)
                }
            case .notFound: finding = .notFound(email)
            case .offline: finding = .offline
            case .serviceDown: finding = .serviceDown
            }
        }
    }

    /// Recipients whose key can't be used to encrypt; they block sending (UX §4).
    var blocked: [Contact] {
        recipients.filter { !$0.canEncrypt }
    }

    /// Adds `new` files, leaving out any already attached (same name and same contents).
    func attach(_ new: [File]) {
        for file in new where !files.contains(file) {
            files.append(file)
        }
    }

    /// Something written, not just spaces and new lines.
    var hasText: Bool {
        !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Something to send. No recipients is fine: then it's encrypted to you alone.
    var canSend: Bool {
        (!files.isEmpty || hasText) && (!mode.encrypts || blocked.isEmpty)
    }
}
