import Foundation

/// Someone you can encrypt to and whose signatures Lacre recognises (UX §7).
///
/// Only a few things are stored (`StoredContact`); names, emails, expiry and the like are read
/// from the key itself, so they can't drift from it.
public struct Contact: Equatable, Hashable, Sendable, Identifiable {
    /// Where the key came from (shown in Details).
    public enum Source: String, Codable, Sendable {
        case file, keysOpenpgpOrg, emailDomain, signedMessage, imported
        /// Came with the app (`LacreContact`).
        case lacre
    }

    /// What the key can be used for now (UX §4, §7.3).
    public enum Status: Equatable, Sendable {
        case valid
        /// Valid, but expires within 30 days.
        case expiresSoon(Date)
        case expired(Date)
        /// The owner no longer uses this key (revoked).
        case retired
        /// It has no key for encryption.
        case cannotEncrypt
    }

    public private(set) var key: ContactKey
    /// "Verified by you" (UX principle 4). Only the verify flow sets this.
    public var verified: Bool
    public var added: Date
    public var source: Source?
    /// The last time a refresh looked for a newer key.
    public var lastChecked: Date?
    /// A name and email the user gave a key that has neither (UX §7.3). Only on this Mac: never
    /// put in the key or published, and ignored once the key has its own.
    public var addedByYou: AddedByYou?
    /// When their key was replaced by a different one, as a messaging app says "security code
    /// changed" (UX §7.3). Kept after you verify the new key.
    public var keyChanged: KeyChange?

    public struct KeyChange: Codable, Equatable, Hashable, Sendable {
        public var date: Date
        public var previousFingerprint: String

        public init(date: Date, previousFingerprint: String) {
            // Whole seconds, as stored.
            self.date = Date(timeIntervalSince1970: date.timeIntervalSince1970.rounded(.down))
            self.previousFingerprint = previousFingerprint
        }
    }

    public struct AddedByYou: Codable, Equatable, Hashable, Sendable {
        public var name: String
        public var email: String?

        public init(name: String, email: String?) {
            self.name = name
            self.email = email
        }
    }

    public init(key: ContactKey, verified: Bool = false, added: Date = .now, source: Source? = nil) {
        self.key = key
        self.verified = verified
        // Whole seconds, as stored (ISO 8601), so a saved contact equals the original.
        self.added = Date(timeIntervalSince1970: added.timeIntervalSince1970.rounded(.down))
        self.source = source
    }

    public var id: String { key.fingerprint }
    public var fingerprint: String { key.fingerprint }
    /// From their key, else the one you added (when their key has none).
    public var name: String? { key.name ?? namedByYou?.name }
    public var email: String? { key.email ?? namedByYou?.email }
    public var userIds: [String] { key.userIds }
    /// Armored public key.
    public var publicKey: String { key.armored }

    /// Every email address in the key's user IDs, primary first; else the one you added.
    public var emails: [String] {
        if let email = namedByYou?.email { return [email] }
        return key.emails
    }

    /// Their key says neither a name nor an email: you may add them (UX §7.3).
    public var keyHasNoName: Bool { key.name == nil && key.email == nil && key.emails.isEmpty }

    /// What you added, while their key still has no name or email of its own.
    public var namedByYou: AddedByYou? { keyHasNoName ? addedByYou : nil }

    /// The name to show: the name from their key, else their email.
    public var displayName: String {
        name ?? email ?? groupedFingerprint(hex: fingerprint)
    }

    public func status(at now: Date = .now) -> Status {
        if key.retired { return .retired }
        if !key.canEncrypt { return .cannotEncrypt }
        guard let expires = key.encryptionExpires else { return .valid }
        if expires <= now { return .expired(expires) }
        if expires.timeIntervalSince(now) < 30 * 24 * 3600 { return .expiresSoon(expires) }
        return .valid
    }

    /// Can be encrypted to now.
    public var canEncrypt: Bool {
        switch status() {
        case .valid, .expiresSoon: true
        case .expired, .retired, .cannotEncrypt: false
        }
    }

    /// Replace the key with a newer copy. A *different* key loses "verified" and is noted with
    /// the date (UX §7.3).
    public mutating func replaceKey(with newKey: ContactKey, at date: Date = .now) {
        if newKey.fingerprint != key.fingerprint {
            verified = false
            keyChanged = KeyChange(date: date, previousFingerprint: key.fingerprint)
        }
        key = newKey
    }

    /// For the To: field's suggestions: name, email or any user ID contains `query`.
    public func matches(_ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return false }
        return ([name, email].compactMap { $0 } + userIds).contains {
            $0.localizedCaseInsensitiveContains(q)
        }
    }
}

extension ContactKey {
    /// Name, email or any user ID contains `query`.
    public func matches(_ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return false }
        return ([name, email].compactMap { $0 } + userIds).contains { $0.localizedCaseInsensitiveContains(q) }
    }

    /// Every email address in the user IDs, primary first (a key can have several).
    public var emails: [String] {
        var seen: [String] = []
        for uid in userIds {
            if let open = uid.lastIndex(of: "<"), let close = uid.lastIndex(of: ">"), open < close {
                let email = String(uid[uid.index(after: open)..<close])
                if !seen.contains(where: { $0.caseInsensitiveCompare(email) == .orderedSame }) {
                    seen.append(email)
                }
            } else if uid.contains("@"), !uid.contains(" "), !seen.contains(uid) {
                seen.append(uid)
            }
        }
        return seen
    }
}

extension Contact.Source {
    public init(_ source: KeySource) {
        switch source {
        case .yubiKeyLink: self = .file
        case .keysOpenpgpOrg: self = .keysOpenpgpOrg
        case .emailDomain: self = .emailDomain
        }
    }
}

/// The result of adding keys to the contacts (UX §3.2, §7.6).
public struct ContactsAdded: Equatable, Sendable {
    public var added: [Contact] = []
    /// Already there and nothing new.
    public var alreadyThere = 0
    /// Already there; the dropped copy was newer and was merged in.
    public var updated: [Contact] = []
    /// Keys that can't be used to encrypt (expired, retired, no encryption key).
    public var unusable = 0
    /// The user's own key was among them; it isn't added.
    public var includedOwnKey = false

    public init() {}
}

extension Array where Element == Contact {
    /// Restore contacts from a backup (D23): the ones missing are added as they were saved,
    /// verified or not; the ones already here stay as they are. Your own key is never added.
    public mutating func restore(_ backup: [Contact], ownFingerprint: String?) -> ContactsAdded {
        var result = ContactsAdded()
        for contact in backup {
            if contact.fingerprint == ownFingerprint {
                result.includedOwnKey = true
            } else if contains(where: { $0.fingerprint == contact.fingerprint }) {
                result.alreadyThere += 1
            } else {
                append(contact)
                result.added.append(contact)
            }
        }
        sortByName()
        return result
    }

    /// Add `keys`, or merge them into contacts that are already there. Your own key is never
    /// added. Sorted by name afterwards.
    public mutating func add(
        _ keys: [ContactKey], ownFingerprint: String?, source: Contact.Source? = nil
    ) -> ContactsAdded {
        var result = ContactsAdded()
        for key in keys {
            if key.fingerprint == ownFingerprint {
                result.includedOwnKey = true
            } else if let i = firstIndex(where: { $0.fingerprint == key.fingerprint }) {
                if case .updated(let merged) = updateKey(current: self[i].publicKey, incoming: Data(key.armored.utf8)) {
                    self[i].replaceKey(with: merged)
                    result.updated.append(self[i])
                } else {
                    result.alreadyThere += 1
                }
            } else {
                let contact = Contact(key: key, source: source)
                if contact.canEncrypt {
                    append(contact)
                    result.added.append(contact)
                } else {
                    result.unusable += 1
                }
            }
        }
        sortByName()
        return result
    }

    public mutating func sortByName() {
        sort { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }

    public func contact(withFingerprint fingerprint: String) -> Contact? {
        first { $0.fingerprint == fingerprint }
    }
}

/// How a contact is saved. Older files with extra fields still load.
struct StoredContact: Codable {
    var fingerprint: String
    var publicKey: String
    var verified: Bool
    var added: Date
    var source: Contact.Source?
    var lastChecked: Date?
    var addedByYou: Contact.AddedByYou?
    var keyChanged: Contact.KeyChange?
}

extension StoredContact {
    init(_ c: Contact) {
        self.init(
            fingerprint: c.fingerprint, publicKey: c.publicKey, verified: c.verified, added: c.added,
            source: c.source, lastChecked: c.lastChecked, addedByYou: c.addedByYou, keyChanged: c.keyChanged)
    }

    /// The contacts, with each stored key read (and checked) by the core again: on every launch,
    /// and when a backup is opened. Sorted by name.
    static func contacts(_ stored: [StoredContact]) -> [Contact] {
        var contacts: [Contact] = stored.compactMap { s in
            guard let key = publicKeys(data: Data(s.publicKey.utf8)).first(where: { $0.fingerprint == s.fingerprint })
            else { return nil }
            var c = Contact(key: key, verified: s.verified, added: s.added, source: s.source)
            c.lastChecked = s.lastChecked
            c.addedByYou = s.addedByYou
            c.keyChanged = s.keyChanged
            return c
        }
        contacts.sortByName()
        return contacts
    }
}

/// Back Up Contacts… (D23): every contact with its public key and whether you verified it, as
/// plain JSON (not encrypted, approved 2026-11-24). Opening or dropping the file restores it.
public enum ContactsBackup {
    static let format = "Lacre contacts backup"

    struct File: Codable {
        var format: String
        var version: Int
        var created: Date
        var contacts: [StoredContact]
    }

    public static func make(_ contacts: [Contact], created: Date = .now) throws -> Data {
        try JSONEncoder.lacre.encode(
            File(format: format, version: 1, created: created, contacts: contacts.map(StoredContact.init)))
    }

    /// The contacts in a backup; `nil` if `data` isn't one.
    public static func read(_ data: Data) -> [Contact]? {
        guard data.first == UInt8(ascii: "{"),
            let file = try? JSONDecoder.lacre.decode(File.self, from: data),
            file.format == format, file.version == 1
        else { return nil }
        return StoredContact.contacts(file.contacts)
    }
}

/// Stores contacts as JSON in Application Support (inside the sandbox container).
public struct ContactStore: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    public static var standard: ContactStore {
        ContactStore(url: SetupStore.directory.appending(path: "contacts.json"))
    }

    public func load() -> [Contact] {
        guard let data = try? Data(contentsOf: url),
            let stored = try? JSONDecoder.lacre.decode([StoredContact].self, from: data)
        else { return [] }
        return StoredContact.contacts(stored)
    }

    /// Delete All Data (D24): forget every contact.
    public func delete() throws {
        if FileManager.default.fileExists(atPath: url.path(percentEncoded: false)) {
            try FileManager.default.removeItem(at: url)
        }
    }

    public func save(_ contacts: [Contact]) throws {
        let stored = contacts.map(StoredContact.init)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder.lacre.encode(stored).write(to: url, options: .atomic)
    }
}
