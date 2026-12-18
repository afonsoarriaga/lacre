import Foundation
import Testing

@testable import LacreCore

/// Setup logic with fixed test keys and a fake network. Never touches a YubiKey.
struct SetupTests {

    static func fingerprint(_ dir: String) throws -> String {
        String(decoding: try DetectTests.fixture("\(dir)/fingerprint.txt"), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func yubiKey(
        ident: String = "0006:12345678", signing: String?, decryption: String? = nil,
        url: String? = nil, login: String? = nil
    ) -> YubiKeyInfo {
        func slot(_ fp: String?) -> CardSlotInfo {
            CardSlotInfo(
                key: fp.map { CardKeyInfo(fingerprint: $0, algorithm: "EdDSA", created: nil) },
                touch: .off)
        }
        return YubiKeyInfo(
            ident: ident, serial: 12_345_678, manufacturer: "Yubico", firmware: "5.7.1",
            cardholderName: nil, url: url, login: login, signing: slot(signing),
            decryption: slot(decryption), authentication: slot(nil), signaturesMade: 0,
            pinAttemptsLeft: 3, adminPinAttemptsLeft: 3, signingPinEveryTime: false,
            setUp: signing == nil && decryption == nil ? .possible : .hasKeys)
    }

    /// A fake network: answers from a table, 404 for everything else.
    static func finder(_ table: [String: Result<(Data, Int), URLError>]) -> KeyFinder {
        KeyFinder { url in
            switch table.first(where: { url.absoluteString.hasPrefix($0.key) })?.value {
            case .success(let answer)?: return answer
            case .failure(let error)?: throw error
            case nil: return (Data(), 404)
            }
        }
    }

    // MARK: KeyFinder

    @Test func findsTheKeyOnKeysOpenpgpOrg() async throws {
        let fp = try Self.fingerprint("cv25519")
        let finder = Self.finder([
            "https://keys.openpgp.org/vks/v1/by-fingerprint/\(fp)": .success(
                (try DetectTests.fixture("cv25519/public.asc"), 200))
        ])
        let outcome = await finder.find(for: Self.yubiKey(signing: fp))
        guard case .found(let key, let source) = outcome else {
            Issue.record("expected .found, got \(outcome)")
            return
        }
        #expect(key.fingerprint == fp)
        #expect(source == .keysOpenpgpOrg)
        #expect(key.email != nil)
    }

    @Test func aKeyThatDoesntMatchIsNotAccepted() async throws {
        let fp = try Self.fingerprint("cv25519")
        // The server answers with someone else's key.
        let finder = Self.finder([
            "https://keys.openpgp.org/": .success((try DetectTests.fixture("rsa/public.asc"), 200))
        ])
        #expect(await finder.find(for: Self.yubiKey(signing: fp)) == .notFound)
    }

    @Test func theYubiKeyLinkIsTriedFirst() async throws {
        let fp = try Self.fingerprint("rsa")
        let finder = Self.finder([
            "https://example.org/me.asc": .success((try DetectTests.fixture("rsa/public.asc"), 200)),
            "https://keys.openpgp.org/": .failure(URLError(.timedOut)),
        ])
        let outcome = await finder.find(
            for: Self.yubiKey(signing: fp, url: "https://example.org/me.asc"))
        guard case .found(_, let source) = outcome else {
            Issue.record("expected .found, got \(outcome)")
            return
        }
        #expect(source == .yubiKeyLink)
    }

    @Test func offlineAndServiceDownAreReported() async throws {
        let fp = try Self.fingerprint("cv25519")
        let offline = Self.finder(["https://": .failure(URLError(.notConnectedToInternet))])
        #expect(await offline.find(for: Self.yubiKey(signing: fp)) == .offline)
        let down = Self.finder(["https://keys.openpgp.org/": .success((Data(), 503))])
        #expect(await down.find(for: Self.yubiKey(signing: fp)) == .serviceDown)
    }

    @Test func wkdIsUsedWhenTheYubiKeyHasAnEmail() async throws {
        let fp = try Self.fingerprint("cv25519")
        let finder = Self.finder([
            "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/": .success(
                (try DetectTests.fixture("cv25519/public.asc"), 200))
        ])
        let outcome = await finder.find(for: Self.yubiKey(signing: fp, login: "ana@example.org"))
        guard case .found(_, let source) = outcome else {
            Issue.record("expected .found, got \(outcome)")
            return
        }
        #expect(source == .emailDomain)
    }

    // MARK: YubiKeyStatus

    @Test func statusFollowsTheScan() {
        let mine = Self.yubiKey(ident: "0006:00000001", signing: "AA")
        let other = Self.yubiKey(ident: "0006:00000002", signing: "BB")
        let empty = Self.yubiKey(ident: "0006:00000003", signing: nil)

        #expect(YubiKeyStatus(readers: [], scanError: .NoReaders, expectedIdent: nil) == .notPluggedIn)
        #expect(
            YubiKeyStatus(readers: [.busy(reader: "r")], scanError: nil, expectedIdent: nil) == .busy)
        #expect(
            YubiKeyStatus(readers: [.ready(reader: "r", yubikey: mine)], scanError: nil, expectedIdent: nil)
                == .ready(reader: "r", yubiKey: mine))
        #expect(
            YubiKeyStatus(readers: [.ready(reader: "r", yubikey: empty)], scanError: nil, expectedIdent: nil)
                == .notSetUpForEncryption)
        // Set up for `mine`; `other` alone is a different YubiKey.
        #expect(
            YubiKeyStatus(
                readers: [.ready(reader: "r", yubikey: other)], scanError: nil,
                expectedIdent: mine.ident) == .different(other))
        // Both plugged in: yours wins.
        #expect(
            YubiKeyStatus(
                readers: [.ready(reader: "a", yubikey: other), .ready(reader: "b", yubikey: mine)],
                scanError: nil, expectedIdent: mine.ident) == .ready(reader: "b", yubiKey: mine))
        // A backup YubiKey with your keys is yours too; one with other keys isn't.
        let backup = Self.yubiKey(ident: "0006:00000009", signing: "AA")
        let mineByKeys: (YubiKeyInfo) -> Bool = { $0.keyFingerprints == mine.keyFingerprints }
        #expect(
            YubiKeyStatus(readers: [.ready(reader: "r", yubikey: backup)], scanError: nil, isMine: mineByKeys)
                == .ready(reader: "r", yubiKey: backup))
        #expect(
            YubiKeyStatus(readers: [.ready(reader: "r", yubikey: other)], scanError: nil, isMine: mineByKeys)
                == .different(other))
                // Not set up yet and two plugged in: can't choose.
        #expect(
            YubiKeyStatus(
                readers: [.ready(reader: "a", yubikey: other), .ready(reader: "b", yubikey: mine)],
                scanError: nil, expectedIdent: nil) == .several(2))
    }

    // MARK: SetupStore

    @Test func setupIsSavedAndLoaded() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = SetupStore(url: dir.appending(path: "setup.json"))
        #expect(store.load() == nil)

        let fp = try Self.fingerprint("cv25519")
        let key = try matchOwnKey(
            data: try DetectTests.fixture("cv25519/public.asc"), cardFingerprints: [fp])
        let record = SetupRecord(
            yubiKey: Self.yubiKey(signing: fp), key: key, source: .file,
            date: Date(timeIntervalSince1970: 1_700_000_000))
        try store.save(record)
        #expect(store.load() == record)
        try store.delete()
        #expect(store.load() == nil)
    }
}

/// Contacts and finding people's keys, with fixed keys and a fake network.
struct ContactTests {
    static func key(_ dir: String) throws -> ContactKey {
        try #require(publicKeys(data: try DetectTests.fixture("\(dir)/public.asc")).first)
    }

    @Test func addingKeys() throws {
        let cv = try Self.key("cv25519")
        let rsa = try Self.key("rsa")
        var contacts: [Contact] = []

        let first = contacts.add([cv, rsa], ownFingerprint: nil)
        #expect(first.added.count == 2)
        #expect(contacts.allSatisfy { !$0.verified })

        let again = contacts.add([cv], ownFingerprint: nil)
        #expect(again.added.isEmpty && again.alreadyThere == 1)

        var mine: [Contact] = []
        let own = mine.add([cv], ownFingerprint: cv.fingerprint)
        #expect(own.includedOwnKey && mine.isEmpty)

        #expect(contacts.contains { $0.matches(String(cv.email!.prefix(3))) })
        #expect(!contacts.contains { $0.matches("") })
    }

    @Test func contactsAreSavedAndLoaded() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = ContactStore(url: dir.appending(path: "contacts.json"))
        #expect(store.load().isEmpty)
        var contacts: [Contact] = []
        _ = contacts.add([try Self.key("rsa")], ownFingerprint: nil)
        try store.save(contacts)
        #expect(store.load() == contacts)
        // Delete All Data (D24); deleting again is fine.
        try store.delete()
        #expect(store.load().isEmpty)
        try store.delete()
    }

    @Test func contactsBackupRestoresWhatsMissing() throws {
        var mine: [Contact] = []
        _ = mine.add([try Self.key("rsa")], ownFingerprint: nil)
        mine[0].verified = true
        let data = try ContactsBackup.make(mine)
        let read = try #require(ContactsBackup.read(data))
        #expect(read == mine)
        // Not a backup: Lacre's own contacts file, other JSON, a key.
        #expect(ContactsBackup.read(try JSONEncoder().encode(["a": 1])) == nil)
        #expect(ContactsBackup.read(Data("[]".utf8)) == nil)
        #expect(ContactsBackup.read(Data(mine[0].publicKey.utf8)) == nil)
        // Restored as saved, verified; already there: unchanged; your own key: never.
        var empty: [Contact] = []
        let restored = empty.restore(read, ownFingerprint: nil)
        #expect(restored.added.count == 1 && empty[0].verified)
        var unverified: [Contact] = []
        _ = unverified.add([try Self.key("rsa")], ownFingerprint: nil)
        #expect(unverified.restore(read, ownFingerprint: nil).alreadyThere == 1)
        #expect(!unverified[0].verified)
        var none: [Contact] = []
        #expect(none.restore(read, ownFingerprint: mine[0].fingerprint).includedOwnKey && none.isEmpty)
    }

    @Test func lastSeenDeviceIsSaved() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = SetupStore(url: dir.appending(path: "setup.json"))
        let key = try Self.key("rsa")
        var record = SetupRecord(
            onThisMac: [key.fingerprint], key: OwnKeyInfo(fingerprint: key.fingerprint, name: key.name, email: key.email, armored: key.armored),
            source: .madeOnThisMac)
        #expect(record.lastSeen == nil)
        record.lastSeen = .init(model: "Ledger", serial: 12_345_678)
        try store.save(record)
        #expect(store.load()?.lastSeen?.model == "Ledger")
        #expect(store.load()?.lastSeen?.serialSuffix == "5678")
    }

    @Test func findKeysByEmail() async throws {
        let cv = try Self.key("cv25519")
        let email = try #require(cv.email)
        let finder = SetupTests.finder([
            "https://keys.openpgp.org/vks/v1/by-email/": .success(
                (try DetectTests.fixture("cv25519/public.asc"), 200))
        ])
        #expect(await finder.findKeys(email: email) == .found([cv], .keysOpenpgpOrg))
        // The server's key is for another address: not accepted.
        #expect(await finder.findKeys(email: "someone@example.org") == .notFound)
    }

    @Test func findSigner() async throws {
        let rsa = try Self.key("rsa")
        let finder = SetupTests.finder([
            "https://keys.openpgp.org/vks/v1/by-fingerprint/\(rsa.fingerprint)": .success(
                (try DetectTests.fixture("rsa/public.asc"), 200))
        ])
        #expect(await finder.findSigner(issuers: [rsa.fingerprint]) == .found(rsa, .keysOpenpgpOrg))
    }
}

/// Contact validity, updates and refresh, with GnuPG's validity fixtures and a fake network.
struct ContactValidityTests {
    static func key(_ name: String) throws -> ContactKey {
        try #require(publicKeys(data: try DetectTests.fixture("validity/\(name).asc")).first)
    }

    @Test func statusComesFromTheKey() throws {
        #expect(Contact(key: try Self.key("revoked")).status() == .retired)
        guard case .expired = Contact(key: try Self.key("expired")).status() else {
            Issue.record("expected expired")
            return
        }
        let fine = Contact(key: try Self.key("certified"))
        #expect(fine.status() == .valid && fine.canEncrypt)
        #expect(fine.emails == ["certified@test.invalid"])
    }

    @Test func unusableKeysAreNotAddedAndNewerCopiesMerge() throws {
        var contacts: [Contact] = []
        let result = contacts.add(
            [try Self.key("expired"), try Self.key("revoked"), try Self.key("updated-old")],
            ownFingerprint: nil)
        #expect(result.added.count == 1 && result.unusable == 2)

        contacts[0].verified = true
        let again = contacts.add([try Self.key("updated-new")], ownFingerprint: nil)
        #expect(again.updated.count == 1 && again.added.isEmpty)
        #expect(contacts[0].key.algorithms.count == 3)
        #expect(contacts[0].verified, "same key: still verified")
    }

    @Test func refresh() async throws {
        let old = Contact(key: try Self.key("updated-old"))
        let newer = SetupTests.finder([
            "https://keys.openpgp.org/vks/v1/by-fingerprint/": .success(
                (try DetectTests.fixture("validity/updated-new.asc"), 200))
        ])
        guard case .updated(let merged) = await newer.refresh(old) else {
            Issue.record("expected an update")
            return
        }
        #expect(merged.fingerprint == old.fingerprint)

        let same = SetupTests.finder([
            "https://keys.openpgp.org/": .success((try DetectTests.fixture("validity/updated-old.asc"), 200))
        ])
        #expect(await same.refresh(old) == .upToDate)
        #expect(await SetupTests.finder([:]).refresh(old) == .notFound)
    }

    @Test func phase3ContactFilesStillLoad() throws {
        let key = try Self.key("certified")
        // An older format stored name, email, user IDs and canEncrypt as well.
        let json: [[String: Any]] = [[
            "fingerprint": key.fingerprint, "name": key.name ?? "", "email": key.email ?? "",
            "userIds": key.userIds, "publicKey": key.armored, "canEncrypt": true,
            "verified": false, "added": "2026-11-09T21:00:00Z",
        ]]
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appending(path: "contacts.json")
        try JSONSerialization.data(withJSONObject: json).write(to: url)
        let loaded = ContactStore(url: url).load()
        #expect(loaded.map(\.fingerprint) == [key.fingerprint])
        #expect(loaded.first?.canEncrypt == true)
    }

    @Test func anExpiredKeyIsReplacedByTheirNewOne() async throws {
        let expired = Contact(key: try Self.key("expired"), verified: true)
        let renewed = try Self.key("renewed")
        let finder = SetupTests.finder([
            "https://keys.openpgp.org/vks/v1/by-email/": .success(
                (try DetectTests.fixture("validity/renewed.asc"), 200))
        ])
        #expect(await finder.refresh(expired) == .replaced(renewed))

        // A key that still works is never swapped for another one.
        let working = Contact(key: try Self.key("certified"))
        let other = SetupTests.finder([
            "https://keys.openpgp.org/vks/v1/by-email/": .success(
                (try DetectTests.fixture("validity/updated-new.asc"), 200))
        ])
        #expect(await other.refresh(working) == .notFound)

        var replaced = expired
        replaced.replaceKey(with: renewed)
        #expect(!replaced.verified, "a different key is not verified")
        #expect(replaced.canEncrypt)
        // The change is noted, with the old key, and survives saving.
        #expect(replaced.keyChanged?.previousFingerprint == expired.fingerprint)
        let store = ContactStore(url: FileManager.default.temporaryDirectory.appending(path: "\(UUID()).json"))
        try store.save([replaced])
        #expect(store.load().first?.keyChanged == replaced.keyChanged)
        try? FileManager.default.removeItem(at: store.url)
        // A newer copy of the same key isn't a change.
        var same = replaced
        same.replaceKey(with: renewed)
        #expect(same.keyChanged == replaced.keyChanged)
    }
}

/// keys.openpgp.org client, against a fake server.
struct KeyServerTests {
    @Test func publishAsksToConfirmUnpublishedAddresses() async throws {
        let calls = Calls()
        let server = KeyServer(
            fetch: { _ in (Data(), 404) },
            post: { url, body in
                await calls.add(url.lastPathComponent, body)
                if url.lastPathComponent == "upload" {
                    return (Data(#"{"key_fpr":"AB","token":"t1","status":{"a@x.org":"unpublished","b@x.org":"published"}}"#.utf8), 200)
                }
                return (Data(#"{"key_fpr":"AB","token":"t1","status":{"a@x.org":"pending"}}"#.utf8), 200)
            })
        let status = try await server.publish(armored: "KEY")
        #expect(status == ["a@x.org": .pending, "b@x.org": .published])
        let sent = await calls.all
        #expect(sent.map(\.0) == ["upload", "request-verify"])
        let verify = try #require(try JSONSerialization.jsonObject(with: sent[1].1) as? [String: Any])
        #expect(verify["addresses"] as? [String] == ["a@x.org"])
        #expect(verify["token"] as? String == "t1")
    }

    @Test func statusReadsWhichEmailsArePublished() async throws {
        let key = try #require(publicKeys(data: try DetectTests.fixture("cv25519/public.asc")).first)
        let email = try #require(key.email)
        let server = KeyServer(
            fetch: { _ in (try DetectTests.fixture("cv25519/public.asc"), 200) }, post: { _, _ in (Data(), 500) })
        let status = try await server.status(fingerprint: key.fingerprint, emails: [email, "other@x.org"])
        #expect(status.emails == [email: .published, "other@x.org": .unpublished])
        // "other@x.org" isn't published, so Publish has news; with only the confirmed one, none.
        #expect(KeyServer.hasNews(key.armored, comparedTo: status))
        let onlyMine = try await server.status(fingerprint: key.fingerprint, emails: [email])
        #expect(!KeyServer.hasNews(key.armored, comparedTo: onlyMine))
        let renewed = try #require(publicKeys(data: try DetectTests.fixture("validity/updated-new.asc")).first)
        #expect(KeyServer.hasNews(renewed.armored, comparedTo: onlyMine), "a different key is news")
        await #expect(throws: KeyServer.Problem.serviceDown) { try await server.publish(armored: "K") }
    }
}

actor Calls {
    var all: [(String, Data)] = []
    func add(_ name: String, _ body: Data) { all.append((name, body)) }
}

/// A name and email the user adds to a key that has neither (UX §7.3).
struct ContactNameTests {
    /// The same key, as if it carried no user ID (keys.openpgp.org strips unconfirmed ones).
    static func nameless() throws -> ContactKey {
        let k = try ContactValidityTests.key("certified")
        return ContactKey(
            fingerprint: k.fingerprint, name: nil, email: nil, userIds: [], created: k.created, keyId: k.keyId,
            algorithms: k.algorithms, signingAlgorithm: k.signingAlgorithm,
            encryptionAlgorithm: k.encryptionAlgorithm, retired: k.retired, canEncrypt: k.canEncrypt,
            encryptionExpires: k.encryptionExpires, armored: k.armored)
    }

    @Test func onlyForKeysWithoutANameAndKeptOnThisMac() throws {
        var contact = Contact(key: try Self.nameless())
        #expect(contact.keyHasNoName && contact.name == nil && contact.emails.isEmpty)
        contact.addedByYou = .init(name: "Ana Silva", email: "ana@example.org")
        #expect(contact.name == "Ana Silva" && contact.emails == ["ana@example.org"])
        #expect(contact.displayName == "Ana Silva" && contact.matches("ana@"))
        #expect(!contact.verified, "naming someone doesn't verify them")

        let url = FileManager.default.temporaryDirectory.appending(path: "contacts-\(UUID()).json")
        defer { try? FileManager.default.removeItem(at: url) }
        let store = ContactStore(url: url)
        try store.save([contact])
        #expect(store.load().first?.addedByYou == contact.addedByYou)

        // Once their key has its own name, it wins.
        contact.replaceKey(with: try ContactValidityTests.key("certified"))
        #expect(!contact.keyHasNoName && contact.namedByYou == nil)
        #expect(contact.emails == ["certified@test.invalid"])
    }
}
