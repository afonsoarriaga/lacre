import Foundation

/// Finds keys on the network: yours during setup (UX §2), and other people's (UX §4, §7.5).
/// DECISIONS D2/D12.
///
/// The lookup order comes from the Rust core; every download is checked there before it is
/// accepted (your key must match the YubiKey; someone's key must carry their email).
public struct KeyFinder: Sendable {
    /// Download `url`; return the body and HTTP status.
    public typealias Fetch = @Sendable (URL) async throws -> (Data, Int)

    public enum Outcome: Equatable, Sendable {
        case found(OwnKeyInfo, KeySource)
        /// Every place answered, and none had a matching key.
        case notFound
        /// No internet connection.
        case offline
        /// A lookup service failed (server error or timeout) and nothing was found elsewhere.
        case serviceDown
    }

    let fetch: Fetch

    public init(fetch: @escaping Fetch) {
        self.fetch = fetch
    }

    /// Real network access. Ephemeral: nothing is cached on disk.
    public static let live = KeyFinder { url in
        try await Download.data(session, for: URLRequest(url: url))
    }

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.waitsForConnectivity = false
        return URLSession(configuration: config)
    }()

    public func find(for yubiKey: YubiKeyInfo) async -> Outcome {
        let fingerprints = yubiKey.keyFingerprints
        let plan = keyLookupPlan(
            cardUrl: yubiKey.url, cardFingerprints: fingerprints, email: yubiKey.loginEmail)
        switch await firstMatch(in: plan, accept: {
            try? matchOwnKey(data: $0, cardFingerprints: fingerprints)
        }) {
        case .found(let key, let source): return .found(key, source)
        case .notFound: return .notFound
        case .offline: return .offline
        case .serviceDown: return .serviceDown
        }
    }

    /// Your key on this Mac, restored from its recovery phrase (D10): by the fingerprints of
    /// its main key and encryption subkey.
    public func find(fingerprints: [String]) async -> Outcome {
        let plan = keyLookupPlan(cardUrl: nil, cardFingerprints: fingerprints, email: nil)
        switch await firstMatch(in: plan, accept: {
            try? matchOwnKey(data: $0, cardFingerprints: fingerprints)
        }) {
        case .found(let key, let source): return .found(key, source)
        case .notFound: return .notFound
        case .offline: return .offline
        case .serviceDown: return .serviceDown
        }
    }

    /// Someone's key by email (UX §4 "Find Key for {email}"): the keys found for that address,
    /// newest first.
    public func findKeys(email: String) async -> Lookup<[ContactKey]> {
        await firstMatch(in: keyLookupByEmail(email: email)) { data in
            let keys = keysForEmail(data: data, email: email).sorted { $0.created > $1.created }
            return keys.isEmpty ? nil : keys
        }
    }

    /// The key that made a signature, by the issuer fingerprints or key IDs it names (UX §7.5).
    public func findSigner(issuers: [String]) async -> Lookup<ContactKey> {
        let plan = issuers.flatMap { keyLookupByFingerprint(fingerprint: $0) }
        return await firstMatch(in: plan) { data in
            publicKeys(data: data).first { key in
                issuers.contains { key.fingerprint.hasSuffix($0.uppercased()) }
            }
        }
    }

    /// The outcome of refreshing a contact (UX §7.3 Refresh).
    public enum Refresh: Equatable, Sendable {
        case upToDate
        /// The same key, with something new (e.g. a new expiry, subkey or revocation).
        case updated(ContactKey)
        /// Their current key can't be used any more and they have a new one for the same email.
        case replaced(ContactKey)
        /// Nothing found anywhere.
        case notFound
        case offline
        case serviceDown
    }

    /// Look for a newer copy of `contact`'s key (by fingerprint, then by email). A *different*
    /// key is only offered when the current one has expired or been retired.
    public func refresh(_ contact: Contact) async -> Refresh {
        var plan = keyLookupByFingerprint(fingerprint: contact.fingerprint)
        if let email = contact.email {
            plan += keyLookupByEmail(email: email)
        }
        let needsNewKey = !contact.canEncrypt
        var sameKeySeen = false
        var newKey: ContactKey?
        var problems = Problems()
        for lookup in plan {
            guard let url = URL(string: lookup.url) else { continue }
            guard let (data, status) = await download(url, problems: &problems) else { continue }
            guard status == 200 else { continue }
            switch updateKey(current: contact.publicKey, incoming: data) {
            case .updated(let key): return .updated(key)
            case .unchanged: sameKeySeen = true
            case .notTheSameKey:
                if needsNewKey, newKey == nil, let email = contact.email {
                    newKey = keysForEmail(data: data, email: email).filter { key in
                        !key.retired && key.canEncrypt && (key.encryptionExpires.map { $0 > .now } ?? true)
                    }
                    .max { $0.created < $1.created }
                }
            }
        }
        if let newKey { return .replaced(newKey) }
        if sameKeySeen { return .upToDate }
        if problems.offline { return .offline }
        if problems.serviceDown { return .serviceDown }
        return .notFound
    }

    private struct Problems {
        var offline = false
        var serviceDown = false
    }

    /// One download; network problems are noted in `problems` and give `nil`.
    private func download(_ url: URL, problems: inout Problems) async -> (Data, Int)? {
        do {
            let (data, status) = try await fetch(url)
            if (500...599).contains(status) { problems.serviceDown = true }
            return (data, status)
        } catch let error as URLError {
            switch error.code {
            case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed,
                .internationalRoamingOff:
                problems.offline = true
            case .timedOut, .cannotConnectToHost, .badServerResponse:
                problems.serviceDown = true
            default:
                break  // e.g. the email's domain has no key directory.
            }
            return nil
        } catch {
            return nil
        }
    }

    /// The outcome of a lookup.
    public enum Lookup<Value: Sendable & Equatable>: Sendable, Equatable {
        case found(Value, KeySource)
        case notFound
        case offline
        case serviceDown
    }

    /// Try each place in order; the first download that `accept` turns into a value wins.
    private func firstMatch<Value: Sendable & Equatable>(
        in plan: [KeyLookup], accept: (Data) -> Value?
    ) async -> Lookup<Value> {
        var problems = Problems()
        for lookup in plan {
            guard let url = URL(string: lookup.url),
                let (data, status) = await download(url, problems: &problems),
                status == 200
            else { continue }
            if let value = accept(data) {
                return .found(value, lookup.source)
            }
        }
        if problems.offline { return .offline }
        if problems.serviceDown { return .serviceDown }
        return .notFound
    }
}
