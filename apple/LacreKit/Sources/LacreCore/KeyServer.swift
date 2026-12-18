import Foundation

/// Publishing your key on keys.openpgp.org (My Key ▸ Your key online). keys.openpgp.org
/// only shows an email address with a key after its owner confirms it by email.
/// API: https://keys.openpgp.org/about/api (VKS v1).
public struct KeyServer: Sendable {
    public enum EmailStatus: String, Sendable, Equatable {
        /// Findable by email.
        case published
        /// A confirmation email was sent; waiting for the owner to click the link.
        case pending
        case unpublished
        case revoked
    }

    public enum Problem: Error, Equatable {
        case offline
        case serviceDown
        case rejected(String)
    }

    /// GET returns (body, status); POST sends JSON.
    public typealias Fetch = @Sendable (URL) async throws -> (Data, Int)
    public typealias Post = @Sendable (URL, Data) async throws -> (Data, Int)

    let fetch: Fetch
    let post: Post
    let base: URL

    public init(base: URL = URL(string: "https://keys.openpgp.org")!, fetch: @escaping Fetch, post: @escaping Post) {
        self.base = base
        self.fetch = fetch
        self.post = post
    }

    public static let live = KeyServer(
        fetch: { url in
            try await Download.data(session, for: URLRequest(url: url))
        },
        post: { url, body in
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
            return try await Download.data(session, for: request)
        })

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 20
        return URLSession(configuration: config)
    }()

    /// What keys.openpgp.org has for your key now (no changes made).
    public struct Online: Equatable, Sendable {
        public var emails: [String: EmailStatus]
        /// The server's copy (it only includes confirmed addresses); `nil` if it has none.
        public var serverKey: Data?
    }

    public func status(fingerprint: String, emails: [String]) async throws(Problem) -> Online {
        let url = base.appending(path: "vks/v1/by-fingerprint/\(fingerprint.uppercased())")
        let (data, code) = try await call { try await fetch(url) }
        switch code {
        case 200:
            let published = Set(publicKeys(data: data).flatMap(\.emails).map { $0.lowercased() })
            return Online(
                emails: Dictionary(uniqueKeysWithValues: emails.map {
                    ($0, published.contains($0.lowercased()) ? EmailStatus.published : .unpublished)
                }),
                serverKey: data)
        case 404:
            return Online(emails: Dictionary(uniqueKeysWithValues: emails.map { ($0, EmailStatus.unpublished) }), serverKey: nil)
        case 500...599, 429:
            throw .serviceDown
        default:
            throw .rejected("HTTP \(code)")
        }
    }

    /// Whether publishing `armored` would change anything: the server lacks part of it (a new
    /// expiry, a new or retired address, an address still to confirm).
    public static func hasNews(_ armored: String, comparedTo online: Online) -> Bool {
        guard let server = online.serverKey, let serverText = String(data: server, encoding: .utf8) else { return true }
        if online.emails.values.contains(where: { $0 != .published }) { return true }
        if case .unchanged = updateKey(current: serverText, incoming: Data(armored.utf8)) { return false }
        return true
    }

    /// Upload your key, then ask keys.openpgp.org to email a confirmation link to every address
    /// that isn't published yet.
    public func publish(armored: String) async throws(Problem) -> [String: EmailStatus] {
        let upload = try await send("vks/v1/upload", ["keytext": armored])
        let unpublished = upload.status.filter { $0.value == .unpublished }.map(\.key).sorted()
        guard !unpublished.isEmpty else { return upload.status }
        let verify = try await send(
            "vks/v1/request-verify", ["token": upload.token, "addresses": unpublished, "locale": ["en"]])
        return upload.status.merging(verify.status) { _, new in new }
    }

    private struct Answer {
        var token: String
        var status: [String: EmailStatus]
    }

    private func send(_ path: String, _ body: [String: Any]) async throws(Problem) -> Answer {
        guard let json = try? JSONSerialization.data(withJSONObject: body) else { throw .rejected("bad request") }
        let url = base.appending(path: path)
        let (data, code) = try await call { try await post(url, json) }
        let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard code == 200 else {
            if (500...599).contains(code) || code == 429 { throw .serviceDown }
            throw .rejected(object["error"] as? String ?? "HTTP \(code)")
        }
        let raw = object["status"] as? [String: String] ?? [:]
        return Answer(
            token: object["token"] as? String ?? "",
            status: raw.compactMapValues { EmailStatus(rawValue: $0) })
    }

    private func call(_ request: () async throws -> (Data, Int)) async throws(Problem) -> (Data, Int) {
        do {
            return try await request()
        } catch let error as URLError {
            switch error.code {
            case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed: throw .offline
            default: throw .serviceDown
            }
        } catch {
            throw .serviceDown
        }
    }
}
