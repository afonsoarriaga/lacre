import Foundation

/// Whether a newer Lacre is out (UX §1, D28): at most once a day, the version number published at
/// lacre.cc is compared with this copy's. Nothing about you or this Mac is sent, and the answer is
/// only ever a number to compare: the address to download from is fixed here.
public struct UpdateCheck: Sendable {
    public static let versionURL = URL(string: "https://lacre.cc/version.txt")!
    public static let downloadPage = URL(string: "https://lacre.cc")!
    /// The answer is a few characters long.
    static let limit = 64
    static let interval: TimeInterval = 24 * 3600

    private static let checkedKey = "updateChecked"
    private static let latestKey = "updateLatest"

    let fetch: KeyFinder.Fetch

    public init(fetch: @escaping KeyFinder.Fetch) {
        self.fetch = fetch
    }

    /// Real network access. Ephemeral: no cookies, nothing cached on disk.
    public static let live = UpdateCheck { url in
        var request = URLRequest(url: url)
        // Not the usual one, which names this copy's build and the macOS version.
        request.setValue("Lacre", forHTTPHeaderField: "User-Agent")
        return try await Download.data(session, for: request, limit: limit)
    }

    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.waitsForConnectivity = false
        return URLSession(configuration: config)
    }()

    /// The newer version, or `nil`. Asks lacre.cc when a day has passed since it was last asked,
    /// and otherwise goes by its last answer. Problems (offline, a strange answer) are silent:
    /// it's asked again tomorrow.
    public func newerVersion(than current: String, defaults: UserDefaults, now: Date = .now) async -> String? {
        let checked = defaults.object(forKey: Self.checkedKey) as? Date ?? .distantPast
        // A date in the future (the clock was changed) doesn't stop the check.
        if checked > now || now.timeIntervalSince(checked) >= Self.interval {
            defaults.set(now, forKey: Self.checkedKey)
            if let (data, status) = try? await fetch(Self.versionURL), status == 200,
                let version = Self.version(in: data)
            {
                defaults.set(version, forKey: Self.latestKey)
            }
        }
        guard let latest = defaults.string(forKey: Self.latestKey), Self.isNewer(latest, than: current) else { return nil }
        return latest
    }

    /// Delete All Data: as if just installed.
    public static func forget(defaults: UserDefaults) {
        defaults.removeObject(forKey: checkedKey)
        defaults.removeObject(forKey: latestKey)
    }

    /// A version number and nothing else ("2.2" or "2.2.1", with a line break or not).
    static func version(in data: Data) -> String? {
        guard data.count <= limit, let text = String(data: data, encoding: .utf8) else { return nil }
        let version = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return numbers(version) == nil ? nil : version
    }

    /// Compared number by number: 2.10 is newer than 2.9, and 2.2 is the same as 2.2.0.
    static func isNewer(_ version: String, than current: String) -> Bool {
        guard var a = numbers(version), var b = numbers(current) else { return false }
        while a.count < b.count { a.append(0) }
        while b.count < a.count { b.append(0) }
        return b.lexicographicallyPrecedes(a)
    }

    private static func numbers(_ version: String) -> [Int]? {
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count) else { return nil }
        let numbers = parts.compactMap { part in
            (1...4).contains(part.count) && part.utf8.allSatisfy { (0x30...0x39).contains($0) } ? Int(part) : nil
        }
        return numbers.count == parts.count ? numbers : nil
    }
}
