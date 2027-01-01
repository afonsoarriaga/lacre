import Foundation
import Testing

@testable import LacreCore

struct UpdateCheckTests {
    /// Answers like lacre.cc would, and counts how often it was asked.
    private actor Site {
        var answer: Result<(String, Int), URLError>
        private(set) var asked: [URL] = []

        init(_ answer: Result<(String, Int), URLError>) { self.answer = answer }

        func set(_ answer: Result<(String, Int), URLError>) { self.answer = answer }

        func get(_ url: URL) throws -> (Data, Int) {
            asked.append(url)
            let (text, status) = try answer.get()
            return (Data(text.utf8), status)
        }
    }

    /// A defaults suite of its own, emptied after the test.
    private func withDefaults(_ body: (UserDefaults) async -> Void) async {
        let name = "update-check-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        await body(defaults)
        defaults.removePersistentDomain(forName: name)
    }

    @Test func versionsAreComparedNumberByNumber() {
        for (version, current) in [("2.2", "2.1"), ("2.10", "2.9"), ("3.0", "2.9.9"), ("2.1.1", "2.1")] {
            #expect(UpdateCheck.isNewer(version, than: current))
            #expect(!UpdateCheck.isNewer(current, than: version))
        }
        #expect(!UpdateCheck.isNewer("2.1", than: "2.1"))
        #expect(!UpdateCheck.isNewer("2.1.0", than: "2.1"))
        #expect(!UpdateCheck.isNewer("2.2", than: ""))
    }

    @Test func onlyAVersionNumberIsAccepted() {
        #expect(UpdateCheck.version(in: Data("2.2\n".utf8)) == "2.2")
        #expect(UpdateCheck.version(in: Data("2.2.1".utf8)) == "2.2.1")
        for bad in [
            "", "2", "2.", ".2", "2.2.2.2", "-2.2", "+2.2", "2.2 https://example.org", "2.2b1", "v2.2", "99999.1",
            "٢.٢", "<!doctype html>", String(repeating: " ", count: 100) + "2.2",
        ] {
            #expect(UpdateCheck.version(in: Data(bad.utf8)) == nil, "\(bad)")
        }
        #expect(UpdateCheck.version(in: Data([0xFF, 0xFE])) == nil)
    }

    @Test func asksOnceADayAndRemembersTheAnswer() async {
        let site = Site(.success(("2.2\n", 200)))
        let check = UpdateCheck { try await site.get($0) }
        await withDefaults { defaults in
            let start = Date(timeIntervalSince1970: 1_800_000_000)
            #expect(await check.newerVersion(than: "2.1", defaults: defaults, now: start) == "2.2")
            #expect(await check.newerVersion(than: "2.1", defaults: defaults, now: start + 3600) == "2.2")
            #expect(await site.asked == [UpdateCheck.versionURL])
            // Updated: the notice goes away without asking again.
            #expect(await check.newerVersion(than: "2.2", defaults: defaults, now: start + 7200) == nil)
            #expect(await site.asked.count == 1)
            await site.set(.success(("2.3", 200)))
            #expect(await check.newerVersion(than: "2.2", defaults: defaults, now: start + 25 * 3600) == "2.3")
            #expect(await site.asked.count == 2)
            // The clock was set back: asked again rather than never.
            _ = await check.newerVersion(than: "2.2", defaults: defaults, now: start)
            #expect(await site.asked.count == 3)
        }
    }

    @Test func problemsAreSilentAndKeepTheLastAnswer() async {
        let site = Site(.failure(URLError(.notConnectedToInternet)))
        let check = UpdateCheck { try await site.get($0) }
        await withDefaults { defaults in
            var now = Date(timeIntervalSince1970: 1_800_000_000)
            #expect(await check.newerVersion(than: "2.1", defaults: defaults, now: now) == nil)
            await site.set(.success(("2.2", 200)))
            now += 25 * 3600
            #expect(await check.newerVersion(than: "2.1", defaults: defaults, now: now) == "2.2")
            for answer in [("9.9", 404), ("9.9", 500), ("not a version", 200)] {
                await site.set(.success(answer))
                now += 25 * 3600
                #expect(await check.newerVersion(than: "2.1", defaults: defaults, now: now) == "2.2")
            }
            UpdateCheck.forget(defaults: defaults)
            await site.set(.failure(URLError(.timedOut)))
            #expect(await check.newerVersion(than: "2.1", defaults: defaults, now: now) == nil)
        }
    }

    /// The file on the website is one this check accepts.
    @Test func theWebsitesFileIsAVersion() throws {
        var root = URL(filePath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appending(path: "website/version.txt"))
        #expect(UpdateCheck.version(in: data) != nil)
    }
}

struct KeyExpiryTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let day: TimeInterval = 24 * 3600

    @Test func warnsSixtyDaysBeforeAndAfterwards() {
        #expect(KeyExpiry(expires: nil, at: now) == nil)
        #expect(KeyExpiry(expires: now + 61 * day, at: now) == nil)
        #expect(KeyExpiry(expires: now + 59 * day, at: now) == .soon(now + 59 * day))
        #expect(KeyExpiry(expires: now + 1, at: now) == .soon(now + 1))
        #expect(KeyExpiry(expires: now, at: now) == .passed(now))
        #expect(KeyExpiry(expires: now - day, at: now) == .passed(now - day))
    }
}
