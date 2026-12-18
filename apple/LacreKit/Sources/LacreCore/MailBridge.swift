import CoreFoundation
import CryptoKit
import Foundation
import Security
import os

/// The channel between Mail's extension and the app (D27): Decrypt in Mail sends the email to
/// the app, which asks for the PIN or Touch ID as usual and answers with the decrypted email;
/// sending a signed email from Mail does the same, and the app answers with the signed email.
///
/// - A Mach message port named after the app group: only Lacre and its extension may use names
///   in their group from inside the sandbox.
/// - The app writes a secret to the group's folder when it starts (`token`). Other apps can't
///   read it: their sandbox keeps them out, and macOS asks you before a program outside any
///   sandbox reads another app's data.
/// - The secret never travels. First the extension sends a random challenge and the app proves
///   it knows the secret (HMAC-SHA256 over both challenges), so a program that took the port's
///   name gets nothing; then the request carries its own proof over the app's challenge, used
///   once.
/// - The answer goes back on the request's own reply port, never to a name another program
///   could take. It's only ever in memory.
public enum MailBridge {
    /// What the extension asks the app to do.
    public enum Job: Codable, Sendable {
        /// Decrypt an email Mail received.
        case decrypt(Data)
        /// Sign an email Mail is about to send and, with `encryptTo` (contacts' fingerprints),
        /// encrypt it to them and you.
        case sign(Data, encryptTo: [String]?)
    }

    /// A job with its proof: HMAC(secret, "lacre-request" ‖ the app's challenge ‖ job).
    struct Request: Codable, Sendable {
        var challenge: Data
        var proof: Data
        var job: Data
    }

    /// Message IDs on the port.
    private enum Message: Int32 {
        /// The extension's challenge; the app answers with its own and its proof.
        case hello = 1
        /// A `Request`.
        case request = 0
    }

    private static let log = Logger(subsystem: "io.github.afonsoarriaga.Lacre", category: "mail")

    static func mac(_ token: String, _ label: String, _ parts: Data...) -> Data {
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: Data(token.utf8)))
        hmac.update(data: Data(label.utf8))
        for part in parts { hmac.update(data: part) }
        return Data(hmac.finalize())
    }

    static func validMAC(_ code: Data, _ token: String, _ label: String, _ parts: Data...) -> Bool {
        var joined = Data(label.utf8)
        for part in parts { joined.append(part) }
        return HMAC<SHA256>.isValidAuthenticationCode(code, authenticating: joined, using: SymmetricKey(data: Data(token.utf8)))
    }

    static func random() -> Data? {
        var bytes = [UInt8](repeating: 0, count: 32)
        return SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess ? Data(bytes) : nil
    }

    public enum Reply: Codable, Sendable {
        case decrypted(MailResult)
        /// The email to send, signed (and encrypted, if asked).
        case signed(Data)
        /// Not decrypted, with the reason in a sentence ("This email isn't for your key…").
        case failed(String)
        /// You closed the PIN sheet.
        case cancelled
    }

    static var portName: String { MailLink.group + ".decrypt" }

    private static var tokenURL: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: MailLink.group)?
            .appending(path: "Library/Application Support/mail-token")
    }

    // MARK: The app

    /// The app's side: a new secret, and the port, on a thread of its own so that a request can
    /// wait there while you type the PIN. `handle` is called on the main actor.
    public static func serve(_ handle: @escaping @MainActor @Sendable (Job) async -> Reply) {
        guard MailLink.isShared, let tokenURL else { return }
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return }
        let token = bytes.map { String(format: "%02x", $0) }.joined()
        do {
            try FileManager.default.createDirectory(at: tokenURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data(token.utf8).write(to: tokenURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tokenURL.path(percentEncoded: false))
        } catch {
            return
        }
        Server.shared.start(token: token, handle: handle)
    }

    private final class Server: @unchecked Sendable {
        static let shared = Server()
        private var token = ""
        private var handle: (@MainActor @Sendable (Job) async -> Reply)?
        private var thread: Thread?
        /// The app's challenges handed out, each usable once within a minute. Only touched on
        /// the port's thread.
        private var challenges: [Data: Date] = [:]

        func start(token: String, handle: @escaping @MainActor @Sendable (Job) async -> Reply) {
            self.token = token
            self.handle = handle
            guard thread == nil else { return }
            let thread = Thread { [self] in run() }
            thread.name = "Lacre Mail bridge"
            self.thread = thread
            thread.start()
        }

        private func run() {
            var context = CFMessagePortContext(
                version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil,
                copyDescription: nil)
            let callback: CFMessagePortCallBack = { _, id, data, info in
                guard let info, let data else { return nil }
                let server = Unmanaged<Server>.fromOpaque(info).takeUnretainedValue()
                let answer =
                    switch Message(rawValue: id) {
                    case .hello: server.hello(data as Data)
                    case .request: server.answer(data as Data)
                    case nil: nil as Data?
                    }
                return answer.map { Unmanaged.passRetained($0 as CFData) }
            }
            guard let port = CFMessagePortCreateLocal(nil, MailBridge.portName as CFString, callback, &context, nil),
                let source = CFMessagePortCreateRunLoopSource(nil, port, 0)
            else {
                // Another program holds the name: Decrypt and signing in Mail won't reach Lacre.
                MailBridge.log.error("couldn't open the port for Mail")
                return
            }
            CFRunLoopAddSource(CFRunLoopGetCurrent(), source, .defaultMode)
            CFRunLoopRun()
        }

        /// The extension's challenge: the app's own, and proof that the app knows the secret.
        private func hello(_ theirs: Data) -> Data? {
            guard theirs.count == 32, let ours = MailBridge.random() else { return nil }
            let now = Date.now
            challenges = challenges.filter { now.timeIntervalSince($0.value) < 60 }
            challenges[ours] = now
            return ours + MailBridge.mac(token, "lacre-app", theirs, ours)
        }

        /// Runs on the port's thread, which waits here until you've typed the PIN (or closed
        /// the sheet). Requests without a valid proof over a fresh challenge get no answer.
        private func answer(_ data: Data) -> Data? {
            guard let request = try? PropertyListDecoder().decode(Request.self, from: data),
                let issued = challenges.removeValue(forKey: request.challenge),
                Date.now.timeIntervalSince(issued) < 60,
                MailBridge.validMAC(request.proof, token, "lacre-request", request.challenge, request.job),
                let job = try? PropertyListDecoder().decode(Job.self, from: request.job), let handle
            else { return nil }
            let done = DispatchSemaphore(value: 0)
            nonisolated(unsafe) var reply = Reply.cancelled
            Task { @MainActor in
                reply = await handle(job)
                done.signal()
            }
            done.wait()
            return try? PropertyListEncoder().encode(reply)
        }

    }

    // MARK: The extension

    /// The extension's side: brings the app forward (`open`: an app can't come forward by
    /// itself while you're in Mail; your click in Mail can bring it), sends the email and waits
    /// (up to 10 minutes) for the answer. Call off the main thread.
    public static func decrypt(_ email: Data, open: () -> Void) -> Reply? {
        run(.decrypt(email), open: open)
    }

    /// The same for an email to send: signed and, with `encryptTo`, encrypted.
    public static func sign(_ email: Data, encryptTo: [String]?, open: () -> Void) -> Reply? {
        run(.sign(email, encryptTo: encryptTo), open: open)
    }

    private static func run(_ job: Job, open: () -> Void) -> Reply? {
        open()
        return waitForApp().flatMap { send(job, port: $0) }
    }

    /// Up to 20 seconds for the app to start and open its port.
    private static func waitForApp() -> CFMessagePort? {
        for _ in 0..<80 {
            if let port = CFMessagePortCreateRemote(nil, portName as CFString) { return port }
            Thread.sleep(forTimeInterval: 0.25)
        }
        return nil
    }

    private static func send(_ job: Job, port: CFMessagePort) -> Reply? {
        // Read now: one read before the app started may be old.
        guard let token = tokenURL.flatMap({ try? String(contentsOf: $0, encoding: .utf8) }),
            let ours = random(), let jobData = try? PropertyListEncoder().encode(job)
        else { return nil }
        // The app proves it knows the secret before it gets the email.
        guard let hello = exchange(port, .hello, ours, timeout: 10), hello.count == 64 else { return nil }
        let theirs = hello.prefix(32), proof = hello.suffix(32)
        guard validMAC(Data(proof), token, "lacre-app", ours, Data(theirs)) else {
            log.error("the program on Lacre's port for Mail isn't Lacre")
            return nil
        }
        let request = Request(challenge: Data(theirs), proof: mac(token, "lacre-request", Data(theirs), jobData), job: jobData)
        guard let encoded = try? PropertyListEncoder().encode(request),
            let answer = exchange(port, .request, encoded, timeout: 600)
        else { return nil }
        return try? PropertyListDecoder().decode(Reply.self, from: answer)
    }

    private static func exchange(_ port: CFMessagePort, _ message: Message, _ data: Data, timeout: CFTimeInterval) -> Data? {
        var answer: Unmanaged<CFData>?
        let status = CFMessagePortSendRequest(
            port, message.rawValue, data as CFData, 10, timeout, CFRunLoopMode.defaultMode.rawValue, &answer)
        guard status == kCFMessagePortSuccess, let answer else { return nil }
        return answer.takeRetainedValue() as Data
    }
}
