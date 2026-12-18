import Foundation

/// What Lacre and its Mail extension share (D27), in their app group's container: when Mail last
/// started the extension.
public enum MailLink {
    /// "<team ID>.io.github.afonsoarriaga.Lacre", from Info.plist (LacreAppGroup). Without a team
    /// (an ad-hoc build) there's no app group: in Mail, Lacre can only open emails in the app.
    public static let group = Bundle.main.object(forInfoDictionaryKey: "LacreAppGroup") as? String ?? ""

    private static var defaults: UserDefaults? { UserDefaults(suiteName: group) }

    /// When Mail last started the extension. Mail starts the extensions ticked in its settings as
    /// it opens, so a time after Mail opened means it's on.
    public static var lastSeenInMail: Date? {
        defaults?.object(forKey: "lastSeenInMail") as? Date
    }

    /// Whether Lacre is on in Mail, as far as the app can tell (`mailOpened`: when the running
    /// Mail opened, `nil` if it isn't running). Apple doesn't say whether an extension is ticked;
    /// unticked while Mail is open, it still shows on until Mail is opened again.
    public static func isOnInMail(mailOpened: Date?) -> Bool {
        guard let seen = lastSeenInMail else { return false }
        guard let mailOpened else { return true }
        return seen >= mailOpened.addingTimeInterval(-10)
    }

    public static func noteSeenInMail() {
        defaults?.set(Date.now, forKey: "lastSeenInMail")
    }

    /// Whether the app group works: macOS only allows it for apps signed with an Apple developer
    /// certificate, not an ad-hoc signature.
    public static let isShared: Bool = {
        guard group.contains("."), !group.hasPrefix("io."), let folder = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            return false
        }
        let probe = folder.appending(path: ".probe-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: probe.path(percentEncoded: false), contents: Data()) else {
            return false
        }
        try? FileManager.default.removeItem(at: probe)
        return true
    }()

    /// Where the extension puts emails for the app (Open in Lacre), one folder each: its own
    /// sandbox's "From Mail" folder. Only the extension, and programs outside any sandbox, can
    /// write there; Lacre reads the file because it's opened with Lacre.
    public static let fromMail = FileManager.default.temporaryDirectory
        .appending(path: "From Mail", directoryHint: .isDirectory)

    /// The same folder seen from the app: the extension's container, under the real home folder
    /// (a sandboxed app's home is its own container).
    private static var extensionFromMail: String {
        let home = getpwuid(getuid()).flatMap { String(validatingCString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
        return home + "/Library/Containers/io.github.afonsoarriaga.Lacre.Mail/Data/tmp/From Mail/"
    }

    /// Whether a file was handed over by the extension.
    public static func isFromMail(_ url: URL) -> Bool {
        let path = url.standardizedFileURL.resolvingSymlinksInPath().path(percentEncoded: false)
        let folder = URL(filePath: extensionFromMail).resolvingSymlinksInPath().path(percentEncoded: false)
        return path.hasPrefix(folder.hasSuffix("/") ? folder : folder + "/")
    }
}
