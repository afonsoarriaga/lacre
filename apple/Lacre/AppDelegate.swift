import AppKit
import LacreCore

/// Files opened with Lacre (Open With, the Dock icon) and text from
/// Services go to the window as if they had been dropped on it, except that nothing is
/// decrypted, or added to a message you're writing, without a click (D19).
final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: AppModel? {
        didSet { deliver() }
    }
    private var waiting: [URL] = []
    private var waitingEmail: (data: Data, name: String)?
    private var waitingText: String?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
    }

    /// Services ▸ Open in Lacre (Info.plist NSServices): the selected text goes to Read, as if
    /// it had been pasted.
    @objc func openInLacre(_ pasteboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        guard let text = pasteboard.string(forType: .string), !text.isEmpty else {
            error.pointee = "No text was selected." as NSString
            return
        }
        waitingText = text
        deliver()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        // An email from Lacre's Mail extension (Open in Lacre): you chose to open it, so it's
        // handled like an email dragged from Mail, not as something another app sent (D27).
        // The extension deletes its copy after a minute.
        if let url = urls.first(where: MailLink.isFromMail), let data = try? Data(contentsOf: url) {
            waitingEmail = (data, url.lastPathComponent)
        }
        waiting += urls.filter { !MailLink.isFromMail($0) }
        deliver()
    }

    private func deliver() {
        guard let model, model.setupFlow == nil else { return }
        if let text = waitingText {
            waitingText = nil
            model.section = .read
            model.handle(text: text, fromOtherApp: true)
            NSApp.activate()
        }
        if let email = waitingEmail {
            waitingEmail = nil
            model.section = .read
            model.handle(email: email.data, name: email.name)
            NSApp.activate()
        }
        guard !waiting.isEmpty else { return }
        model.handle(fileURLs: waiting, fromOtherApp: true)
        waiting = []
        NSApp.activate()
    }
}
