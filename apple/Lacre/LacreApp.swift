import LacreCore
import os
import SwiftUI

@main
struct LacreApp: App {
    @NSApplicationDelegateAdaptor private var appDelegate: AppDelegate
    @State private var model: AppModel = {
        #if DEBUG
            if let sample = DebugSnapshots.sampleModel() { return sample }
        #endif
        // Lacre's data goes to the folder shared with the Mail extension, once (D27). If that
        // fails, the files stay where they were and are tried again next time.
        do {
            try SetupStore.moveToSharedFolder()
        } catch {
            Logger(subsystem: "io.github.afonsoarriaga.Lacre", category: "data")
                .error("Couldn't move the data to the shared folder: \(error.localizedDescription, privacy: .public)")
        }
        let model = AppModel()
        model.addLacreContactOnce()
        return model
    }()

    var body: some Scene {
        // One window (UX §8).
        Window("Lacre", id: "main") {
            RootView()
                .environment(model)
                .task {
                    appDelegate.model = model
                    model.monitor.start()
                    // Decrypt in Mail (D27): Mail's extension asks here.
                    MailBridge.serve { [model] job in
                        switch job {
                        case .decrypt(let email): await model.decryptForMail(email)
                        case .sign(let email, let encryptTo): await model.signForMail(email, encryptTo: encryptTo)
                        }
                    }
                    #if DEBUG
                        DebugSnapshots.runIfRequested(model: model)
                    #endif
                    await model.refreshExpiringContacts()
                }
        }
        .defaultSize(width: 1000, height: 640)
        .commands {
            // No New Window (UX §8): File holds New Message (⌘N) and Open… (⌘O), the standard
            // Mac commands, besides ⌘1–⌘4.
            CommandGroup(replacing: .newItem) {
                Button("New Message") {
                    // A draft in progress is kept: Clear in Compose starts afresh.
                    if let draft = model.compose, !draft.text.isEmpty || !draft.files.isEmpty || !draft.recipients.isEmpty {
                        model.section = .compose
                    } else {
                        model.startCompose()
                    }
                }
                .keyboardShortcut("n")
                .disabled(model.setupFlow != nil)
                Button("Open…") {
                    model.section = .read
                    model.isChoosingFile = true
                }
                .keyboardShortcut("o")
                .disabled(model.setupFlow != nil)
                Divider()
                Button("Back Up Contacts…") { backUpContacts(model) }
                    .disabled(model.setupFlow != nil || model.contacts.isEmpty)
            }
            CommandGroup(replacing: .appInfo) {
                Button("About Lacre") { Brand.showAboutPanel() }
            }
            // Like Safari's old "Reset Safari…": under About, away from everyday commands.
            CommandGroup(after: .appInfo) {
                Divider()
                Button("Delete All Data…") { model.isConfirmingDeleteAll = true }
            }
            CommandGroup(before: .sidebar) {
                ForEach(AppModel.Section.allCases) { section in
                    Button(title(section)) { model.section = section }
                        .keyboardShortcut(KeyEquivalent(Character("\(section.rawValue)")))
                        .disabled(model.setupFlow != nil)
                }
                Divider()
            }
        }
    }

    private func title(_ section: AppModel.Section) -> String {
        section.title(model.deviceName)
    }
}
