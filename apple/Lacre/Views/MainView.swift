import AppKit
import LacreCore
import SwiftUI
import UniformTypeIdentifiers

/// The one window (UX §1): a sidebar with Read, Compose, Contacts and My Key. Drop or paste
/// anything anywhere and Lacre goes to the right section.
struct MainView: View {
    @Environment(AppModel.self) private var model
    @State private var keys = KeyboardWatcher()
    @State private var isTargeted = false

    private var waitingForDraftTitle: String {
        switch model.waitingForDraft {
        case .files(let files) where files.count == 1: "Attach \"\(files[0].name)\" to your message?"
        case .files(let files): "Attach \(files.count) files to your message?"
        default: "Add this text to your message?"
        }
    }

    var body: some View {
        @Bindable var model = model

        NavigationSplitView {
            List(AppModel.Section.allCases, selection: Binding(get: { model.section }, set: { if let s = $0 { model.section = s } })) {
                section in
                SidebarRow(section: section, showShortcut: keys.isCommandHeld)
                    .tag(section)
            }
            .safeAreaInset(edge: .bottom) {
                VStack(spacing: 0) {
                    if let version = model.newerVersion { NewVersion(version: version) }
                    InMail()
                }
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 240)
        } detail: {
            Group {
                switch model.section {
                case .read: ReadView()
                case .compose: ComposeSection()
                case .contacts: ContactsSection()
                case .yubiKey: YubiKeySection()
                }
            }
            // A section never sizes the window: with minimums of 0, content that is too tall is
            // clipped (each section scrolls its own long content) instead of making SwiftUI grow
            // and re-centre the whole split view, which pushed the sidebar under the title bar.
            .frame(minWidth: 0, maxWidth: .infinity, minHeight: 0, maxHeight: .infinity, alignment: .top)
            .clipped()
            .navigationTitle(model.section.title(model.deviceName))
            .overlay {
                if isTargeted {
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(Color.accentColor, lineWidth: 3)
                        .padding(6)
                        .allowsHitTesting(false)
                }
            }
        }
        .frame(minWidth: 760, minHeight: 480)
        .dropDestination(for: DroppedItem.self) { items, _ in
            let urls = items.compactMap { if case .file(let url) = $0 { url } else { nil } }
            if case .email(let name, let data)? = items.first {
                model.handle(email: data, name: name)
            } else if !urls.isEmpty {
                model.handle(fileURLs: urls)  // A file and its signature can come together.
            } else if case .text(let text)? = items.first {
                model.handle(text: text)
            } else {
                return false
            }
            return true
        } isTargeted: { isTargeted = $0 }
        .fileImporter(
            isPresented: $model.isChoosingFile, allowedContentTypes: [.item], allowsMultipleSelection: true
        ) { result in
            if case .success(let urls) = result { model.handle(fileURLs: urls) }
        }
        .onAppear { keys.start(paste: model.pasteFromClipboard) }
        .task { await model.checkForUpdate() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await model.checkForUpdate() }
        }
        .onDisappear {
            keys.stop()
            model.windowClosed()
        }
        .onChange(of: model.yubiKeyStatus) { model.yubiKeyStatusChanged() }
        .sheet(isPresented: $model.isChangingPin, onDismiss: model.pinSheetClosed) {
            ChangePinView().environment(model)
        }
        .sheet(isPresented: $model.isChangingAdminPin, onDismiss: model.pinSheetClosed) {
            ChangePinView(kind: .admin).environment(model)
        }
        .sheet(isPresented: $model.isUnlockingPin, onDismiss: model.pinSheetClosed) {
            ChangePinView(unlocking: true).environment(model)
        }
        .sheet(
            item: Binding(
                get: { model.puttingBackOn.map { PhrasePurpose.putBack($0) } },
                set: { if $0 == nil { model.puttingBackOn = nil } })
        ) { purpose in
            RecoveryPhraseEntryView(purpose: purpose).environment(model)
        }
        .alert(
            waitingForDraftTitle,
            isPresented: Binding(get: { model.waitingForDraft != nil }, set: { if !$0 { model.waitingForDraft = nil } })
        ) {
            Button("Add to Message", action: model.addWaitingToDraft)
            Button("Cancel", role: .cancel) { model.waitingForDraft = nil }
        } message: {
            Text("Another app sent this to Lacre while you were writing a message.")
        }
        .alert(
            "Restore \(model.backupToRestore?.contacts.count ?? 0) contacts?",
            isPresented: Binding(get: { model.backupToRestore != nil }, set: { if !$0 { model.backupToRestore = nil } })
        ) {
            Button("Restore Contacts", action: model.restoreBackup)
            Button("Cancel", role: .cancel) { model.backupToRestore = nil }
        } message: {
            Text(
                "\(model.backupToRestore?.fileName.map { "From “\($0)”. " } ?? "")Only restore a backup you made yourself: the people it marks as verified are marked verified in Lacre too. Contacts already in Lacre stay as they are."
            )
        }
        .eraseYubiKeySheet(model)
        .sheet(item: $model.movingToYubiKey) { flow in
            YubiKeySetupView(flow: flow).environment(model)
        }
        .sheet(isPresented: $model.isPuttingOnSpare) {
            RecoveryPhraseEntryView(purpose: .spare).environment(model)
        }
        .sheet(item: $model.shownRecoveryPhrase) { phrase in
            RecoveryPhraseSheet(phrase: phrase)
        }
        // With a key on this Mac, macOS asks for Touch ID and the sheet only reports problems.
        .sheet(
            item: Binding(
                get: { model.operation.flatMap { $0.showsSheet ? $0 : nil } },
                set: { if $0 == nil { model.cancelOperation() } })
        ) {
            operation in
            OperationSheet(operation: operation)
                .environment(model)
                .interactiveDismissDisabled()
        }
    }
}

/// A newer Lacre is out (UX §1, D28): opens lacre.cc in the browser.
private struct NewVersion: View {
    @Environment(\.openURL) private var openURL
    let version: String

    var body: some View {
        Button {
            openURL(UpdateCheck.downloadPage)
        } label: {
            Label {
                Text("Lacre \(version) is available")
            } icon: {
                Image(systemName: "arrow.down.circle").frame(width: 18)
            }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 18)
        .padding(.top, 12)
        .help("Download it from lacre.cc")
    }
}

/// Apple Mail, as Lacre sees it (D27).
enum AppleMail {
    private static let id = "com.apple.mail"

    static func open() {
        guard let mail = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) else { return }
        NSWorkspace.shared.openApplication(at: mail, configuration: .init())
    }

    /// Whether Lacre was on the last time Mail opened; `nil` when there's no way to know.
    static var isLacreOn: Bool? {
        guard MailLink.isShared else { return nil }
        return MailLink.isOnInMail(
            mailOpened: NSRunningApplication.runningApplications(withBundleIdentifier: id).first?.launchDate)
    }
}

/// Apple Mail, at the bottom of the sidebar (UX §1, D27): whether Lacre was on the last time Mail
/// opened, and how to change it. Only Mail's settings can turn an extension on or off, and Apple doesn't tell the app, so
/// the state comes from the extension (MailLink). Without the shared folder (an ad-hoc build)
/// there's no state, only how to turn it on.
private struct InMail: View {
    @State private var isOn: Bool?
    @State private var isShowingHow = false

    var body: some View {
        Button {
            isShowingHow = true
        } label: {
            HStack {
                Label {
                    Text("Apple Mail")
                } icon: {
                    Image(systemName: "envelope").frame(width: 18)
                }
                Spacer()
                if let isOn {
                    Text(isOn ? "On" : "Off").foregroundStyle(.secondary)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
        .accessibilityLabel(isOn.map { "Lacre in Apple Mail: \($0 ? "on" : "off")" } ?? "Lacre in Apple Mail")
        .onAppear(perform: refresh)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            refresh()
        }
        .alert("Lacre in Apple Mail", isPresented: $isShowingHow) {
            Button("Open Apple Mail", action: AppleMail.open)
            .keyboardShortcut(.defaultAction)
            Button("Cancel", role: .cancel) {}
        } message: {
            switch isOn {
            case true?:
                Text("The last time you opened Apple Mail, Lacre was on: encrypted and signed emails show a Lacre banner. To turn it off, untick Lacre in Mail ▸ Settings ▸ Extensions.")
            case false?:
                Text("The last time you opened Apple Mail, Lacre was off. To turn it on, choose Mail ▸ Settings ▸ Extensions in Apple Mail, then tick Lacre.")
            case nil:
                Text("To use Lacre in Apple Mail, choose Mail ▸ Settings ▸ Extensions in Apple Mail, then tick Lacre.")
            }
        }
    }

    private func refresh() {
        isOn = AppleMail.isLacreOn
    }
}

private struct SidebarRow: View {
    @Environment(AppModel.self) private var model
    let section: AppModel.Section
    let showShortcut: Bool

    var body: some View {
        HStack {
            Label(title, systemImage: symbol)
            Spacer()
            if section == .yubiKey {
                Circle()
                    .fill(dotColor)
                    .frame(width: 8, height: 8)
                    .accessibilityLabel(spokenStatus)
            }
            if showShortcut {
                Text("⌘\(section.rawValue)")
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var title: String { section.title(model.deviceName) }
    private var symbol: String { section.symbol }

    private var dotColor: Color {
        if model.ownKeyExpiry != nil { return .orange }
        return model.keyIsOnThisMac ? .green : model.yubiKeyStatus.dotColor
    }

    private var spokenStatus: String {
        let status = model.keyIsOnThisMac ? "Key on this Mac, ready" : "YubiKey \(model.yubiKeyStatus.spokenStatus)"
        return switch model.ownKeyExpiry {
        case .soon: status + ". Your key expires soon"
        case .passed: status + ". Your key has expired"
        case nil: status
        }
    }
}

extension AppModel.Section {
    /// "My Key", wherever the key is: a YubiKey, another device, or this Mac (UX §1, 0.3).
    func title(_ device: DeviceName) -> String {
        switch self {
        case .read: "Read"
        case .compose: "Compose"
        case .contacts: "Contacts"
        case .yubiKey: "My Key"
        }
    }

    var symbol: String {
        switch self {
        case .read: "envelope.open"
        case .compose: "square.and.pencil"
        case .contacts: "person.2"
        case .yubiKey: "key.horizontal"
        }
    }
}

extension YubiKeyStatus {
    /// Green ready, grey not plugged in, orange anything that needs attention (UX §6).
    var dotColor: Color {
        switch self {
        case .ready(_, let info) where info.pinAttemptsLeft > 0: .green
        case .ready, .busy, .notSetUpForEncryption, .failed, .several, .different: .orange
        case .checking, .notPluggedIn: .gray
        }
    }

    var spokenStatus: String {
        switch self {
        case .ready(_, let info) where info.pinAttemptsLeft == 0: "PIN locked"
        case .ready: "ready"
        case .busy: "busy"
        case .notPluggedIn: "not plugged in"
        case .checking: "checking"
        case .different(let info): "a different \(info.deviceName.name)"
        default: "needs attention"
        }
    }
}

/// Watches the keyboard for the two things the app needs (UX §10): holding ⌘ shows the sidebar
/// shortcuts, and ⌘V pastes into Lacre when no text field is being edited.
@Observable
final class KeyboardWatcher {
    private(set) var isCommandHeld = false
    @ObservationIgnored private var monitor: Any?

    func start(paste: @escaping () -> Void) {
        guard monitor == nil else { return }
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.flagsChanged, .keyDown]) { [weak self] event in
            let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            if event.type == .flagsChanged {
                self?.isCommandHeld = flags == .command
                return event
            }
            if flags == .command, event.charactersIgnoringModifiers == "v",
                !(NSApp.keyWindow?.firstResponder is NSText), NSApp.keyWindow?.attachedSheet == nil
            {
                paste()
                return nil
            }
            return event
        }
    }

    func stop() {
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        isCommandHeld = false
    }
}

/// Something dropped onto the window: an email dragged from Mail, a file, or text.
enum DroppedItem: Transferable {
    /// The email's contents (`nil` if it's over the size limit). Mail hands over a copy that
    /// only exists while it's being received, so it's read right away.
    case email(name: String, data: Data?)
    case file(URL)
    case text(String)

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .emailMessage) { received in
            let url = received.file
            let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            let data = size <= AppModel.maxFileBytes ? try Data(contentsOf: url) : nil
            return DroppedItem.email(name: url.lastPathComponent, data: data)
        }
        ProxyRepresentation(importing: { (url: URL) in DroppedItem.file(url) })
        ProxyRepresentation(importing: { (text: String) in DroppedItem.text(text) })
    }
}

/// Read (UX §3): the drop area and what Lacre found or opened.
struct ReadView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        switch model.content {
        case .empty:
            EmptyReadView(chooseFile: { model.isChoosingFile = true })
        case .reading:
            ProgressView()
        case .detected(let detected, let fileName):
            DetectedView(detected: detected, fileName: fileName)
        case .notForYou(let recipients):
            NotForYouView(recipients: recipients)
        case .opened(let opened):
            OpenedView(opened: opened)
        case .tooBig(let name):
            MessageCard(
                symbol: "doc.badge.ellipsis", title: "\"\(name)\" is too big",
                message: "Lacre works with files up to \(Int64(AppModel.maxFileBytes).formatted(.byteCount(style: .file))).",
                isProblem: true
            ) {
                Button("OK", action: model.clear)
            }
        }
    }
}

private struct EmptyReadView: View {
    let chooseFile: () -> Void

    var body: some View {
        VStack(spacing: 14) {
            SealedEnvelope(width: 150)
                .padding(.bottom, 8)
            Text("Drop or paste a message")
                .font(Brand.title(.title2))
            Text("Lacre decrypts it and checks who signed it.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("Choose File…", action: chooseFile)
                .controlSize(.large)
                .padding(.top, 8)
            Text("or press ⌘V")
                .font(.callout)
                .foregroundStyle(.tertiary)
        }
        .padding(48)
        .frame(maxWidth: 620, maxHeight: 440)
        .background {
            RoundedRectangle(cornerRadius: 22, style: .continuous)
                .fill(Brand.paper.opacity(0.6))
                .strokeBorder(Color.accentColor.opacity(0.35), style: StrokeStyle(lineWidth: 1.5, dash: [8, 6]))
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .pageBackground()
    }
}
