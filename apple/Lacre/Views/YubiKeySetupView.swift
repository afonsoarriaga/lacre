import LacreCore
import SwiftUI

/// Putting your key on an empty YubiKey (UX §6a, D11): one step per screen. Shown in its own
/// sheet (Put on a YubiKey), or inside the sheet that made or typed in the key.
struct YubiKeySetupView: View {
    @Environment(AppModel.self) private var app
    @Environment(\.dismiss) private var dismiss
    let flow: YubiKeySetupModel

    // PINs: only while their fields are on screen; cleared after each attempt and on close.
    @State private var current = ""
    @State private var new = ""
    @State private var repeated = ""
    @State private var isConfirming = false
    @State private var isWorking = false
    @State private var isErasing = false
    @FocusState private var focus: Field?

    private enum Field { case current, new }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // What this sheet is for, small; each step has its own title.
            Text(sheetTitle).font(.callout).foregroundStyle(.secondary)
            page
        }
        .padding(24)
        .frame(width: 480)
        .interactiveDismissDisabled()
        .onChange(of: app.monitor.readers, initial: true) { _, readers in flow.follow(readers) }
        .onChange(of: flow.step, initial: true) { _, step in
            clearPins()
            focus = step == .pin || step == .adminPin ? .current : nil
            if step == .finished { dismiss() }
        }
        .onDisappear(perform: clearPins)
        .sheet(isPresented: $isErasing) {
            if flow.step == .waitForYubiKey, let other = flow.waitingOther {
                // A spare that isn't empty: erase it, and the wait continues by itself.
                EraseYubiKeyView(target: other).environment(app)
            } else if let target = flow.target {
                EraseYubiKeyView(target: target, erased: flow.erased).environment(app)
            }
        }
        .alert("Put your key on this YubiKey?", isPresented: $isConfirming) {
            Button("Cancel", role: .cancel) {}
            Button(confirmButton) {
                let (c, n) = (current, new)
                clearPins()
                run { await flow.setUp(adminPin: c, newAdminPin: n) }
            }
        } message: {
            Text(
                flow.purpose == .moveFromThisMac
                    ? "Lacre puts your key on it and changes its Admin PIN. Then your key is no longer on this Mac."
                    : "Lacre puts your key on it and changes its Admin PIN.")
        }
    }

    private var sheetTitle: String {
        switch flow.purpose {
        case .firstKey: "Set up your YubiKey"
        case .spare: "Put your key on another YubiKey"
        case .moveFromThisMac: "Put your key on a YubiKey"
        case .putBack: "Put your key back on your YubiKey"
        }
    }

    private var confirmButton: String {
        switch flow.purpose {
        case .moveFromThisMac: "Move to YubiKey"
        case .putBack: "Put Back"
        case .firstKey, .spare: "Put on YubiKey"
        }
    }

    @ViewBuilder
    private var page: some View {
        switch flow.step {
        case .pin:
            StepTitle("Choose your PIN")
            if flow.purpose == .spare, let target = flow.target {
                Paragraph("For the YubiKey ending in \(target.serialSuffix). You can choose the same PIN as on your other YubiKey.")
            }
            Paragraph(
                flow.purpose == .moveFromThisMac
                    ? "From now on, you type your PIN to read and sign messages, instead of using \(MacKeyLock.unlockName). A new YubiKey's PIN is 123456."
                    : "You type your PIN to read and sign messages. A new YubiKey's PIN is 123456.")
            noteLabel
            if flow.pinAttemptsLeft == 0 {
                PinLockedView(duringSetup: true)
                footer(cancel: true) { eraseButton }
            } else {
                pinFields(kind: .user)
                if flow.problem == nil { PinAttemptsWarning(attemptsLeft: flow.pinAttemptsLeft) }
                footer(cancel: true) {
                    Button("Set PIN") { submit(.user) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(isWorking || current.isEmpty || new.isEmpty || repeated.isEmpty)
                }
            }
        case .adminPin:
            StepTitle("Choose your Admin PIN")
            Paragraph(
                "You need the Admin PIN to set up this YubiKey again or to unlock its PIN after too many wrong attempts. Choose one and keep it in your password manager. A new YubiKey's Admin PIN is 12345678."
            )
            if flow.adminPinAttemptsLeft == 0 {
                AdminPinLockedView(duringSetup: true)
                footer(cancel: true) { eraseButton }
            } else {
                pinFields(kind: .admin)
                if flow.problem == nil { AdminPinAttemptsWarning(attemptsLeft: flow.adminPinAttemptsLeft) }
                footer(cancel: true) {
                    Button(flow.purpose == .putBack ? "Put Key Back" : "Put Key on YubiKey") { submit(.admin) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(current.isEmpty || new.isEmpty || repeated.isEmpty)
                }
            }
        case .working, .finished:
            HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text("Putting your key on your YubiKey…").font(.title3).fontWeight(.semibold)
            }
            .frame(maxWidth: .infinity, minHeight: 120)
        case .waitForYubiKey:
            if flow.purpose == .spare {
                StepTitle("Plug in the spare YubiKey")
                Paragraph("An empty YubiKey 5. You can leave your YubiKey plugged in. Lacre continues by itself when the empty one is plugged in.")
            } else {
                StepTitle("Plug in an empty YubiKey")
                Paragraph("Lacre puts your key on a YubiKey 5 that has no keys yet. It continues by itself when one is plugged in.")
            }
            if let problem = flow.waitingProblem {
                Label(problem, systemImage: "exclamationmark.circle")
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                ProgressView().controlSize(.small)
            }
            footer(cancel: true) {
                if flow.waitingOther != nil {
                    Button("Erase This YubiKey…", role: .destructive) { isErasing = true }
                        .tint(.red)
                }
            }
        case .ready:
            Label(
                flow.purpose == .putBack ? "Your YubiKey works again." : "Your spare YubiKey is ready.",
                systemImage: "checkmark.circle.fill"
            )
            .font(.title3)
            .symbolRenderingMode(.multicolor)
            Paragraph(
                flow.purpose == .putBack
                    ? "It has the same key as before, with the new PIN and Admin PIN you chose."
                    : "It has the same key and works the same way. Keep it somewhere safe, away from your other YubiKey.")
            noteLabel
            footer(cancel: false) {
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        case .moved:
            Label("Your key is on your YubiKey now.", systemImage: "checkmark.circle.fill")
                .font(.title3)
                .symbolRenderingMode(.multicolor)
            Paragraph(
                "It's no longer on this Mac. From now on, plug in your YubiKey to read and sign. Your recovery phrase still brings your key back, so keep it safe."
            )
            noteLabel
            footer(cancel: false) {
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        case .partial:
            StepTitle("Setup didn't finish")
            Paragraph(
                "Your YubiKey may now hold part of your key. Try again: Lacre puts the same key on it. If it still doesn't work, erase the YubiKey and start over. Your recovery phrase still has your key, so nothing is lost."
            )
            problemLabel
            // The destructive button on its own, far from the default one.
            HStack {
                eraseButton
                Spacer()
                if isWorking { ProgressView().controlSize(.small) }
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isWorking)
                Button("Try Again", action: flow.tryAgain).keyboardShortcut(.defaultAction)
            }
            .controlSize(.large)
            .padding(.top, 4)
        }
    }

    // MARK: Pieces

    /// Erase This YubiKey… (D8): for the YubiKey being set up, when it's stuck.
    private var eraseButton: some View {
        Button("Erase This YubiKey…", role: .destructive) { isErasing = true }
            .tint(.red)
            .disabled(flow.target == nil || isWorking)
    }

    private func pinFields(kind: PinKind) -> some View {
        let label = kind == .user ? "PIN" : "Admin PIN"
        return Group {
            Form {
                SecureField("Current \(label)", text: $current).focused($focus, equals: .current)
                SecureField("New \(label)", text: $new).focused($focus, equals: .new)
                SecureField("Repeat new \(label)", text: $repeated).onSubmit { submit(kind) }
            }
            .disabled(isWorking)
            problemLabel
        }
    }

    @ViewBuilder
    private var problemLabel: some View {
        if let problem = flow.problem {
            Label(problem, systemImage: "exclamationmark.circle")
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var noteLabel: some View {
        if let note = flow.note {
            Label(note, systemImage: "info.circle")
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func footer(cancel: Bool, @ViewBuilder _ content: () -> some View) -> some View {
        HStack {
            if isWorking { ProgressView().controlSize(.small) }
            Spacer()
            if cancel {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isWorking)
            }
            content()
        }
        .controlSize(.large)
        .padding(.top, 4)
    }

    // MARK: Actions

    /// Local checks first (they cost no attempt), then one attempt (the Admin PIN after the
    /// confirmation).
    private func submit(_ kind: PinKind) {
        guard !isWorking else { return }
        if let problem = checkNewPin(current: current, new: new, repeated: repeated, kind: kind) {
            flow.problem = problem.text(kind)
            if problem == .mismatch { focus = .new }
            return
        }
        flow.problem = nil
        switch kind {
        case .user:
            let (c, n) = (current, new)
            clearPins()
            run { await flow.changePin(current: c, new: n) }
        case .admin:
            isConfirming = true
        }
    }

    private func run(_ work: @escaping () async -> Void) {
        isWorking = true
        Task {
            await work()
            clearPins()
            isWorking = false
            app.monitor.refresh()
        }
    }

    private func clearPins() {
        current = ""
        new = ""
        repeated = ""
    }
}

extension NewPinProblem {
    func text(_ kind: PinKind) -> String {
        switch self {
        case .length(let min, let max): "\(kind == .user ? "PINs" : "Admin PINs") must be \(min) to \(max) characters."
        case .mismatch: "The new \(kind == .user ? "PINs" : "Admin PINs") don't match."
        }
    }
}

/// UX §6a: the Admin PIN's warning, only when fewer than 3 attempts are left.
struct AdminPinAttemptsWarning: View {
    let attemptsLeft: UInt8

    var body: some View {
        if let text {
            Label(text, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .symbolRenderingMode(.multicolor)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var text: String? {
        switch attemptsLeft {
        case 2: "2 attempts left before your YubiKey's Admin PIN locks. If it locks, the YubiKey can only be set up again after it's erased."
        case 1: "Last attempt. If this Admin PIN is wrong, it locks, and the YubiKey can only be set up again after it's erased."
        default: nil
        }
    }
}

/// UX §6a: shown instead of the Admin PIN fields.
struct AdminPinLockedView: View {
    /// During setup the YubiKey has no keys of yours yet: erasing it unlocks it.
    var duringSetup = false
    /// Use Recovery Phrase… (D9): erase your YubiKey and put your key back.
    var putBack: (() -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Your YubiKey's Admin PIN is locked", systemImage: "lock.fill").font(.headline)
            Text(text)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let putBack {
                Button("Use Recovery Phrase…", action: putBack).padding(.top, 2)
            }
        }
    }

    private var text: String {
        if duringSetup { return "Erase this YubiKey to unlock it, then start again with the same key." }
        if putBack != nil {
            return "Only erasing the YubiKey unlocks it. With your recovery phrase, Lacre erases it and puts the same key back."
        }
        return "You can still use your key on it, but only erasing the YubiKey unlocks the Admin PIN, and that removes its keys for good."
    }
}

private struct StepTitle: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.title3).fontWeight(.semibold).accessibilityAddTraits(.isHeader)
    }
}

private struct Paragraph: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}
