import LacreCore
import SwiftUI

/// Change PIN (UX §6), Change Admin PIN and Unlock PIN for YubiKeys (UX §6a, D9). One attempt
/// per click; never retried.
struct ChangePinView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var kind = PinKind.user
    /// Unlock PIN (D9): the Admin PIN unlocks the locked PIN and sets a new one.
    @State var unlocking = false

    private enum Phase {
        case editing, changing, done, locked
    }

    private enum Field {
        case current, new
    }

    @State private var phase = Phase.editing
    // Kept only while the sheet is open; cleared after each attempt and when it closes.
    @State private var current = ""
    @State private var new = ""
    @State private var repeated = ""
    @State private var problem: String?
    @FocusState private var focus: Field?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            switch phase {
            case .done: done
            case .locked: locked
            case .editing, .changing: form
            }
        }
        .padding(20)
        .frame(width: 420)
        .onAppear {
            if attemptsLeft == 0 { phase = .locked }
            focus = .current
        }
        .onDisappear(perform: clearPins)
    }

    @ViewBuilder
    private var done: some View {
        Label(unlocking ? "PIN unlocked." : "\(label) changed.", systemImage: "checkmark.circle.fill")
            .font(.headline)
            .symbolRenderingMode(.multicolor)
        Text(kind == .admin ? "Keep your new Admin PIN in your password manager." : "Use your new PIN from now on.")
            .foregroundStyle(.secondary)
        footer { Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
    }

    @ViewBuilder
    private var locked: some View {
        if kind == .user, !unlocking {
            PinLockedView(device: model.thisDeviceName, unlock: unlockAction)
        } else {
            AdminPinLockedView(putBack: putBackAction)
        }
        footer { Button("OK") { dismiss() }.keyboardShortcut(.defaultAction) }
    }

    private var unlockAction: (() -> Void)? {
        guard canUnlock else { return nil }
        return { startUnlocking() }
    }

    private var putBackAction: (() -> Void)? {
        guard model.canPutBackYubiKey else { return nil }
        return { putBack() }
    }

    /// Opens the recovery phrase sheet once this one has closed: two sheets can't swap at once.
    private func putBack() {
        model.putBackWhenSheetCloses = true
        dismiss()
    }

    private var form: some View {
        Group {
            Text(unlocking ? "Unlock your PIN" : "Change \(label)").font(.headline)
            Text(explanation)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Form {
                SecureField(unlocking ? "Admin PIN" : "Current \(label)", text: $current)
                    .focused($focus, equals: .current)
                SecureField("New \(label)", text: $new)
                    .focused($focus, equals: .new)
                SecureField("Repeat new \(label)", text: $repeated)
                    .onSubmit(check)
            }
            .disabled(phase == .changing)
            if let problem {
                Label(problem, systemImage: "exclamationmark.circle")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            } else if let attemptsLeft {
                if kind == .user, !unlocking {
                    PinAttemptsWarning(attemptsLeft: attemptsLeft, device: model.thisDeviceName)
                } else {
                    AdminPinAttemptsWarning(attemptsLeft: attemptsLeft)
                }
            }
            footer {
                if phase == .changing {
                    ProgressView().controlSize(.small)
                }
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(unlocking ? "Unlock PIN" : "Change \(label)", action: check)
                    .keyboardShortcut(.defaultAction)
                    .disabled(current.isEmpty || new.isEmpty || repeated.isEmpty || phase == .changing)
            }
        }
    }

    private var explanation: String {
        let device = model.thisDeviceName.name
        if unlocking {
            return "Your PIN locked after too many wrong attempts. Your Admin PIN unlocks it, and you choose a new PIN. You'll need the new PIN everywhere you use this \(device), in other apps too."
        }
        return kind == .user
            ? "You'll need the new PIN everywhere you use this \(device), in other apps too."
            : "You need the Admin PIN to set up this YubiKey again or to unlock its PIN after too many wrong attempts. Keep it in your password manager."
    }

    private func footer<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        HStack {
            Spacer()
            content()
        }
    }

    private var yubiKey: YubiKeyInfo? {
        if case .ready(_, let info) = model.yubiKeyStatus { info } else { nil }
    }

    /// The attempts left for the PIN typed in the first field.
    private var attemptsLeft: UInt8? {
        kind == .user && !unlocking ? yubiKey?.pinAttemptsLeft : yubiKey?.adminPinAttemptsLeft
    }

    private var label: String { kind == .user ? "PIN" : "Admin PIN" }

    /// A locked PIN on a YubiKey whose Admin PIN still works.
    private var canUnlock: Bool {
        guard let yubiKey else { return false }
        return yubiKey.isYubiKey && yubiKey.adminPinAttemptsLeft > 0
    }

    private func startUnlocking() {
        clearPins()
        problem = nil
        unlocking = true
        phase = .editing
        focus = .current
    }

    /// Checks before anything is sent (UX §6, §6a), then one attempt.
    private func check() {
        guard phase == .editing else { return }
        let found: NewPinProblem?
        if unlocking {
            if !(PinKind.admin.minLength...PinKind.maxLength).contains(current.count) {
                problem = NewPinProblem.length(min: PinKind.admin.minLength, max: PinKind.maxLength).text(.admin)
                return
            }
            found = checkNewPin(current: new, new: new, repeated: repeated, kind: .user)
        } else {
            found = checkNewPin(current: current, new: new, repeated: repeated, kind: kind)
        }
        if let found {
            problem = found.text(kind)
            if found != .length(min: kind.minLength, max: PinKind.maxLength) { focus = .new }
            return
        }
        guard yubiKey != nil else {
            problem = unpluggedText(model.thisDeviceName)
            return
        }
        if attemptsLeft == 0 {
            phase = .locked
            return
        }
        problem = nil
        // At once, before the task starts, so a second Return can't send a second attempt.
        phase = .changing
        Task { await change() }
    }

    private func change() async {
        guard let ident = yubiKey?.ident else { return }
        if kind == .admin || unlocking { return await changeAdmin(ident) }
        phase = .changing
        defer { model.monitor.refresh() }
        do {
            try await YubiKeys.changePin(ident: ident, current: current, new: new)
            clearPins()
            phase = .done
        } catch let error as PinChangeError {
            current = ""
            phase = .editing
            switch error {
            case .Wrong(attemptsLeft: 0), .Locked:
                clearPins()
                phase = .locked
            case .Wrong(let left):
                problem = wrongPinText(left, device: model.thisDeviceName)
                focus = .current
            case .TooShort, .TooLong:
                problem = "PINs must be 6 to 127 characters."
            case .Busy:
                problem = busyText(model.thisDeviceName)
            case .NotFound:
                problem = unpluggedText(model.thisDeviceName)
            case .Other(let detail):
                problem = failedText(detail)
            }
        } catch {
            phase = .editing
            problem = failedText("\(error)")
        }
    }

    /// Change Admin PIN, or Unlock PIN with the Admin PIN.
    private func changeAdmin(_ ident: String) async {
        phase = .changing
        defer { model.monitor.refresh() }
        do {
            if unlocking {
                try await YubiKeys.unlockPin(ident: ident, adminPin: current, newPin: new)
            } else {
                try await YubiKeys.changeAdminPin(ident: ident, current: current, new: new)
            }
            clearPins()
            phase = .done
        } catch let error as SetUpError {
            current = ""
            phase = .editing
            switch error {
            case .WrongAdminPin(attemptsLeft: 0), .AdminPinLocked:
                clearPins()
                phase = .locked
            case .WrongAdminPin(let left):
                problem = wrongAdminPinText(left)
                focus = .current
            case .AdminPinTooShort, .AdminPinTooLong:
                problem = "Admin PINs must be 8 to 127 characters."
            case .NewPinTooShort, .NewPinTooLong:
                problem = "PINs must be 6 to 127 characters."
            case .Busy:
                problem = busyText(.init(kind: .yubiKey))
            case .NotFound:
                problem = unpluggedText(.init(kind: .yubiKey))
            case .NotPossible, .Partial, .AdminPinNotChanged, .Unfinished, .Other:
                problem = failedText(error.localizedDescription)
            }
        } catch {
            phase = .editing
            problem = failedText("\(error)")
        }
    }

    private func clearPins() {
        current = ""
        new = ""
        repeated = ""
    }
}
