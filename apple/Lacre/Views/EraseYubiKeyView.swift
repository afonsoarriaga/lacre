import LacreCore
import SwiftUI

/// Erase This YubiKey… (UX §6a, D8): its OpenPGP keys are erased for good and its PINs go back
/// to the defaults, so it can be set up again. The Admin PIN is typed once per click on the
/// confirmation, never retried; when it's locked, the YubiKey is erased without it.
struct EraseYubiKeyView: View {
    @Environment(AppModel.self) private var app
    @Environment(\.dismiss) private var dismiss
    let target: YubiKeyInfo
    /// Called after Done, once it's erased.
    var erased: () -> Void = {}

    private enum Phase { case editing, erasing, done }

    @State private var phase = Phase.editing
    // Kept only while the sheet is open; cleared after each attempt and when it closes.
    @State private var adminPin = ""
    @State private var attemptsLeft: UInt8 = 3
    @State private var problem: String?
    @State private var isConfirming = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if phase == .done {
                Label("This YubiKey is erased.", systemImage: "checkmark.circle.fill")
                    .font(.headline)
                    .symbolRenderingMode(.multicolor)
                Text("Its PIN is 123456 and its Admin PIN is 12345678 again. Lacre can set it up now.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                footer {
                    Button("Done") {
                        dismiss()
                        erased()
                    }
                    .keyboardShortcut(.defaultAction)
                }
            } else {
                form
            }
        }
        .padding(24)
        .frame(width: 440)
        .onAppear {
            attemptsLeft = target.adminPinAttemptsLeft
            focused = true
        }
        .onDisappear { adminPin = "" }
        .alert("Erase this YubiKey for good?", isPresented: $isConfirming) {
            Button("Cancel", role: .cancel) {}
            Button("Erase", role: .destructive) { Task { await erase() } }
        } message: {
            Text("This can't be undone.")
        }
    }

    private var form: some View {
        Group {
            Label("Erase this YubiKey", systemImage: "exclamationmark.triangle.fill")
                .font(.title3)
                .fontWeight(.semibold)
                .foregroundStyle(.red)
            Text(
                "This erases the OpenPGP keys on the YubiKey ending in \(target.serialSuffix). Its other uses, like TOTP and passkeys, aren't touched. If there's no other copy of these keys (another YubiKey, a backup or a recovery phrase), they're gone for good, and messages encrypted to them can't be read again. Its PIN goes back to 123456 and its Admin PIN to 12345678."
            )
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            if attemptsLeft == 0 {
                Label(
                    "Its Admin PIN is locked after too many wrong tries, so its keys can't be changed any more. Erasing it doesn't need the Admin PIN and makes it usable again.",
                    systemImage: "lock.fill")
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Type its Admin PIN. If it was never changed, it's 12345678.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Form {
                    SecureField("Admin PIN", text: $adminPin)
                        .focused($focused)
                        .onSubmit(check)
                }
                .disabled(phase == .erasing)
                AdminPinAttemptsWarning(attemptsLeft: attemptsLeft)
            }
            if let problem {
                Label(problem, systemImage: "exclamationmark.circle")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            footer {
                if phase == .erasing { ProgressView().controlSize(.small) }
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(phase == .erasing)
                Button("Erase YubiKey", role: .destructive, action: check)
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .disabled(phase == .erasing || (attemptsLeft > 0 && adminPin.isEmpty))
            }
        }
    }

    private func footer(@ViewBuilder _ content: () -> some View) -> some View {
        HStack {
            Spacer()
            content()
        }
        .controlSize(.large)
        .padding(.top, 4)
    }

    /// Local checks first (they cost no attempt), then the confirmation.
    private func check() {
        guard phase == .editing else { return }
        if attemptsLeft > 0, !((PinKind.admin.minLength...PinKind.maxLength).contains(adminPin.count)) {
            problem = "Admin PINs must be 8 to 127 characters."
            return
        }
        problem = nil
        isConfirming = true
    }

    private func erase() async {
        let pin = attemptsLeft == 0 ? nil : adminPin
        adminPin = ""
        phase = .erasing
        defer { app.monitor.refresh() }
        do {
            try await YubiKeys.erase(ident: target.ident, adminPin: pin, ownKey: app.setup?.publicKey)
            phase = .done
        } catch let error as EraseError {
            phase = .editing
            focused = true
            switch error {
            case .WrongAdminPin(attemptsLeft: 0), .AdminPinLocked:
                attemptsLeft = 0
                problem = "That Admin PIN wasn't right, and it's now locked. Lacre can still erase this YubiKey without it."
            case .WrongAdminPin(let left):
                attemptsLeft = left
                problem = wrongAdminPinText(left)
            case .AdminPinTooShort, .AdminPinTooLong:
                problem = "Admin PINs must be 8 to 127 characters."
            case .NotYubiKey:
                problem = "Lacre only erases YubiKeys."
            case .YourKey:
                problem = "This YubiKey holds your key, so Lacre doesn't erase it."
            case .Busy:
                problem = busyText(.init(kind: .yubiKey))
            case .NotFound:
                problem = "The YubiKey was unplugged. Plug it back in and try again."
            case .Unfinished:
                problem = "Erasing didn't finish. Unplug the YubiKey, plug it back in, and erase it again."
            case .Other(let detail):
                problem = failedText(detail, nothing: "Nothing was erased.")
            }
        } catch {
            phase = .editing
            problem = failedText("\(error)", nothing: "Nothing was erased.")
        }
    }
}

extension View {
    /// The Erase sheet for `AppModel.erasingYubiKey` (D8).
    func eraseYubiKeySheet(_ app: AppModel) -> some View {
        sheet(isPresented: Binding(get: { app.erasingYubiKey != nil }, set: { if !$0 { app.erasingYubiKey = nil } })) {
            if let target = app.erasingYubiKey {
                EraseYubiKeyView(target: target).environment(app)
            }
        }
    }
}

/// My Key's Danger zone (UX §6a): Erase This YubiKey… when the one plugged in isn't yours.
struct DangerZoneSection: View {
    @Environment(AppModel.self) private var app
    let yubiKey: YubiKeyInfo

    var body: some View {
        Section {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Erase this YubiKey").fontWeight(.medium)
                    Text("This YubiKey isn't yours. Erase its OpenPGP keys for good so Lacre can put your key on it.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button(role: .destructive) { app.erasingYubiKey = yubiKey } label: {
                    Text("Erase This YubiKey…").foregroundStyle(.red)
                }
            }
            .padding(.vertical, 6)
        } header: {
            Label("Danger zone", systemImage: "exclamationmark.octagon.fill")
                .foregroundStyle(.red)
        }
    }
}

extension View {
    /// Lacre ▸ Delete All Data… (D24, UX §8): the confirmation, then everything is deleted.
    func deleteAllDataAlert(_ model: AppModel) -> some View {
        @Bindable var model = model
        let message =
            model.keyIsOnThisMac
            ? "This deletes your private key from this Mac, and your contacts, including who you verified. It can't be undone. Only your recovery phrase brings your key back: without it, you can't read messages sent to you any more."
            : model.setup != nil
                ? "Lacre forgets your \(model.deviceName.name) and your contacts, including who you verified. It can't be undone. Your keys stay on your \(model.deviceName.name): plug it in to set Lacre up again."
                : "Lacre forgets your contacts, including who you verified. It can't be undone."
        return alert("Delete all of Lacre's data?", isPresented: $model.isConfirmingDeleteAll) {
            Button("Delete All Data", role: .destructive, action: model.deleteAllData)
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(message)
        }
    }
}
