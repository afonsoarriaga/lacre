import LacreCore
import SwiftUI

/// The hardware moments of one decrypt or sign, as a sheet over the main window (UX §5).
struct OperationSheet: View {
    @Environment(AppModel.self) private var model
    let operation: OperationModel

    // Only while the field is on screen; handed over and cleared on Continue.
    @State private var pin = ""
    @FocusState private var pinFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            switch operation.step {
            case .unlocking:
                EmptyView()  // macOS shows its own Touch ID panel; the sheet isn't shown.
            case .waiting:
                Label("Plug in your \(model.deviceName.name)", systemImage: "key.horizontal")
                    .font(.headline)
                Text("Lacre continues when it's plugged in.").foregroundStyle(.secondary)
                footer { cancelButton }
            case .busy:
                BusyView(device: model.thisDeviceName, tryAgain: model.monitor.refresh)
                footer { cancelButton }
            case .different:
                Text("This isn't your \(model.thisDeviceName.name)").font(.headline)
                if let setup = model.setup {
                    Text("It doesn't hold your private key. Plug in the \(setup.deviceName.name) ending in \(String(String(setup.yubiKeySerial).suffix(4))), or a spare with the same key.")
                        .foregroundStyle(.secondary)
                }
                footer {
                    Button("Use This \(model.thisDeviceName.title) Instead…") { model.setUpAgain() }
                    Button("OK") { model.cancelOperation() }.keyboardShortcut(.defaultAction)
                }
            case .pin:
                pinEntry
            case .working:
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text(operation.workingText)
                }
                .frame(maxWidth: .infinity, minHeight: 60)
            case .touch:
                TouchPrompt(device: model.thisDeviceName).frame(maxWidth: .infinity)
            case .unplugged:
                Text("Your \(model.deviceName.name) was unplugged.").font(.headline)
                Text("Plug it back in and try again.").foregroundStyle(.secondary)
                footer {
                    cancelButton
                    Button("Try Again") { operation.tryAgain(model.yubiKeyStatus) }
                        .keyboardShortcut(.defaultAction)
                }
            case .touchTimeout:
                Text(
                    model.thisDeviceName.kind == .ledger
                        ? "You didn't confirm on your Ledger in time."
                        : "Your \(model.thisDeviceName.name) wasn't touched in time."
                ).font(.headline)
                footer {
                    cancelButton
                    Button("Try Again") { operation.tryAgain(model.yubiKeyStatus) }
                        .keyboardShortcut(.defaultAction)
                }
            case .locked:
                PinLockedView(device: model.thisDeviceName, unlock: unlockAction)
                footer { Button("OK") { model.cancelOperation() }.keyboardShortcut(.defaultAction) }
            case .failed(let detail):
                Text("Something went wrong").font(.headline)
                Text("Nothing was changed. Try again.\nIf it keeps happening, this detail helps: \(detail)")
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                footer { Button("OK") { model.cancelOperation() }.keyboardShortcut(.defaultAction) }
            }
        }
        .padding(24)
        .frame(width: 420)
        .onDisappear { pin = "" }
    }

    private var pinEntry: some View {
        Group {
            HStack(spacing: 14) {
                HeroIcon(symbol: "key.horizontal.fill", size: 52)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Enter your \(model.thisDeviceName.name) PIN").font(.title3).fontWeight(.semibold)
                    Text(operation.subtitle).foregroundStyle(.secondary)
                }
            }
            .padding(.bottom, 4)
            SecureField("PIN", text: $pin)
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .focused($pinFocused)
                .onAppear { pinFocused = true }
                .onSubmit(submit)
            if let problem = operation.problem {
                Label(problem, systemImage: "exclamationmark.circle")
                    .foregroundStyle(.red)
            }
            if operation.problem == nil {
                PinAttemptsWarning(attemptsLeft: operation.attemptsLeft, device: model.thisDeviceName)
            }
            footer {
                cancelButton
                Button("Continue", action: submit)
                    .keyboardShortcut(.defaultAction)
                    .disabled(pin.isEmpty)
            }
        }
    }

    /// Unlock PIN… (D9): on a YubiKey whose Admin PIN isn't locked.
    private var unlockAction: (() -> Void)? {
        guard case .ready(_, let info) = model.yubiKeyStatus, info.isYubiKey, info.adminPinAttemptsLeft > 0 else { return nil }
        return {
            model.cancelOperation()
            model.isUnlockingPin = true
        }
    }

    private var cancelButton: some View {
        Button("Cancel") { model.cancelOperation() }
            .keyboardShortcut(.cancelAction)
    }

    private func submit() {
        guard !pin.isEmpty else { return }
        let typed = pin
        pin = ""  // The field clears after every attempt (UX §5).
        model.submit(pin: typed)
    }

    private func footer<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        HStack {
            Spacer()
            content()
        }
    }
}
