import LacreCore
import CryptoTokenKit
import Foundation
import Observation

/// Notices YubiKeys being plugged in and out, and keeps the latest scan.
///
/// CryptoTokenKit tells us when the list of readers changes (a YubiKey is its own reader); the
/// scan itself goes through the Rust core and is read-only: SELECT and GET DATA, never a PIN.
/// While another app holds the YubiKey, it scans again every few seconds (UX §5 "Busy": "It
/// retries automatically once the YubiKey is free"). A busy scan sends nothing to the card.
@Observable
final class YubiKeyMonitor {
    private(set) var readers: [ReaderState] = []
    private(set) var scanError: ScanError?
    private(set) var hasScanned = false

    @ObservationIgnored private var slotObservation: NSKeyValueObservation?
    @ObservationIgnored private var isScanning = false
    @ObservationIgnored private var needsAnotherScan = false
    @ObservationIgnored private var pending: Task<Void, Never>?
    /// Failed scans in a row; a few are retried (e.g. caught mid-reset after an operation).
    @ObservationIgnored private var failures = 0

    #if DEBUG
        /// Snapshots only (DebugSnapshots): made-up readers, and no more scans.
        @ObservationIgnored private var debugReaders = false

        func debugShow(_ readers: [ReaderState]) {
            debugReaders = true
            self.readers = readers
            scanError = nil
            hasScanned = true
        }
    #endif

    private static let settleDelay = Duration.milliseconds(400)
    private static let busyRetryDelay = Duration.seconds(2)
    private static let fallbackPollDelay = Duration.seconds(3)

    func start() {
        guard slotObservation == nil, pending == nil else { return }
        if let manager = TKSmartCardSlotManager.default {
            slotObservation = manager.observe(\.slotNames, options: [.initial, .new]) {
                @Sendable [weak self] _, _ in
                Task { @MainActor in self?.scan(after: Self.settleDelay) }
            }
        } else {
            // No CryptoTokenKit access: fall back to scanning now and then.
            scan()
        }
    }

    /// Scan now (e.g. when My Key opens, so the PIN counter is fresh).
    func refresh() {
        scan()
    }

    private func scan(after delay: Duration? = nil) {
        pending?.cancel()
        pending = Task {
            if let delay {
                try? await Task.sleep(for: delay)
                if Task.isCancelled { return }
            }
            await runScan()
        }
    }

    private func runScan() async {
        #if DEBUG
            if debugReaders { return }
        #endif
        if isScanning {
            needsAnotherScan = true
            return
        }
        isScanning = true
        repeat {
            needsAnotherScan = false
            do {
                readers = try await YubiKeys.scan()
                scanError = nil
            } catch let error as ScanError {
                readers = []
                scanError = error
            } catch {
                readers = []
                scanError = .Other(detail: String(describing: error))
            }
        } while needsAnotherScan
        isScanning = false
        hasScanned = true

        let failed = (scanError != nil && scanError != .NoReaders)
            || readers.contains { if case .failed = $0 { true } else { false } }
        failures = failed ? failures + 1 : 0

        if YubiKeyStatus.anyBusy(readers) || (failed && failures <= 3) {
            scan(after: Self.busyRetryDelay)
        } else if slotObservation == nil {
            scan(after: Self.fallbackPollDelay)
        }
    }
}
