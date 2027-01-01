import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Drag a decrypted file out to a folder (UX §3.3a, D17). A file promise: the Finder says where
/// it was dropped and only then is it written, there and nowhere else. SwiftUI's own dragging
/// would need a decrypted copy on disk first.
struct FileDragSource: NSViewRepresentable {
    let name: String
    let type: UTType
    let data: Data

    func makeNSView(context: Context) -> DragView { DragView() }

    func updateNSView(_ view: DragView, context: Context) {
        view.file = self
        view.toolTip = "Drag it to a folder to save it"
    }

    final class DragView: NSView, NSDraggingSource {
        var file: FileDragSource?
        private var pressed: NSEvent?
        private var promise: Promise?

        // The row's own text describes the file, and Save… does the same without a mouse.
        override func isAccessibilityElement() -> Bool { false }

        override func mouseDown(with event: NSEvent) { pressed = event }
        override func mouseUp(with event: NSEvent) { pressed = nil }

        override func mouseDragged(with event: NSEvent) {
            guard let file, let start = pressed,
                hypot(event.locationInWindow.x - start.locationInWindow.x, event.locationInWindow.y - start.locationInWindow.y) > 3
            else { return }
            pressed = nil
            let promise = Promise(name: file.name, data: file.data)
            let provider = NSFilePromiseProvider(fileType: file.type.identifier, delegate: promise)
            // The provider doesn't keep its delegate; this does, also if the message is closed
            // before the file is written.
            provider.userInfo = promise
            self.promise = promise
            let item = NSDraggingItem(pasteboardWriter: provider)
            let point = convert(start.locationInWindow, from: nil)
            item.setDraggingFrame(
                NSRect(x: point.x - 16, y: point.y - 16, width: 32, height: 32),
                contents: NSWorkspace.shared.icon(for: file.type))
            beginDraggingSession(with: [item], event: start, source: self)
        }

        /// A copy, to other apps only: dropping it back on Lacre does nothing.
        func draggingSession(_ session: NSDraggingSession, sourceOperationMaskFor context: NSDraggingContext) -> NSDragOperation {
            context == .outsideApplication ? .copy : []
        }

        func draggingSession(_ session: NSDraggingSession, endedAt screenPoint: NSPoint, operation: NSDragOperation) {
            // Dropped nowhere: the drag pasteboard mustn't keep the decrypted file.
            if operation.isEmpty { promise?.forget() }
            promise = nil
        }
    }
}

/// The file, until it's written. Called off the main thread.
nonisolated private final class Promise: NSObject, NSFilePromiseProviderDelegate, @unchecked Sendable {
    private let name: String
    private let lock = NSLock()
    private var data: Data?
    private let queue = OperationQueue()

    init(name: String, data: Data) {
        self.name = name
        self.data = data
    }

    func forget() {
        lock.withLock { data = nil }
    }

    func filePromiseProvider(_ provider: NSFilePromiseProvider, fileNameForType fileType: String) -> String { name }

    func operationQueue(for provider: NSFilePromiseProvider) -> OperationQueue { queue }

    func filePromiseProvider(
        _ provider: NSFilePromiseProvider, writePromiseTo url: URL, completionHandler: @escaping (Error?) -> Void
    ) {
        do {
            guard let data = lock.withLock({ data }) else { throw CocoaError(.fileNoSuchFile) }
            // Never over a file that's already there (the Finder picks a free name itself).
            try data.write(to: url, options: .withoutOverwriting)
            forget()
            completionHandler(nil)
        } catch {
            completionHandler(error)
        }
    }
}
