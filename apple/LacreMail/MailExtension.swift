import LacreCore
import MailKit

/// Lacre's Mail extension (D27): Mail asks it about each email it shows and sends.
/// Mail calls extensions on background threads, although MailKit's protocols are marked for the
/// main actor: everything here is nonisolated, or Swift's isolation check stops the extension.
nonisolated final class MailExtension: NSObject, MEExtension {
    nonisolated func handlerForMessageSecurity() -> any MEMessageSecurityHandler {
        MailLink.noteSeenInMail()  // Lets the app's Apple Mail row know it's turned on in Mail.
        return MessageSecurityHandler.shared
    }
}
