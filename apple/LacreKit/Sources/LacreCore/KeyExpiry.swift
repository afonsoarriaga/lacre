import Foundation

/// Your own key's expiry, when it needs attention (UX §6).
public enum KeyExpiry: Equatable, Sendable {
    /// Within 60 days: time to renew it, and for people to get the new date.
    case soon(Date)
    case passed(Date)

    static let warning: TimeInterval = 60 * 24 * 3600

    /// `nil` when there's nothing to do: the key never expires, or not for a while.
    public init?(expires: Date?, at now: Date = .now) {
        guard let expires else { return nil }
        if expires <= now {
            self = .passed(expires)
        } else if expires.timeIntervalSince(now) < Self.warning {
            self = .soon(expires)
        } else {
            return nil
        }
    }
}
