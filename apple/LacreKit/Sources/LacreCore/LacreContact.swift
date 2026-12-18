import Foundation

/// Lacre's own key (support@lacre.cc), so the contacts don't start empty (UX §7.1). Everyone
/// gets it once, marked as verified: it comes inside the signed app, which is as good a channel
/// as comparing the fingerprint. Deleted, it doesn't come back.
public enum LacreContact {
    public static let fingerprint = "2E923EA192043D22F424FA572AA4DBE9EDFD0AF6"
    static let addedKey = "lacreContactAdded"
    static let publicKey = """
        -----BEGIN PGP PUBLIC KEY BLOCK-----

        xjMEaw9VnRYJKwYBBAHaRw8BAQdA+CYU/ADl3+OW3qcLkrlkyyDuLtLHLpAW74N2
        0bE1C97NGExhY3JlIDxzdXBwb3J0QGxhY3JlLmNjPsKTBBMWCAA7BYJrD1WdApsD
        FiEELpI+oZIEPSL0JPpXKqTb6e39CvYFCQPDtFMCGQEECwkIBwQVCgkIBBYCAQAC
        HgEACgkQKqTb6e39CvaVLwEAmFwhgGh78NtPbO1cu9BJuKeMijaWusoWWd7Gqvt6
        QQoBAN34M5DXgmBqnj6KqLFYN1bbVXmRQCAo90yGj7hiqB0DzjgEaw9VnRIKKwYB
        BAGXVQEFAQEHQE59ivbxrzYG2sk6+C6wCrfJgrd8jauhm8kTIXpi4x1SAwEIB8J+
        BBgWCAAmBYJrD1WdApsMFiEELpI+oZIEPSL0JPpXKqTb6e39CvYFCQPDtFMACgkQ
        KqTb6e39CvbswgD/dBdnvVBuw53zA9kULqczzRo/gc3z8Ttqyeyow+it5xoBAK9X
        qQNmINcYfqVByElCgXiMe2ukHjGpk+rtm2cqYb0M
        =fwKC
        -----END PGP PUBLIC KEY BLOCK-----
        """

    /// Adds it to `contacts` unless it was added before (`defaults` remembers). True if added.
    public static func addOnce(to contacts: inout [Contact], ownFingerprint: String?, defaults: UserDefaults) -> Bool {
        guard !defaults.bool(forKey: addedKey),
            let key = publicKeys(data: Data(publicKey.utf8)).first(where: { $0.fingerprint == fingerprint })
        else { return false }
        defaults.set(true, forKey: addedKey)
        // Already a contact (added by hand): left as it is.
        guard !contacts.add([key], ownFingerprint: ownFingerprint, source: .lacre).added.isEmpty,
            let i = contacts.firstIndex(where: { $0.fingerprint == fingerprint })
        else { return false }
        contacts[i].verified = true
        return true
    }

    /// Delete All Data: as if Lacre were just installed, so it's added again.
    public static func forget(defaults: UserDefaults) {
        defaults.removeObject(forKey: addedKey)
    }
}
