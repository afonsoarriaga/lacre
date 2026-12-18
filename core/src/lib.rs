//! Lacre core.
//!
//! - [`message`]: encrypt, decrypt, sign, verify (against rPGP key traits, so the YubiKey and
//!   software test keys share one code path)
//! - [`keys`]: public keys and fingerprints
//! - [`detect`]: what was dropped or pasted
//! - [`email`]: emails carrying OpenPGP (PGP/MIME, inline), turned into text to show
//! - [`card`]: the YubiKey's OpenPGP application over PC/SC
//! - [`contacts`]: other people's keys: reading, finding by email
//! - [`own_key`]: finding and checking the user's own public key during setup
//! - [`new_key`]: a key with its secret keys, to put on an empty YubiKey (D8, D11)
//! - [`mac_key`]: every key Lacre makes, from a 24-word recovery phrase, and kept on this Mac (D10)
//! - [`outgoing`]: emails sent from Apple Mail, signed or encrypted as PGP/MIME (D27)
//!
//! Safety rules (see docs/DEVELOPMENT.md): no admin or destructive card operations (enforced by
//! clippy.toml), one PIN attempt per user action, no secrets in logs.

pub mod archive;
pub mod card;
pub mod contacts;
pub mod detect;
pub mod email;
pub mod keys;
pub mod mac_key;
pub mod message;
pub mod new_key;
pub mod outgoing;
pub mod own_key;

/// Version of this crate, for "About" and diagnostics.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
