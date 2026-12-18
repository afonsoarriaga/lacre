//! The YubiKey setup (DECISIONS D8, D9): putting a key made by Lacre onto an
//! empty YubiKey 5, changing the Admin PIN, erasing a YubiKey's OpenPGP keys, and unlocking a
//! locked PIN with the Admin PIN.
//!
//! This is the only file allowed to call the admin methods banned in clippy.toml, each at its
//! call site. The rules:
//! - Keys go only onto a YubiKey 5 with firmware 5.2.3 or later whose slots are empty or already
//!   hold this very key (a setup tried again, [`eligibility_for`]), checked on the same
//!   connection right before anything is written. Other keys are never replaced.
//! - Erasing ([`erase`]) is for YubiKeys only, never one holding the user's own key, and needs
//!   the Admin PIN typed once, or the Admin PIN already locked. It never sends wrong PINs on
//!   purpose (openpgp-card's `factory_reset` does; it stays banned). The one exception
//!   ([`erase_to_restore`], D9): the user's own YubiKey, when its Admin PIN is locked and the
//!   user has typed the recovery phrase of the very key on it, so it can be put back.
//! - Unlocking the PIN ([`unlock_pin`], D9): YubiKeys only, the Admin PIN typed once, the new
//!   PIN checked locally before anything is sent.
//! - The Admin PIN follows the PIN rules (`pin::verify_admin_once`, `pin::change_admin_once`):
//!   counter first, nothing at 0, local checks, one attempt per user action.
//! - The card is locked again afterwards (D5).

use openpgp_card::{Card, state::Transaction};
use pgp::{
    packet::{SecretKey, SecretSubkey},
    types::KeyDetails,
};
use secrecy::SecretString;

use super::{
    KeyType,
    pin::{self, AdminPinCard, PinCounters, PinError},
    reader::{self, OpenError},
    status::{self, CardStatus},
};
use crate::new_key::NewKey;

const YUBICO: u16 = 0x0006;
/// Curve25519 on the YubiKey's OpenPGP application.
const MIN_FIRMWARE: [u32; 3] = [5, 2, 3];

/// Why a device can't be set up by Lacre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotEligible {
    #[error("only YubiKeys can be set up")]
    NotYubiKey,
    #[error("this YubiKey's firmware is too old")]
    OldFirmware,
    #[error("this YubiKey already has keys")]
    HasKeys,
    #[error("this YubiKey's PIN is locked")]
    PinLocked,
    #[error("this YubiKey's Admin PIN is locked")]
    AdminPinLocked,
}

/// Can Lacre set up this device? Read-only: looks at a status already read.
pub fn eligibility(s: &CardStatus) -> Result<(), NotEligible> {
    if s.manufacturer_id != YUBICO {
        return Err(NotEligible::NotYubiKey);
    }
    if !firmware_at_least(s.firmware.as_deref(), MIN_FIRMWARE) {
        return Err(NotEligible::OldFirmware);
    }
    if s.signing.key.is_some() || s.decryption.key.is_some() || s.authentication.key.is_some() {
        return Err(NotEligible::HasKeys);
    }
    if s.pin_attempts_left == 0 {
        return Err(NotEligible::PinLocked);
    }
    if s.admin_pin_attempts_left == 0 {
        return Err(NotEligible::AdminPinLocked);
    }
    Ok(())
}

/// [`eligibility`] for putting `key` on the card: slots that already hold this very key (from a
/// setup that didn't finish) count as empty.
pub fn eligibility_for(s: &CardStatus, key: &NewKey) -> Result<(), NotEligible> {
    let (want_sig, want_dec) = key_fingerprints(key);
    let holds = |slot: &status::SlotStatus, want: &str| {
        slot.key
            .as_ref()
            .is_some_and(|k| k.fingerprint.eq_ignore_ascii_case(want))
    };
    let mut s = s.clone();
    if holds(&s.signing, &want_sig) {
        s.signing.key = None;
    }
    if holds(&s.decryption, &want_dec) {
        s.decryption.key = None;
    }
    eligibility(&s)
}

fn key_fingerprints(key: &NewKey) -> (String, String) {
    (
        hex::encode_upper(key.signing_key().fingerprint().as_bytes()),
        hex::encode_upper(key.decryption_key().fingerprint().as_bytes()),
    )
}

fn firmware_at_least(firmware: Option<&str>, min: [u32; 3]) -> bool {
    let Some(firmware) = firmware else {
        return false;
    };
    let mut parts = firmware.split('.').map(|p| p.parse::<u32>().ok());
    let mut version = [0u32; 3];
    for v in &mut version {
        match parts.next() {
            Some(Some(n)) => *v = n,
            Some(None) => return false,
            None => break,
        }
    }
    version >= min
}

#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    #[error(transparent)]
    Open(#[from] OpenError),
    /// Nothing was written.
    #[error(transparent)]
    NotEligible(#[from] NotEligible),
    /// The Admin PIN: wrong, locked, too short or long. Nothing was written.
    #[error(transparent)]
    AdminPin(#[from] PinError),
    /// The card refused before anything was written.
    #[error("card error: {0}")]
    Card(String),
    /// Writing failed after it started: the card may hold part of the key.
    #[error("the YubiKey may hold part of the key: {0}")]
    Partial(String),
    /// The keys are on the YubiKey, but the Admin PIN couldn't be changed.
    #[error("the keys are on the YubiKey, but the Admin PIN wasn't changed: {0}")]
    AdminPinNotChanged(String),
    /// Erasing: this YubiKey holds the user's own key. Nothing was sent.
    #[error("this YubiKey holds your key")]
    YourKey,
    /// Erasing without the Admin PIN, which isn't locked. Nothing was sent.
    #[error("the Admin PIN is needed")]
    AdminPinNeeded,
    /// Erasing started but didn't finish: the OpenPGP application may be switched off.
    #[error("erasing didn't finish: {0}")]
    EraseUnfinished(String),
    /// Restoring: the YubiKey doesn't hold exactly this key. Nothing was sent.
    #[error("this YubiKey holds another key")]
    NotThisKey,
    /// Unlocking the PIN: the new PIN is too short or too long. Nothing was sent.
    #[error("the new PIN: {0}")]
    NewPin(PinError),
}

/// What setting up needs from the card. The real card ([`Card<Transaction>`]) and a fake in
/// tests implement it, so the order of steps and the checks are tested without a YubiKey.
pub trait ProvisionCard: AdminPinCard {
    /// Fresh status (no cache).
    fn status(&mut self) -> Result<CardStatus, String>;
    /// Import the main key into the signing slot.
    fn import_signing(&mut self, key: &SecretKey) -> Result<(), String>;
    /// Import the encryption subkey into the decryption slot.
    fn import_decryption(&mut self, key: &SecretSubkey) -> Result<(), String>;
    /// TERMINATE DF: accepted after the Admin PIN, or when it is locked.
    fn terminate(&mut self) -> Result<(), String>;
    /// ACTIVATE FILE, after `terminate`: the OpenPGP application starts again, empty, with the
    /// default PINs.
    fn activate(&mut self) -> Result<(), String>;
    /// RESET RETRY COUNTER for the PIN, after the Admin PIN: sets `new` and unlocks the PIN.
    fn reset_pin(&mut self, new: SecretString) -> Result<(), String>;
}

/// Put `key` on the empty YubiKey `ident` (or one holding part of this key, from a setup that
/// didn't finish) and change its Admin PIN from `admin_pin` to
/// `new_admin_pin`. One Admin PIN attempt. The user PIN is changed beforehand, separately
/// (`pin::change_once`). Blocks on the YubiKey.
pub fn set_up(
    ident: &str,
    key: &NewKey,
    admin_pin: SecretString,
    new_admin_pin: SecretString,
) -> Result<(), ProvisionError> {
    let _one = reader::one_at_a_time()?;
    let (reader_name, mut card) = reader::open_one_in_reader(Some(ident))?;
    let result = (|| {
        let mut tx = card
            .transaction()
            .map_err(|e| ProvisionError::Card(e.to_string()))?;
        set_up_on(&mut tx, key, admin_pin, new_admin_pin)
    })();
    drop(card);
    let _ = reader::lock(&reader_name);
    result
}

/// The steps of [`set_up`], on a card that is already open.
pub fn set_up_on(
    card: &mut impl ProvisionCard,
    key: &NewKey,
    admin_pin: SecretString,
    new_admin_pin: SecretString,
) -> Result<(), ProvisionError> {
    // Check the new Admin PIN locally first, so a typo can't leave the old one in place after
    // the keys are written.
    let counters = card.admin_pin_counters()?;
    pin::check_length_min(
        secrecy::ExposeSecret::expose_secret(&new_admin_pin),
        pin::ADMIN_PIN_MIN_LEN,
        counters.max_len,
    )?;

    // Still empty (or holding only this key), on this very connection.
    let before = card.status().map_err(ProvisionError::Card)?;
    eligibility_for(&before, key)?;

    pin::verify_admin_once(card, admin_pin.clone())?;

    let partial_or_card = |card: &mut dyn ProvisionCard, detail: String| match card.status() {
        Ok(s) if eligibility(&s).is_ok() => ProvisionError::Card(detail),
        _ => ProvisionError::Partial(detail),
    };
    if let Err(e) = card.import_signing(key.signing_key()) {
        return Err(partial_or_card(card, e));
    }
    if let Err(e) = card.import_decryption(key.decryption_key()) {
        return Err(ProvisionError::Partial(e));
    }

    // The card now holds exactly this key.
    let after = card.status().map_err(ProvisionError::Partial)?;
    let fp = |k: &Option<status::SlotKey>| k.as_ref().map(|k| k.fingerprint.to_ascii_uppercase());
    let (want_sig, want_dec) = key_fingerprints(key);
    if fp(&after.signing.key) != Some(want_sig) || fp(&after.decryption.key) != Some(want_dec) {
        return Err(ProvisionError::Partial(
            "the YubiKey shows other keys than the ones sent".into(),
        ));
    }

    pin::change_admin_once(card, admin_pin, new_admin_pin)
        .map_err(|e| ProvisionError::AdminPinNotChanged(e.to_string()))
}

/// Change the Admin PIN of the YubiKey `ident`: one attempt, after reading the counter. The
/// caller has asked the user to confirm. Blocks on the YubiKey.
pub fn change_admin_pin(
    ident: &str,
    current: SecretString,
    new: SecretString,
) -> Result<(), ProvisionError> {
    let _one = reader::one_at_a_time()?;
    let mut card = reader::open_one(Some(ident))?;
    let mut tx = card
        .transaction()
        .map_err(|e| ProvisionError::Card(e.to_string()))?;
    let s = status::read_status_in(&mut tx).map_err(|e| ProvisionError::Card(e.to_string()))?;
    if s.manufacturer_id != YUBICO {
        return Err(NotEligible::NotYubiKey.into());
    }
    Ok(pin::change_admin_once(&mut tx, current, new)?)
}

/// Erase the OpenPGP keys of the YubiKey `ident`: its keys are gone for good, and its PIN and
/// Admin PIN go back to 123456 and 12345678. `admin_pin`: typed once by the user; `None` only
/// when the Admin PIN is locked. `holds_yours`: refuse when this is true of the card. The
/// caller has asked the user to confirm. Blocks on the YubiKey.
pub fn erase(
    ident: &str,
    admin_pin: Option<SecretString>,
    holds_yours: impl Fn(&CardStatus) -> bool,
) -> Result<(), ProvisionError> {
    let _one = reader::one_at_a_time()?;
    let (reader_name, mut card) = reader::open_one_in_reader(Some(ident))?;
    let result = (|| {
        let mut tx = card
            .transaction()
            .map_err(|e| ProvisionError::Card(e.to_string()))?;
        erase_on(&mut tx, admin_pin, holds_yours)
    })();
    drop(card);
    let _ = reader::lock(&reader_name);
    result
}

/// Whether the card holds your key, so it must not be erased (D8). `own_key`: your public key
/// (armored), `None` if Lacre isn't set up yet, when there is nothing of yours to protect.
/// Yours: its decryption key is part of your key, or its signing or authentication key is and
/// its decryption slot isn't empty. A YubiKey holding only your signing key comes from a setup
/// that didn't finish, and can be erased. If your key can't be read, every YubiKey counts as
/// yours: Lacre can't tell.
pub fn holds_your_key(s: &CardStatus, own_key: Option<&[u8]>) -> bool {
    let Some(own) = own_key else {
        return false;
    };
    let Ok(cert) = crate::keys::load_cert(own) else {
        return true;
    };
    let ours = |slot: &status::SlotStatus| {
        slot.key
            .as_ref()
            .is_some_and(|k| crate::keys::has_component(&cert, &k.fingerprint))
    };
    ours(&s.decryption)
        || (s.decryption.key.is_some() && (ours(&s.signing) || ours(&s.authentication)))
}

/// The steps of [`erase`], on a card that is already open.
pub fn erase_on(
    card: &mut impl ProvisionCard,
    admin_pin: Option<SecretString>,
    holds_yours: impl Fn(&CardStatus) -> bool,
) -> Result<(), ProvisionError> {
    let s = card.status().map_err(ProvisionError::Card)?;
    if s.manufacturer_id != YUBICO {
        return Err(NotEligible::NotYubiKey.into());
    }
    if holds_yours(&s) {
        return Err(ProvisionError::YourKey);
    }
    match admin_pin {
        Some(pin) => pin::verify_admin_once(card, pin)?,
        // A locked Admin PIN is what lets a YubiKey be erased without it. Read again: fresh.
        None if card.admin_pin_counters()?.attempts_left == 0 => {}
        None => return Err(ProvisionError::AdminPinNeeded),
    }
    terminate_and_activate(card)
}

fn terminate_and_activate(card: &mut impl ProvisionCard) -> Result<(), ProvisionError> {
    // Refused: nothing changed.
    card.terminate().map_err(ProvisionError::Card)?;
    // Not a PIN: asking once more is harmless, and leaving it switched off is worse.
    card.activate()
        .or_else(|_| card.activate())
        .map_err(ProvisionError::EraseUnfinished)
}

/// Erase the user's own YubiKey `ident` so `key` can be put back on it (D9): its Admin PIN is
/// locked, so nothing else can be changed on it, and the user typed the recovery phrase that
/// makes `key`. Only when the YubiKey holds exactly `key` and its Admin PIN is locked; no PIN
/// is sent. The caller has asked the user to confirm. Blocks on the YubiKey.
pub fn erase_to_restore(ident: &str, key: &NewKey) -> Result<(), ProvisionError> {
    let _one = reader::one_at_a_time()?;
    let (reader_name, mut card) = reader::open_one_in_reader(Some(ident))?;
    let result = (|| {
        let mut tx = card
            .transaction()
            .map_err(|e| ProvisionError::Card(e.to_string()))?;
        erase_to_restore_on(&mut tx, key)
    })();
    drop(card);
    let _ = reader::lock(&reader_name);
    result
}

/// The steps of [`erase_to_restore`], on a card that is already open.
pub fn erase_to_restore_on(
    card: &mut impl ProvisionCard,
    key: &NewKey,
) -> Result<(), ProvisionError> {
    let s = card.status().map_err(ProvisionError::Card)?;
    if s.manufacturer_id != YUBICO {
        return Err(NotEligible::NotYubiKey.into());
    }
    let fp = |k: &Option<status::SlotKey>| k.as_ref().map(|k| k.fingerprint.to_ascii_uppercase());
    let (want_sig, want_dec) = key_fingerprints(key);
    if fp(&s.signing.key) != Some(want_sig) || fp(&s.decryption.key) != Some(want_dec) {
        return Err(ProvisionError::NotThisKey);
    }
    // Read again: fresh.
    if card.admin_pin_counters()?.attempts_left != 0 {
        return Err(ProvisionError::AdminPinNeeded);
    }
    terminate_and_activate(card)
}

/// Unlock the PIN of the YubiKey `ident` with its Admin PIN, and set `new_pin` (D9). One
/// Admin PIN attempt, after reading its counter; the new PIN is checked locally first. The
/// caller checked the new PIN was typed twice the same. Blocks on the YubiKey.
pub fn unlock_pin(
    ident: &str,
    admin_pin: SecretString,
    new_pin: SecretString,
) -> Result<(), ProvisionError> {
    let _one = reader::one_at_a_time()?;
    let (reader_name, mut card) = reader::open_one_in_reader(Some(ident))?;
    let result = (|| {
        let mut tx = card
            .transaction()
            .map_err(|e| ProvisionError::Card(e.to_string()))?;
        unlock_pin_on(&mut tx, admin_pin, new_pin)
    })();
    drop(card);
    let _ = reader::lock(&reader_name);
    result
}

/// The steps of [`unlock_pin`], on a card that is already open.
pub fn unlock_pin_on(
    card: &mut impl ProvisionCard,
    admin_pin: SecretString,
    new_pin: SecretString,
) -> Result<(), ProvisionError> {
    let s = card.status().map_err(ProvisionError::Card)?;
    if s.manufacturer_id != YUBICO {
        return Err(NotEligible::NotYubiKey.into());
    }
    pin::check_length(
        secrecy::ExposeSecret::expose_secret(&new_pin),
        usize::from(s.pin_max_len),
    )
    .map_err(ProvisionError::NewPin)?;
    pin::verify_admin_once(card, admin_pin)?;
    card.reset_pin(new_pin).map_err(ProvisionError::Card)
}

impl AdminPinCard for Card<Transaction<'_>> {
    fn admin_pin_counters(&mut self) -> Result<PinCounters, PinError> {
        let card_err = |e: openpgp_card::Error| PinError::Card(e.to_string());
        self.invalidate_cache().map_err(card_err)?;
        let status = self.pw_status_bytes().map_err(card_err)?;
        Ok(PinCounters {
            attempts_left: status.err_count_pw3(),
            max_len: usize::from(status.pw3_max_len()),
        })
    }

    fn send_verify_admin(&mut self, pin: SecretString) -> Result<(), String> {
        // High-level and KDF-aware (D5); only through pin::verify_admin_once (D8).
        #[allow(clippy::disallowed_methods)]
        self.verify_admin_pin(pin).map_err(|e| e.to_string())
    }

    fn send_change_admin(&mut self, old: SecretString, new: SecretString) -> Result<(), String> {
        // High-level and KDF-aware (D5); only through pin::change_admin_once (D8).
        #[allow(clippy::disallowed_methods)]
        self.change_admin_pin(old, new).map_err(|e| e.to_string())
    }
}

impl ProvisionCard for Card<Transaction<'_>> {
    fn status(&mut self) -> Result<CardStatus, String> {
        status::read_status_in(self).map_err(|e| e.to_string())
    }

    fn import_signing(&mut self, key: &SecretKey) -> Result<(), String> {
        let upload = openpgp_card_rpgp::UploadableKey::from(key.clone());
        // The Admin PIN was verified just before, in set_up_on (D8).
        #[allow(clippy::disallowed_methods)]
        let mut admin = self.as_admin_card(None).map_err(|e| e.to_string())?;
        #[allow(clippy::disallowed_methods)]
        let result = admin
            .import_key(&upload, KeyType::Signing)
            .map_err(|e| e.to_string());
        result
    }

    fn import_decryption(&mut self, key: &SecretSubkey) -> Result<(), String> {
        let upload = openpgp_card_rpgp::UploadableKey::from(key.clone());
        // The Admin PIN was verified just before, in set_up_on (D8).
        #[allow(clippy::disallowed_methods)]
        let mut admin = self.as_admin_card(None).map_err(|e| e.to_string())?;
        #[allow(clippy::disallowed_methods)]
        let result = admin
            .import_key(&upload, KeyType::Decryption)
            .map_err(|e| e.to_string());
        result
    }

    fn terminate(&mut self) -> Result<(), String> {
        // Only through erase_on, after the Admin PIN or with it locked (D8).
        #[allow(clippy::disallowed_methods)]
        let result = self.card().terminate_df().map_err(|e| e.to_string());
        result
    }

    fn activate(&mut self) -> Result<(), String> {
        // Only through erase_on, right after terminate (D8).
        #[allow(clippy::disallowed_methods)]
        let result = self.card().activate_file().map_err(|e| e.to_string());
        self.invalidate_cache().map_err(|e| e.to_string())?;
        result
    }

    fn reset_pin(&mut self, new: SecretString) -> Result<(), String> {
        // Only through unlock_pin_on, right after the Admin PIN (D9). High-level and
        // KDF-aware; the reset code is never used.
        #[allow(clippy::disallowed_methods)]
        let mut admin = self.as_admin_card(None).map_err(|e| e.to_string())?;
        #[allow(clippy::disallowed_methods)]
        let result = admin.reset_user_pin(new).map_err(|e| e.to_string());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::card::status::{SlotKey, SlotStatus, Touch};
    use secrecy::ExposeSecret;

    fn empty_yubikey() -> CardStatus {
        let slot = || SlotStatus {
            key: None,
            touch: Touch::Off,
        };
        CardStatus {
            ident: "0006:12345678".into(),
            manufacturer: "Yubico".into(),
            manufacturer_id: YUBICO,
            serial: 12345678,
            spec_version: (3, 4),
            firmware: Some("5.7.1".into()),
            cardholder_name: None,
            url: None,
            login: None,
            signing: slot(),
            decryption: slot(),
            authentication: slot(),
            signatures_made: Some(0),
            pin_attempts_left: 3,
            reset_code_attempts_left: 0,
            admin_pin_attempts_left: 3,
            signing_pin_valid_once: false,
            pin_max_len: 127,
            kdf_enabled: Some(false),
        }
    }

    fn key_in_slot() -> Option<SlotKey> {
        Some(SlotKey {
            fingerprint: "AB".repeat(20),
            algorithm: "EdDSA (Ed25519)".into(),
            created: Some(1),
        })
    }

    #[test]
    fn only_empty_recent_yubikeys() {
        assert_eq!(eligibility(&empty_yubikey()), Ok(()));

        let mut s = empty_yubikey();
        s.manufacturer_id = 0x2c97; // Ledger
        assert_eq!(eligibility(&s), Err(NotEligible::NotYubiKey));

        for (firmware, ok) in [
            (Some("5.2.3"), true),
            (Some("5.10.0"), true),
            (Some("5.2.2"), false),
            (Some("4.3.7"), false),
            (Some("5.x"), false),
            (None, false),
        ] {
            let mut s = empty_yubikey();
            s.firmware = firmware.map(Into::into);
            assert_eq!(eligibility(&s).is_ok(), ok, "{firmware:?}");
        }

        for slot in 0..3 {
            let mut s = empty_yubikey();
            match slot {
                0 => s.signing.key = key_in_slot(),
                1 => s.decryption.key = key_in_slot(),
                _ => s.authentication.key = key_in_slot(),
            }
            assert_eq!(eligibility(&s), Err(NotEligible::HasKeys));
        }

        let mut s = empty_yubikey();
        s.pin_attempts_left = 0;
        assert_eq!(eligibility(&s), Err(NotEligible::PinLocked));
        let mut s = empty_yubikey();
        s.admin_pin_attempts_left = 0;
        assert_eq!(eligibility(&s), Err(NotEligible::AdminPinLocked));
    }

    /// A pretend YubiKey: an Admin PIN with a counter, and three slots.
    struct FakeYubiKey {
        status: CardStatus,
        admin_pin: String,
        verified: bool,
        /// What was sent, in order.
        log: Vec<&'static str>,
        fail_import: Option<&'static str>,
        terminated: bool,
        pin: String,
    }

    impl FakeYubiKey {
        fn new() -> Self {
            FakeYubiKey {
                status: empty_yubikey(),
                admin_pin: "12345678".into(),
                verified: false,
                log: Vec::new(),
                fail_import: None,
                terminated: false,
                pin: "123456".into(),
            }
        }

        fn put(&mut self, slot: &'static str, fp: Vec<u8>) -> Result<(), String> {
            self.log.push(slot);
            if !self.verified {
                return Err("security status not satisfied".into());
            }
            if self.fail_import == Some(slot) {
                return Err("card error".into());
            }
            let key = Some(SlotKey {
                fingerprint: hex::encode_upper(fp),
                algorithm: String::new(),
                created: Some(1),
            });
            match slot {
                "import signing" => self.status.signing.key = key,
                _ => self.status.decryption.key = key,
            }
            Ok(())
        }
    }

    impl AdminPinCard for FakeYubiKey {
        fn admin_pin_counters(&mut self) -> Result<PinCounters, PinError> {
            Ok(PinCounters {
                attempts_left: self.status.admin_pin_attempts_left,
                max_len: 127,
            })
        }

        fn send_verify_admin(&mut self, pin: SecretString) -> Result<(), String> {
            self.log.push("verify admin");
            if pin.expose_secret() == self.admin_pin {
                self.status.admin_pin_attempts_left = 3;
                self.verified = true;
                Ok(())
            } else {
                self.status.admin_pin_attempts_left -= 1;
                Err("security status not satisfied".into())
            }
        }

        fn send_change_admin(
            &mut self,
            old: SecretString,
            new: SecretString,
        ) -> Result<(), String> {
            self.log.push("change admin");
            if old.expose_secret() != self.admin_pin {
                self.status.admin_pin_attempts_left -= 1;
                return Err("security status not satisfied".into());
            }
            self.admin_pin = new.expose_secret().to_string();
            Ok(())
        }
    }

    impl ProvisionCard for FakeYubiKey {
        fn status(&mut self) -> Result<CardStatus, String> {
            Ok(self.status.clone())
        }

        fn import_signing(&mut self, key: &SecretKey) -> Result<(), String> {
            self.put("import signing", key.fingerprint().as_bytes().to_vec())
        }

        fn import_decryption(&mut self, key: &SecretSubkey) -> Result<(), String> {
            self.put("import decryption", key.fingerprint().as_bytes().to_vec())
        }

        fn terminate(&mut self) -> Result<(), String> {
            self.log.push("terminate");
            if !self.verified && self.status.admin_pin_attempts_left > 0 {
                return Err("security status not satisfied".into());
            }
            self.terminated = true;
            Ok(())
        }

        fn activate(&mut self) -> Result<(), String> {
            self.log.push("activate");
            if !self.terminated {
                return Err("conditions of use not satisfied".into());
            }
            *self = FakeYubiKey {
                log: std::mem::take(&mut self.log),
                ..FakeYubiKey::new()
            };
            Ok(())
        }

        fn reset_pin(&mut self, new: SecretString) -> Result<(), String> {
            self.log.push("reset pin");
            if !self.verified {
                return Err("security status not satisfied".into());
            }
            self.pin = new.expose_secret().to_string();
            self.status.pin_attempts_left = 3;
            Ok(())
        }
    }

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    fn new_key() -> NewKey {
        crate::mac_key::Recovery::generate()
            .new_key(
                "Ana Silva <ana@example.org>",
                crate::keys::now() + 2 * 365 * 86_400,
            )
            .unwrap()
    }

    #[test]
    fn sets_up_an_empty_yubikey_in_order() {
        let key = new_key();
        let mut card = FakeYubiKey::new();
        set_up_on(&mut card, &key, secret("12345678"), secret("my admin pin")).unwrap();
        assert_eq!(
            card.log,
            [
                "verify admin",
                "import signing",
                "import decryption",
                "change admin"
            ]
        );
        assert_eq!(card.admin_pin, "my admin pin");
        assert_eq!(
            card.status.signing.key.unwrap().fingerprint,
            hex::encode_upper(key.signing_key().fingerprint().as_bytes())
        );
        assert!(card.status.authentication.key.is_none());
    }

    #[test]
    fn wrong_admin_pin_writes_nothing() {
        let key = new_key();
        let mut card = FakeYubiKey::new();
        let e = set_up_on(&mut card, &key, secret("87654321"), secret("my admin pin"));
        assert!(matches!(
            e,
            Err(ProvisionError::AdminPin(PinError::Wrong {
                attempts_left: 2
            }))
        ));
        assert_eq!(card.log, ["verify admin"]);
        assert!(eligibility(&card.status).is_ok());
    }

    #[test]
    fn bad_new_admin_pin_or_a_used_yubikey_sends_nothing() {
        let key = new_key();
        let mut card = FakeYubiKey::new();
        assert!(matches!(
            set_up_on(&mut card, &key, secret("12345678"), secret("short")),
            Err(ProvisionError::AdminPin(PinError::TooShort { min: 8 }))
        ));
        card.status.decryption.key = key_in_slot();
        assert!(matches!(
            set_up_on(&mut card, &key, secret("12345678"), secret("my admin pin")),
            Err(ProvisionError::NotEligible(NotEligible::HasKeys))
        ));
        card.status = empty_yubikey();
        card.status.admin_pin_attempts_left = 0;
        assert!(matches!(
            set_up_on(&mut card, &key, secret("12345678"), secret("my admin pin")),
            Err(ProvisionError::NotEligible(NotEligible::AdminPinLocked))
        ));
        assert!(card.log.is_empty());
    }

    #[test]
    fn failing_halfway_is_reported_as_partial() {
        let key = new_key();
        let mut card = FakeYubiKey::new();
        card.fail_import = Some("import decryption");
        assert!(matches!(
            set_up_on(&mut card, &key, secret("12345678"), secret("my admin pin")),
            Err(ProvisionError::Partial(_))
        ));
        // Failing on the first key, with nothing written, isn't partial.
        let mut card = FakeYubiKey::new();
        card.fail_import = Some("import signing");
        assert!(matches!(
            set_up_on(&mut card, &key, secret("12345678"), secret("my admin pin")),
            Err(ProvisionError::Card(_))
        ));
        assert_eq!(card.admin_pin, "12345678");
    }

    #[test]
    fn a_setup_that_didnt_finish_can_be_tried_again() {
        let key = new_key();
        let mut card = FakeYubiKey::new();
        card.fail_import = Some("import decryption");
        assert!(matches!(
            set_up_on(&mut card, &key, secret("12345678"), secret("my admin pin")),
            Err(ProvisionError::Partial(_))
        ));
        assert!(card.status.signing.key.is_some());
        assert_eq!(eligibility(&card.status), Err(NotEligible::HasKeys));
        assert_eq!(eligibility_for(&card.status, &key), Ok(()));

        card.fail_import = None;
        set_up_on(&mut card, &key, secret("12345678"), secret("my admin pin")).unwrap();
        assert_eq!(card.admin_pin, "my admin pin");

        // Another key in a slot is never replaced.
        let other = new_key();
        let mut card = FakeYubiKey::new();
        set_up_on(
            &mut card,
            &other,
            secret("12345678"),
            secret("my admin pin"),
        )
        .unwrap();
        card.log.clear();
        assert!(matches!(
            set_up_on(
                &mut card,
                &key,
                secret("my admin pin"),
                secret("another pin")
            ),
            Err(ProvisionError::NotEligible(NotEligible::HasKeys))
        ));
        assert!(card.log.is_empty());
    }

    fn used_yubikey() -> FakeYubiKey {
        used_yubikey_with(&new_key())
    }

    fn used_yubikey_with(key: &NewKey) -> FakeYubiKey {
        let mut card = FakeYubiKey::new();
        set_up_on(&mut card, key, secret("12345678"), secret("my admin pin")).unwrap();
        card.verified = false;
        card.log.clear();
        card
    }

    #[test]
    fn your_yubikey_is_never_taken_for_a_spare() {
        let key = new_key();
        let own = key.public_key_armored().unwrap();
        let own = Some(own.as_bytes());
        let yours = used_yubikey_with(&key);
        let other = used_yubikey();
        assert!(holds_your_key(&yours.status, own));
        assert!(!holds_your_key(&other.status, own));
        // Not set up: nothing of yours to protect. Your key unreadable: can't tell, so no.
        assert!(!holds_your_key(&yours.status, None));
        assert!(holds_your_key(&other.status, Some(b"not a key")));
        // Only your signing key: a setup that didn't finish, which can be erased.
        let mut half = used_yubikey_with(&key);
        half.status.decryption.key = None;
        assert!(!holds_your_key(&half.status, own));
        // Your signing key next to another decryption key: yours.
        let mut mixed = used_yubikey_with(&key);
        mixed.status.decryption = other.status.decryption.clone();
        assert!(holds_your_key(&mixed.status, own));
    }

    #[test]
    fn erasing_needs_the_admin_pin_once() {
        let mut card = used_yubikey();
        let e = erase_on(&mut card, Some(secret("12345678")), |_| false);
        assert!(matches!(
            e,
            Err(ProvisionError::AdminPin(PinError::Wrong {
                attempts_left: 2
            }))
        ));
        assert_eq!(card.log, ["verify admin"]);
        assert!(card.status.signing.key.is_some());

        erase_on(&mut card, Some(secret("my admin pin")), |_| false).unwrap();
        assert_eq!(
            card.log,
            ["verify admin", "verify admin", "terminate", "activate"]
        );
        assert_eq!(eligibility(&card.status), Ok(()));
        assert_eq!(card.admin_pin, "12345678");
    }

    #[test]
    fn erasing_without_the_admin_pin_only_when_it_is_locked() {
        let mut card = used_yubikey();
        assert!(matches!(
            erase_on(&mut card, None, |_| false),
            Err(ProvisionError::AdminPinNeeded)
        ));
        assert!(card.log.is_empty());

        card.status.admin_pin_attempts_left = 0;
        assert!(matches!(
            erase_on(&mut card, Some(secret("my admin pin")), |_| false),
            Err(ProvisionError::AdminPin(PinError::Locked))
        ));
        assert!(card.log.is_empty());
        erase_on(&mut card, None, |_| false).unwrap();
        assert_eq!(card.log, ["terminate", "activate"]);
        assert_eq!(eligibility(&card.status), Ok(()));
    }

    #[test]
    fn unlocking_the_pin_needs_the_admin_pin_once() {
        let mut card = used_yubikey();
        card.status.pin_attempts_left = 0;

        // A new PIN that's too short: nothing is sent.
        assert!(matches!(
            unlock_pin_on(&mut card, secret("my admin pin"), secret("123")),
            Err(ProvisionError::NewPin(PinError::TooShort { .. }))
        ));
        assert!(card.log.is_empty());

        let e = unlock_pin_on(&mut card, secret("12345678"), secret("new pin 1"));
        assert!(matches!(
            e,
            Err(ProvisionError::AdminPin(PinError::Wrong {
                attempts_left: 2
            }))
        ));
        assert_eq!(card.log, ["verify admin"]);
        assert_eq!(card.status.pin_attempts_left, 0);

        unlock_pin_on(&mut card, secret("my admin pin"), secret("new pin 1")).unwrap();
        assert_eq!(card.log, ["verify admin", "verify admin", "reset pin"]);
        assert_eq!(card.status.pin_attempts_left, 3);
        assert_eq!(card.pin, "new pin 1");
        // The key is untouched.
        assert!(card.status.signing.key.is_some());
    }

    #[test]
    fn unlocking_the_pin_with_a_locked_admin_pin_sends_nothing() {
        let mut card = used_yubikey();
        card.status.pin_attempts_left = 0;
        card.status.admin_pin_attempts_left = 0;
        assert!(matches!(
            unlock_pin_on(&mut card, secret("my admin pin"), secret("new pin 1")),
            Err(ProvisionError::AdminPin(PinError::Locked))
        ));
        assert!(card.log.is_empty());
    }

    #[test]
    fn restoring_erases_only_this_key_with_the_admin_pin_locked() {
        let key = new_key();
        let mut card = used_yubikey_with(&key);

        // Admin PIN not locked: nothing is sent.
        assert!(matches!(
            erase_to_restore_on(&mut card, &key),
            Err(ProvisionError::AdminPinNeeded)
        ));
        assert!(card.log.is_empty());

        // Another key on it: nothing is sent.
        card.status.admin_pin_attempts_left = 0;
        assert!(matches!(
            erase_to_restore_on(&mut card, &new_key()),
            Err(ProvisionError::NotThisKey)
        ));
        assert!(card.log.is_empty());

        erase_to_restore_on(&mut card, &key).unwrap();
        assert_eq!(card.log, ["terminate", "activate"]);
        assert_eq!(eligibility(&card.status), Ok(()));
        assert_eq!(card.admin_pin, "12345678");

        // And the same key goes back on it.
        set_up_on(&mut card, &key, secret("12345678"), secret("new admin pin")).unwrap();
    }

    #[test]
    fn never_erases_your_yubikey_or_other_cards() {
        let mut card = used_yubikey();
        assert!(matches!(
            erase_on(&mut card, Some(secret("my admin pin")), |_| true),
            Err(ProvisionError::YourKey)
        ));
        card.status.manufacturer_id = 0x000F; // Nitrokey
        assert!(matches!(
            erase_on(&mut card, Some(secret("my admin pin")), |_| false),
            Err(ProvisionError::NotEligible(NotEligible::NotYubiKey))
        ));
        assert!(card.log.is_empty());
        assert!(card.status.signing.key.is_some());
    }

    /// The admin methods banned in clippy.toml may only be allowed here (D8), one call site
    /// at a time, and no file may switch off a lint group that contains the ban (D6).
    #[test]
    fn no_other_file_allows_the_banned_methods() {
        fn walk(dir: &std::path::Path, files: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, files);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        for crate_dir in ["core", "ffi", "spike", "tools"] {
            walk(&root.join(crate_dir), &mut files);
        }
        let ban = concat!("disallowed", "_methods");
        let groups = [concat!("clippy::", "all"), concat!("clippy::", "style")];
        let mut found = Vec::new();
        let mut allowed_here = 0;
        for path in &files {
            let text = std::fs::read_to_string(path).unwrap();
            let here = path.ends_with("card/provision.rs");
            for line in text.lines() {
                let attr = line.trim_start();
                let lint_attr = [
                    "#[allow",
                    "#![allow",
                    "#[expect",
                    "#![expect",
                    "#[cfg_attr",
                    "#![cfg_attr",
                ]
                .iter()
                .any(|a| attr.starts_with(a));
                if !lint_attr {
                    continue;
                }
                if groups.iter().any(|g| attr.contains(g)) || (attr.contains(ban) && !here) {
                    found.push(format!("{}: {attr}", path.display()));
                }
                if here && attr.contains(ban) {
                    if attr != concat!("#[allow(clippy::", "disallowed_methods)]") {
                        found.push(format!("{}: {attr}", path.display()));
                    }
                    allowed_here += 1;
                }
            }
        }
        assert!(found.is_empty(), "{found:?}");
        // A new allowed call site needs a decision in DECISIONS.md, and this number changed.
        assert_eq!(allowed_here, 10, "allowed call sites in provision.rs");
        // Every crate keeps the workspace lints (the ban is "deny" there).
        for krate in ["core", "ffi", "spike"] {
            let toml = std::fs::read_to_string(root.join(krate).join("Cargo.toml")).unwrap();
            assert!(toml.contains("[lints]\nworkspace = true"), "{krate}");
        }
    }
}
