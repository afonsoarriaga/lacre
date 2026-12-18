//! Read-only card status. Uses only SELECT and GET DATA (plus Yubico's GET VERSION on Yubico
//! devices); never sends a PIN.

use openpgp_card::{
    Card,
    ocard::{KeyType, data::TouchPolicy},
    state::{Open, Transaction},
};

const YUBICO: u16 = 0x0006;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardStatus {
    /// Application identifier, e.g. `0006:12345678`.
    pub ident: String,
    pub manufacturer: String,
    pub manufacturer_id: u16,
    pub serial: u32,
    /// OpenPGP card spec version (major, minor).
    pub spec_version: (u8, u8),
    /// Yubico firmware version, e.g. "5.7.1" (Yubico devices only).
    pub firmware: Option<String>,
    /// Human-readable cardholder name, if set on the card.
    pub cardholder_name: Option<String>,
    /// The card's "public key URL" field, if set.
    pub url: Option<String>,
    /// The card's "login data" field, if set (GnuPG: `login`). Often an email address.
    pub login: Option<String>,
    pub signing: SlotStatus,
    pub decryption: SlotStatus,
    pub authentication: SlotStatus,
    pub signatures_made: Option<u32>,
    pub pin_attempts_left: u8,
    pub reset_code_attempts_left: u8,
    pub admin_pin_attempts_left: u8,
    /// If true, the card wants the PIN again before every signature.
    pub signing_pin_valid_once: bool,
    pub pin_max_len: u8,
    /// `None` if the card doesn't support KDF-DO.
    pub kdf_enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotStatus {
    /// `None` if the slot is empty.
    pub key: Option<SlotKey>,
    pub touch: Touch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotKey {
    /// Uppercase hex.
    pub fingerprint: String,
    /// e.g. "EdDSA (Ed25519)", "ECDH (Curve25519)", "RSA 4096 [e 32]".
    pub algorithm: String,
    /// Unix seconds.
    pub created: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Touch {
    /// The card doesn't support touch confirmation.
    NotSupported,
    Off,
    /// Touch needed for every use (On / Fixed).
    EveryUse,
    /// Touch needed, then cached for a short while (Cached / CachedFixed).
    Cached,
    Unknown(u8),
}

impl Touch {
    pub fn required(self) -> bool {
        matches!(self, Touch::EveryUse | Touch::Cached | Touch::Unknown(_))
    }
}

impl From<TouchPolicy> for Touch {
    fn from(p: TouchPolicy) -> Self {
        match p {
            TouchPolicy::Off => Touch::Off,
            TouchPolicy::On | TouchPolicy::Fixed => Touch::EveryUse,
            TouchPolicy::Cached | TouchPolicy::CachedFixed => Touch::Cached,
            TouchPolicy::Unknown(b) => Touch::Unknown(b),
        }
    }
}

pub fn read_status(card: &mut Card<Open>) -> Result<CardStatus, openpgp_card::Error> {
    read_status_in(&mut card.transaction()?)
}

/// [`read_status`] within a transaction that is already open. Reads fresh data: the cache of
/// earlier reads is dropped first.
pub fn read_status_in(tx: &mut Card<Transaction<'_>>) -> Result<CardStatus, openpgp_card::Error> {
    tx.invalidate_cache()?;
    let aid = tx.application_identifier()?;
    let firmware = if aid.manufacturer() == YUBICO {
        // Yubico-specific GET VERSION; only sent to Yubico devices.
        tx.firmware_version()
            .ok()
            .map(|v| v.iter().map(u8::to_string).collect::<Vec<_>>().join("."))
    } else {
        None
    };

    let cardholder_name = tx
        .cardholder_name()
        .ok()
        .filter(|n| !n.is_empty())
        .map(|n| display_name(&n));
    let url = tx.url().ok().filter(|u| !u.is_empty());
    let login = tx
        .login_data()
        .ok()
        .and_then(|d| String::from_utf8(d).ok())
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty());

    let fps = tx.fingerprints()?;
    let times = tx.key_generation_times()?;

    let mut slot = |kt: KeyType| -> SlotStatus {
        let (fp, t) = match kt {
            KeyType::Signing => (fps.signature(), times.signature()),
            KeyType::Decryption => (fps.decryption(), times.decryption()),
            _ => (fps.authentication(), times.authentication()),
        };
        let key = fp.map(|fp| SlotKey {
            fingerprint: hex::encode_upper(fp.as_bytes()),
            algorithm: tx
                .algorithm_attributes(kt)
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "unknown".into()),
            created: t.map(|t| t.get()),
        });
        let touch = match tx.user_interaction_flag(kt) {
            Ok(Some(uif)) => uif.touch_policy().into(),
            _ => Touch::NotSupported,
        };
        SlotStatus { key, touch }
    };
    let signing = slot(KeyType::Signing);
    let decryption = slot(KeyType::Decryption);
    let authentication = slot(KeyType::Authentication);

    let signatures_made = tx.digital_signature_count().ok();
    let pws = tx.pw_status_bytes()?;
    let kdf_enabled = tx.kdf_do().ok().map(|k| k.kdf_algo() != 0x00);

    Ok(CardStatus {
        ident: aid.ident(),
        manufacturer: aid.manufacturer_name().to_string(),
        manufacturer_id: aid.manufacturer(),
        serial: aid.serial(),
        spec_version: ((aid.version() >> 8) as u8, (aid.version() & 0xff) as u8),
        firmware,
        cardholder_name,
        url,
        login,
        signing,
        decryption,
        authentication,
        signatures_made,
        pin_attempts_left: pws.err_count_pw1(),
        reset_code_attempts_left: pws.err_count_rc(),
        admin_pin_attempts_left: pws.err_count_pw3(),
        signing_pin_valid_once: pws.pw1_cds_valid_once(),
        pin_max_len: pws.pw1_max_len(),
        kdf_enabled,
    })
}

/// OpenPGP cardholder names are stored as "Surname<<Given<names" (ISO 7501-1 style).
pub fn display_name(raw: &str) -> String {
    match raw.split_once("<<") {
        Some((surname, given)) => {
            format!("{} {}", given.replace('<', " "), surname.replace('<', " "))
                .trim()
                .to_string()
        }
        None => raw.replace('<', " "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(display_name("Silva<<Ana<Maria"), "Ana Maria Silva");
        assert_eq!(display_name("Ana"), "Ana");
    }

    #[test]
    fn touch_mapping() {
        assert!(!Touch::from(TouchPolicy::Off).required());
        assert_eq!(Touch::from(TouchPolicy::Fixed), Touch::EveryUse);
        assert_eq!(Touch::from(TouchPolicy::CachedFixed), Touch::Cached);
        assert!(Touch::Cached.required());
    }
}
