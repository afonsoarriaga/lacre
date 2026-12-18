//! Decrypting and signing on the YubiKey.
//!
//! Each operation is one connection: open the YubiKey Lacre is set up for, check its key
//! belongs to the user's public key, present the PIN once (`pin::verify_once`), do the work, and
//! lock the YubiKey again (`reader::lock`, DECISIONS D5). The caller has already checked that a
//! message is for us before asking for the PIN.

use std::sync::atomic::{AtomicBool, Ordering};

use openpgp_card::{Card, state::Transaction};
use pgp::{
    composed::SignedPublicKey,
    packet::PublicKey,
    types::{KeyDetails, SigningKey},
};
use secrecy::SecretString;

use super::{
    CardSlot, KeyType,
    pin::{self, PinError, Purpose},
    reader::{self, OpenError},
};
use crate::{
    keys,
    message::{self, DecryptError, Decrypted},
};

/// What the operation needs from the user and the app.
pub struct Request<'a> {
    /// The YubiKey Lacre is set up for (application identifier).
    pub ident: &'a str,
    /// The PIN the user just typed. Used for exactly one attempt.
    pub pin: SecretString,
    /// Called when the YubiKey is waiting for a touch.
    pub touch: &'a (dyn Fn() + Send + Sync),
}

#[derive(Debug, thiserror::Error)]
pub enum OpError {
    #[error(transparent)]
    Pin(#[from] PinError),
    #[error(transparent)]
    Open(#[from] OpenError),
    /// The key on the YubiKey isn't part of the user's public key (different setup).
    #[error("the YubiKey's key doesn't match your key")]
    KeyMismatch,
    /// The YubiKey asked for a touch and the operation then failed: most likely it timed out.
    #[error("the YubiKey wasn't touched in time")]
    TouchTimeout,
    /// The YubiKey wants the PIN before every signature, and the work needs several.
    #[error("the YubiKey asks for the PIN before every signature")]
    PinEverySignature,
    /// The message itself (damaged, changed, unsupported).
    #[error("{0}")]
    Message(String),
    #[error("card error: {0}")]
    Card(String),
}

/// Decrypt `input` on the YubiKey and check its signature against `signers`.
pub fn decrypt(
    req: Request<'_>,
    input: &[u8],
    own: &SignedPublicKey,
    signers: &[SignedPublicKey],
) -> Result<Decrypted, OpError> {
    with_card(req, KeyType::Decryption, own, |slot| {
        decrypt_with(slot.public_key(), slot, input, signers)
    })
}

/// Decrypt `input` on the YubiKey, then each of `attachments` that is a message encrypted to
/// you (an inline-PGP email's files, encrypted on their own): one PIN for all. An attachment
/// that can't be decrypted is `None`, and stays as it came.
pub fn decrypt_email(
    req: Request<'_>,
    input: &[u8],
    attachments: &[Vec<u8>],
    own: &SignedPublicKey,
    signers: &[SignedPublicKey],
) -> Result<(Decrypted, Vec<Option<Decrypted>>), OpError> {
    with_card(req, KeyType::Decryption, own, |slot| {
        decrypt_email_with(slot.public_key(), slot, input, attachments, signers)
    })
}

/// `decrypt_email` with `key` (the card's slot, or a key on this Mac).
pub(crate) fn decrypt_email_with(
    public: &PublicKey,
    key: &impl pgp::types::DecryptionKey,
    input: &[u8],
    attachments: &[Vec<u8>],
    signers: &[SignedPublicKey],
) -> Result<(Decrypted, Vec<Option<Decrypted>>), OpError> {
    let main = decrypt_with(public, key, input, signers)?;
    let files = attachments
        .iter()
        .map(|data| {
            matches!(
                crate::detect::detect(data),
                crate::detect::Detected::Encrypted { .. }
            )
            .then(|| decrypt_with(public, key, data, signers).ok())
            .flatten()
        })
        .collect();
    Ok((main, files))
}

/// Decrypt `input` with `key` (the card's slot, or a key on this Mac), whose public part is
/// `public`, and check its signature against `signers`.
pub(crate) fn decrypt_with(
    public: &PublicKey,
    key: &impl pgp::types::DecryptionKey,
    input: &[u8],
    signers: &[SignedPublicKey],
) -> Result<Decrypted, OpError> {
    let prepared =
        message::prepare_decryption(input, public).map_err(|e| OpError::Message(e.to_string()))?;
    message::finish_decryption(prepared, key, signers).map_err(|e| match e {
        DecryptError::Key(d) => OpError::Card(d),
        DecryptError::Message(d) => OpError::Message(d),
    })
}

/// Compose with the YubiKey (UX §4): with `encrypt`, encrypt `text` to `recipients` and the
/// user (just the user if there are none) and sign it; without, sign it as readable text.
pub fn encrypt_and_sign(
    req: Request<'_>,
    text: &str,
    own: &SignedPublicKey,
    recipients: &[SignedPublicKey],
    encrypt: bool,
) -> Result<String, OpError> {
    let text = message::with_final_newline(text);
    let text = text.as_str();
    with_card(req, KeyType::Signing, own, |slot| {
        write_with(slot, text, own, recipients, encrypt)
    })
}

/// Compose with `key` (the card's slot, or a key on this Mac); `text` ends with a newline.
pub(crate) fn write_with(
    key: &impl SigningKey,
    text: &str,
    own: &SignedPublicKey,
    recipients: &[SignedPublicKey],
    encrypt: bool,
) -> Result<String, OpError> {
    let result = if !encrypt {
        message::sign_cleartext(text, key)
    } else {
        let mut to: Vec<&SignedPublicKey> = recipients.iter().collect();
        to.push(own);
        message::encrypt_and_sign(text.as_bytes(), &to, Some(key))
    };
    // Building the message can only fail in the signing step.
    result.map_err(|e| OpError::Card(e.to_string()))
}

/// A file with the YubiKey: with `encrypt`, a signed `.gpg` for `recipients` and the user;
/// without, a detached `.sig`.
pub fn sign_file(
    req: Request<'_>,
    data: &[u8],
    file_name: &str,
    own: &SignedPublicKey,
    recipients: &[SignedPublicKey],
    encrypt: bool,
) -> Result<Vec<u8>, OpError> {
    with_card(req, KeyType::Signing, own, |slot| {
        sign_file_with(slot, data, file_name, own, recipients, encrypt)
    })
}

/// Several files, or a message with files, as one archive (UX §4, D18): `archive` (from
/// `archive::make`) signed with the YubiKey and, with `encrypt`, encrypted to `recipients` and
/// the user. One signature, one PIN attempt.
pub fn sign_archive(
    req: Request<'_>,
    archive: &[u8],
    own: &SignedPublicKey,
    recipients: &[SignedPublicKey],
    encrypt: bool,
) -> Result<Vec<u8>, OpError> {
    with_card(req, KeyType::Signing, own, |slot| {
        archive_with(slot, archive, own, recipients, encrypt)
    })
}

/// An archive with `key` (the card's slot, or a key on this Mac): a signed `.tar.gpg`, encrypted
/// with `encrypt`.
pub(crate) fn archive_with(
    key: &impl SigningKey,
    archive: &[u8],
    own: &SignedPublicKey,
    recipients: &[SignedPublicKey],
    encrypt: bool,
) -> Result<Vec<u8>, OpError> {
    let name = crate::archive::ARCHIVE_NAME;
    let result = if encrypt {
        let mut to: Vec<&SignedPublicKey> = recipients.iter().collect();
        to.push(own);
        message::encrypt_file(archive, name, &to, Some(key))
    } else {
        message::sign_binary(key, archive, name)
    };
    result.map_err(|e| OpError::Card(e.to_string()))
}

/// A file with `key` (the card's slot, or a key on this Mac).
pub(crate) fn sign_file_with(
    key: &impl SigningKey,
    data: &[u8],
    file_name: &str,
    own: &SignedPublicKey,
    recipients: &[SignedPublicKey],
    encrypt: bool,
) -> Result<Vec<u8>, OpError> {
    let result = if encrypt {
        let mut to: Vec<&SignedPublicKey> = recipients.iter().collect();
        to.push(own);
        message::encrypt_file(data, file_name, &to, Some(key))
    } else {
        message::sign_file(key, data)
    };
    result.map_err(|e| OpError::Card(e.to_string()))
}

/// An email from Apple Mail, signed on the YubiKey (`outgoing`): with `recipients`, also
/// encrypted to them and the user; without, signed only. One PIN attempt.
pub fn sign_email(
    req: Request<'_>,
    email: &[u8],
    own: &SignedPublicKey,
    recipients: Option<&[SignedPublicKey]>,
) -> Result<Vec<u8>, OpError> {
    with_card(req, KeyType::Signing, own, |slot| {
        sign_email_with(slot, email, own, recipients)
    })
}

/// `sign_email` with `key` (the card's slot, or a key on this Mac).
pub(crate) fn sign_email_with(
    key: &impl SigningKey,
    email: &[u8],
    own: &SignedPublicKey,
    recipients: Option<&[SignedPublicKey]>,
) -> Result<Vec<u8>, OpError> {
    let result = match recipients {
        None => crate::outgoing::signed(email, key),
        Some(recipients) => {
            let mut to: Vec<&SignedPublicKey> = recipients.iter().collect();
            to.push(own);
            crate::outgoing::encrypted(email, &to, Some(key))
        }
    };
    result.map_err(|e| OpError::Card(e.to_string()))
}

/// A change to the user's own key, signed by the YubiKey's signing key (the main key).
pub enum KeyEdit {
    /// New expiry (Unix seconds).
    Renew(u32),
    /// A new email, as a user ID ("Name <email>").
    AddUserId(String),
    /// Retire this email.
    RevokeUserId(String),
}

/// Change the user's key on the YubiKey: one PIN attempt. Returns the updated public key.
pub fn edit_own_key(
    req: Request<'_>,
    own: &SignedPublicKey,
    edit: &KeyEdit,
) -> Result<SignedPublicKey, OpError> {
    with_card(req, KeyType::Signing, own, |slot| {
        edit_with(slot, own, edit)
    })
}

/// Change the user's key with `key` (the card's slot, or a key on this Mac): the main key.
pub(crate) fn edit_with(
    key: &impl SigningKey,
    own: &SignedPublicKey,
    edit: &KeyEdit,
) -> Result<SignedPublicKey, OpError> {
    if key.fingerprint() != own.primary_key.fingerprint() {
        return Err(OpError::KeyMismatch);
    }
    match edit {
        KeyEdit::Renew(expires_at) => keys::renew(own, key, *expires_at),
        KeyEdit::AddUserId(uid) => keys::add_user_id(own, key, uid),
        KeyEdit::RevokeUserId(email) => keys::revoke_user_id(own, key, email),
    }
    .map_err(|e| OpError::Card(e.to_string()))
}

fn with_card<T>(
    req: Request<'_>,
    key_type: KeyType,
    own: &SignedPublicKey,
    work: impl FnOnce(&CardSlot<'_, '_>) -> Result<T, OpError>,
) -> Result<T, OpError> {
    with_card_reading(
        req,
        key_type,
        |tx| Ok((slot_public_key(tx, key_type, own)?, ())),
        |slot, ()| work(slot),
    )
}

/// The public key of the YubiKey's `key_type` slot, found in the user's public key.
fn slot_public_key(
    tx: &mut Card<Transaction>,
    key_type: KeyType,
    own: &SignedPublicKey,
) -> Result<PublicKey, OpError> {
    let fp = tx
        .fingerprint(key_type)
        .map_err(card_err)?
        .ok_or(OpError::KeyMismatch)?;
    keys::component_by_fingerprint(own, fp.as_bytes()).ok_or(OpError::KeyMismatch)
}

/// One connection to the YubiKey `req.ident`: `read` finds the public key of the `key_type`
/// slot (and anything else it needs, read-only, before the PIN); then the PIN is presented once
/// and `work` runs with the slot; then the YubiKey is locked again (D5).
fn with_card_reading<R, T>(
    req: Request<'_>,
    key_type: KeyType,
    read: impl FnOnce(&mut Card<Transaction>) -> Result<(PublicKey, R), OpError>,
    work: impl FnOnce(&CardSlot<'_, '_>, R) -> Result<T, OpError>,
) -> Result<T, OpError> {
    let _one = reader::one_at_a_time()?;
    let (reader_name, mut card) = reader::open_one_in_reader(Some(req.ident))?;
    let touched = AtomicBool::new(false);
    let prompt = || {
        touched.store(true, Ordering::SeqCst);
        (req.touch)();
    };

    let result = (|| {
        let mut tx = card.transaction().map_err(card_err)?;
        let (public, extra) = read(&mut tx)?;

        let purpose = match key_type {
            KeyType::Signing => Purpose::Sign,
            _ => Purpose::Decrypt,
        };
        pin::verify_once(&mut tx, purpose, req.pin)?;

        let slot =
            CardSlot::with_public_key(&mut tx, key_type, public, &prompt).map_err(card_err)?;
        work(&slot, extra).map_err(|e| match e {
            OpError::Card(_) if touched.load(Ordering::SeqCst) => OpError::TouchTimeout,
            e => e,
        })
    })();

    // Close our connection, then make the YubiKey forget the PIN (D5). Best effort: if the
    // YubiKey was unplugged meanwhile, it is locked anyway.
    drop(card);
    let _ = reader::lock(&reader_name);
    result
}

/// Make the user's public key from the keys on the YubiKey `req.ident`, for `user_id`
/// ("Name <email>"), valid until `expires_at` (Unix seconds): see `keys::make_key`. The public
/// keys are read from the YubiKey (no PIN), then one PIN attempt signs everything (D12).
pub fn make_own_key(
    req: Request<'_>,
    user_id: &str,
    expires_at: u32,
) -> Result<SignedPublicKey, OpError> {
    with_card_reading(
        req,
        KeyType::Signing,
        |tx| {
            // Three signatures follow; a YubiKey that wants the PIN before each one can't.
            if tx.pw_status_bytes().map_err(card_err)?.pw1_cds_valid_once() {
                return Err(OpError::PinEverySignature);
            }
            let times = tx.key_generation_times().map_err(card_err)?;
            let fps = tx.fingerprints().map_err(card_err)?;
            let mut read_key = |key_type: KeyType| -> Result<Option<PublicKey>, OpError> {
                let (Some(fp), Some(created)) = (
                    match key_type {
                        KeyType::Signing => fps.signature(),
                        KeyType::Decryption => fps.decryption(),
                        _ => fps.authentication(),
                    },
                    match key_type {
                        KeyType::Signing => times.signature(),
                        KeyType::Decryption => times.decryption(),
                        _ => times.authentication(),
                    },
                ) else {
                    return Ok(None);
                };
                let material = tx.public_key_material(key_type).map_err(card_err)?;
                openpgp_card_rpgp::public_key_material_and_fp_to_key(
                    &material, key_type, created, fp,
                )
                .map(Some)
                .map_err(|e| OpError::Card(format!("can't rebuild the {key_type:?} key: {e}")))
            };
            let primary = read_key(KeyType::Signing)?.ok_or(OpError::KeyMismatch)?;
            let decryption = read_key(KeyType::Decryption)?;
            let authentication = read_key(KeyType::Authentication)?;
            Ok((primary.clone(), (primary, decryption, authentication)))
        },
        |slot, (primary, decryption, authentication)| {
            keys::make_key(
                primary,
                decryption,
                authentication,
                user_id,
                expires_at,
                slot,
            )
            .map_err(|e| OpError::Card(e.to_string()))
        },
    )
}

fn card_err(e: impl std::fmt::Display) -> OpError {
    OpError::Card(e.to_string())
}
