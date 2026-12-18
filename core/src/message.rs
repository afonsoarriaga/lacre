//! Message operations (encrypt, decrypt, sign, verify), written against rPGP's key traits (`DecryptionKey`, `SigningKey`,
//! `KeyDetails`). The card (`openpgp_card_rpgp::CardSlot`) and software test keys
//! (`pgp::packet::SecretSubkey`) both implement these traits, so the exact same code paths are
//! exercised by the automated tests and by the manual YubiKey run.
//!
//! No cryptography is implemented here; this only wires library primitives together.

use std::io::BufRead;

use anyhow::{Context, bail};
use pgp::{
    composed::{
        ArmorOptions, CleartextSignedMessage, DecryptionOptions, Deserializable, DetachedSignature,
        Edata, Esk, Message, MessageBuilder, PlainSessionKey, SignedPublicKey,
    },
    crypto::sym::SymmetricKeyAlgorithm,
    packet::{PublicKeyEncryptedSessionKey, Signature},
    types::{DecryptionKey, EskType, KeyDetails, Password, SigningKey},
};
use rand::thread_rng;

use crate::detect::ArmorKind;
use crate::keys::{
    Component, Rejection, check_data_signature, encryption_subkeys, fp_hex, now, signing_components,
};
use zeroize::{Zeroize, Zeroizing};

/// Encrypt `data` to the encryption subkey(s) of `cert`. Output: ASCII-armored message.
/// If `only_fp` is given, encrypt only to the subkey with that fingerprint.
pub fn encrypt(
    cert: &SignedPublicKey,
    data: &[u8],
    only_fp: Option<&[u8]>,
) -> anyhow::Result<String> {
    let mut recipients = encryption_subkeys(cert);
    if let Some(fp) = only_fp {
        recipients.retain(|sk| sk.key.fingerprint().as_bytes() == fp);
    }
    if recipients.is_empty() {
        bail!("This public key has no key that can be used for encryption");
    }

    let mut builder = MessageBuilder::from_bytes("", data.to_vec())
        .seipd_v1(thread_rng(), SymmetricKeyAlgorithm::AES256);
    for sk in recipients {
        builder.encrypt_to_key(thread_rng(), &sk.key)?;
    }
    Ok(builder.to_armored_string(thread_rng(), ArmorOptions::default())?)
}

/// An encrypted message that was parsed and matched against our key, but not decrypted yet.
/// Splitting here lets the caller ask for the PIN only *after* we know the message is for us.
pub struct PreparedDecryption<'a> {
    candidates: Vec<PublicKeyEncryptedSessionKey>,
    edata: Edata<'a>,
}

#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error("This isn't an encrypted message.")]
    NotEncrypted,
    #[error(
        "This message wasn't encrypted for your YubiKey. It was encrypted for key IDs: {}",
        if .0.is_empty() { "(a password, or nobody identifiable)".to_string() } else { .0.join(", ") }
    )]
    NotForUs(Vec<String>),
    #[error("Couldn't read this message: {0}")]
    Parse(String),
}

/// Parse `input` (armored or binary) and find the encrypted-session-key packets addressed to
/// `ours` (by key ID / fingerprint, or wildcard). Touches no secret key material.
pub fn prepare_decryption<'a>(
    input: impl BufRead + std::fmt::Debug + Send + 'a,
    ours: &impl KeyDetails,
) -> Result<PreparedDecryption<'a>, PrepareError> {
    let (msg, _) = Message::from_reader(input).map_err(|e| PrepareError::Parse(e.to_string()))?;

    let Message::Encrypted { esk, edata, .. } = msg else {
        return Err(PrepareError::NotEncrypted);
    };

    let mut recipients = Vec::new();
    let mut candidates = Vec::new();
    for e in esk {
        if let Esk::PublicKeyEncryptedSessionKey(pkesk) = e {
            if pkesk.match_identity(ours) {
                candidates.push(pkesk);
            } else {
                recipients.push(match pkesk.id() {
                    Ok(id) => hex::encode_upper(id.as_ref()),
                    Err(_) => "an unknown key".into(),
                });
            }
        }
    }

    if candidates.is_empty() {
        return Err(PrepareError::NotForUs(recipients));
    }
    Ok(PreparedDecryption { candidates, edata })
}

/// The outcome of checking a message's signature against the keys we know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureCheck {
    NotSigned,
    /// A valid signature by `signers[signer]`, made with its component key `key_fingerprint`.
    Good {
        signer: usize,
        key_fingerprint: String,
        /// Unix seconds.
        created: Option<u32>,
    },
    /// The signature checks out mathematically with a signing key of `signers[signer]`, but
    /// isn't accepted (D16): revoked or expired key, weak hash, bad date, wrong kind.
    Rejected {
        signer: usize,
        key_fingerprint: String,
        created: Option<u32>,
        reason: Rejection,
    },
    /// The signature says it is from `signers[signer]` (or names no signer) but doesn't verify:
    /// the message was changed, or the signature is broken.
    Bad {
        signer: Option<usize>,
    },
    /// Signed by a key we don't have. Issuer fingerprints, or 16-digit key IDs.
    UnknownSigner {
        issuers: Vec<String>,
        created: Option<u32>,
    },
}

/// Whether `sig` verifies over `data` with the component key `c`.
fn verifies(sig: &Signature, c: &Component<'_>, data: &[u8]) -> bool {
    match c {
        Component::Primary(k) => sig.verify(*k, data).is_ok(),
        Component::Sub(sk) => sig.verify(&sk.key, data).is_ok(),
    }
}

/// Check each signature (by index) against the signing keys in `signers` (D16); the best
/// result wins (Good, then Rejected, then Bad, then UnknownSigner). `verify(i, key)` checks
/// signature `i` with `key`.
fn check_signatures(
    sigs: &[&Signature],
    signers: &[SignedPublicKey],
    verify: impl Fn(usize, &Component<'_>) -> bool,
) -> SignatureCheck {
    check_signatures_at(sigs, signers, verify, now())
}

fn check_signatures_at(
    sigs: &[&Signature],
    signers: &[SignedPublicKey],
    verify: impl Fn(usize, &Component<'_>) -> bool,
    now: u32,
) -> SignatureCheck {
    if sigs.is_empty() {
        return SignatureCheck::NotSigned;
    }
    let mut rejected = None;
    let mut bad = None;
    let mut unknown = None;
    for (i, sig) in sigs.iter().enumerate() {
        let created = sig.created().map(|t| t.as_secs());
        let fps: Vec<String> = sig.issuer_fingerprint().into_iter().map(fp_hex).collect();
        let ids: Vec<String> = sig
            .issuer_key_id()
            .into_iter()
            .map(|id| hex::encode_upper(id.as_ref()))
            .collect();
        let named = |c: &Component<'_>| fps.contains(&c.fp_hex()) || ids.contains(&c.key_id_hex());

        // The signing keys this signature names; if it names none, every signing key we have.
        let mut tried_any = false;
        let mut good: Vec<(usize, String)> = Vec::new();
        for (n, cert) in signers.iter().enumerate() {
            for c in signing_components(cert) {
                if !(named(&c) || fps.is_empty() && ids.is_empty()) {
                    continue;
                }
                tried_any = true;
                if verify(i, &c) {
                    match check_data_signature(sig, cert, &c, now) {
                        Ok(()) => good.push((n, c.fp_hex())),
                        Err(reason) => {
                            rejected.get_or_insert(SignatureCheck::Rejected {
                                signer: n,
                                key_fingerprint: c.fp_hex(),
                                created,
                                reason,
                            });
                        }
                    }
                } else if named(&c) {
                    bad.get_or_insert(SignatureCheck::Bad { signer: Some(n) });
                }
            }
        }
        // The same key listed twice (e.g. yours, also as a contact) is one signer.
        let owners: std::collections::BTreeSet<String> = good
            .iter()
            .map(|(n, _)| fp_hex(&signers[*n].primary_key.fingerprint()))
            .collect();
        if let Some((n, key_fingerprint)) = good.first().cloned() {
            if owners.len() == 1 {
                return SignatureCheck::Good {
                    signer: n,
                    key_fingerprint,
                    created,
                };
            }
            rejected = Some(SignatureCheck::Rejected {
                signer: n,
                key_fingerprint,
                created,
                reason: Rejection::Ambiguous,
            });
        }
        if !tried_any || (bad.is_none() && rejected.is_none()) {
            unknown.get_or_insert(SignatureCheck::UnknownSigner {
                issuers: if fps.is_empty() { ids } else { fps },
                created,
            });
        }
    }
    rejected
        .or(bad)
        .or(unknown)
        .unwrap_or(SignatureCheck::Bad { signer: None })
}

pub struct Decrypted {
    pub plaintext: Zeroizing<Vec<u8>>,
    /// The file name stored in the message, if any (files encrypted with a name).
    pub file_name: Option<String>,
    pub signature: SignatureCheck,
    /// The signature packets, serialized, so the signature can be checked again later (e.g.
    /// after adding the signer's key) with [`recheck_signatures`], without decrypting again.
    pub signatures: Vec<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
pub enum DecryptError {
    /// The key (the YubiKey) failed to unwrap the session key.
    #[error("couldn't unlock the message: {0}")]
    Key(String),
    /// The message itself is damaged, changed, or in a format we don't read.
    #[error("{0}")]
    Message(String),
}

/// Unwrap the session key with `key` (card or software) and decrypt the message.
/// If it is signed, check the signature against `signers` (e.g. you, then your contacts).
pub fn finish_decryption<K: DecryptionKey>(
    prepared: PreparedDecryption<'_>,
    key: &K,
    signers: &[SignedPublicKey],
) -> Result<Decrypted, DecryptError> {
    let PreparedDecryption {
        candidates,
        mut edata,
    } = prepared;
    let msg_err = |e: &dyn std::fmt::Display| DecryptError::Message(e.to_string());

    let mut session_key: Option<PlainSessionKey> = None;
    let mut last_err = None;
    for pkesk in &candidates {
        let typ = match pkesk {
            PublicKeyEncryptedSessionKey::V3 { .. } => EskType::V3_4,
            PublicKeyEncryptedSessionKey::V6 { .. } => EskType::V6,
            _ => continue,
        };
        let values = pkesk.values().map_err(|e| msg_err(&e))?;
        match key.decrypt(&Password::empty(), values, typ) {
            Ok(Ok(sk)) => {
                session_key = Some(sk);
                break;
            }
            Ok(Err(e)) | Err(e) => last_err = Some(e),
        }
    }
    let Some(session_key) = session_key else {
        return Err(match last_err {
            Some(e) => DecryptError::Key(e.to_string()),
            None => DecryptError::Message(
                "This message uses an encryption format Lacre can't read yet.".into(),
            ),
        });
    };

    // Accept GnuPG's non-standard AEAD/OCB container (packet type 20): GnuPG >= 2.3 emits it
    // whenever the recipient key advertises AEAD support. It is authenticated encryption.
    // Legacy unauthenticated SED packets stay rejected (malleable; see DecryptionOptions).
    edata
        .decrypt_with_options(&session_key, DecryptionOptions::new().enable_gnupg_aead())
        .map_err(|e| msg_err(&e))?;
    drop(session_key); // PlainSessionKey zeroizes on drop.

    let mut msg = Message::from_bytes(edata).map_err(|e| msg_err(&e))?;
    while msg.is_compressed() {
        msg = msg.decompress().map_err(|e| msg_err(&e))?;
    }
    // Read the file name before the data: once a signed message has been read to the end, the
    // header is no longer reachable.
    let file_name = msg
        .literal_data_header()
        .map(|h| String::from_utf8_lossy(h.file_name()).into_owned())
        .and_then(|n| safe_file_name(&n));
    let plaintext = Zeroizing::new(read_limited(&mut msg).map_err(|e| {
        DecryptError::Message(e.unwrap_or_else(|| {
            "The message is damaged or was changed after it was encrypted".into()
        }))
    })?);
    let signature = message_signatures(&msg, signers);

    Ok(Decrypted {
        plaintext,
        file_name,
        signature,
        signatures: serialized_signatures(&msg),
    })
}

/// The most a message may hold once decrypted and decompressed: a small compressed message
/// can expand enormously.
pub const MAX_CONTENT: usize = 256 * 1024 * 1024;

/// A message's contents, read to the end (so its signatures can be checked), up to
/// [`MAX_CONTENT`]. `Err(Some(why))` if it's too large; `Err(None)` if it's damaged.
fn read_limited(msg: &mut Message<'_>) -> Result<Vec<u8>, Option<String>> {
    use std::io::Read;
    let mut out = Zeroizing::new(Vec::new());
    if msg
        .take(MAX_CONTENT as u64 + 1)
        .read_to_end(&mut out)
        .is_err()
    {
        return Err(None); // `out` (what was read so far) is zeroized as it drops.
    }
    if out.len() > MAX_CONTENT {
        out.zeroize();
        return Err(Some(
            "This message is larger than 256 MB once unpacked. Lacre doesn't open messages that large."
                .into(),
        ));
    }
    Ok(std::mem::take(&mut *out))
}

fn serialized_signatures(msg: &Message<'_>) -> Vec<Vec<u8>> {
    let Message::Signed { reader, .. } = msg else {
        return Vec::new();
    };
    reader
        .signatures()
        .unwrap_or_default()
        .iter()
        .filter_map(|s| serialize_signature(s.signature()))
        .collect()
}

/// A signature as a full packet (with header), readable by `DetachedSignature::from_bytes`.
fn serialize_signature(sig: &Signature) -> Option<Vec<u8>> {
    pgp::ser::Serialize::to_bytes(&DetachedSignature::new(sig.clone())).ok()
}

/// Check `data` against signatures from [`Decrypted::signatures`] again, with a new list of
/// known keys. `data` is the message text exactly as it was decrypted.
pub fn recheck_signatures(
    data: &[u8],
    signatures: &[Vec<u8>],
    signers: &[SignedPublicKey],
) -> SignatureCheck {
    let parsed: Vec<Signature> = signatures
        .iter()
        .filter_map(|b| parse_signature(b).ok())
        .map(|d| d.signature)
        .collect();
    if parsed.len() != signatures.len() || parsed.is_empty() {
        return if signatures.is_empty() {
            SignatureCheck::NotSigned
        } else {
            SignatureCheck::Bad { signer: None }
        };
    }
    let sigs: Vec<&Signature> = parsed.iter().collect();
    check_signatures(&sigs, signers, |i, c| verifies(sigs[i], c, data))
}

/// Check the signatures of a message that has been read to the end.
fn message_signatures(msg: &Message<'_>, signers: &[SignedPublicKey]) -> SignatureCheck {
    let Message::Signed { reader, .. } = msg else {
        return SignatureCheck::NotSigned;
    };
    let sigs: Vec<&Signature> = reader
        .signatures()
        .map(|all| all.iter().map(|s| s.signature()).collect())
        .unwrap_or_default();
    check_signatures(&sigs, signers, |i, c| {
        msg.verify_nested_explicit(i, c.verifier()).is_ok()
    })
}

/// A signed message that wasn't encrypted, after checking it.
pub struct CheckedMessage {
    pub text: Vec<u8>,
    pub signature: SignatureCheck,
    /// See [`Decrypted::signatures`].
    pub signatures: Vec<Vec<u8>>,
    /// Readable text with a signature ("BEGIN PGP SIGNED MESSAGE").
    pub cleartext: bool,
}

/// Read a signed (not encrypted) message, armored or binary, and check its signature against
/// `signers`. Text around an armored block is ignored, as in detection.
pub fn read_signed(input: &[u8], signers: &[SignedPublicKey]) -> anyhow::Result<CheckedMessage> {
    if let Some((ArmorKind::SignedMessage, block)) = crate::detect::armor_block(input) {
        let (msg, _) =
            CleartextSignedMessage::from_string(block).context("This signed message is damaged")?;
        let signed_text = msg.signed_text();
        let sigs: Vec<&Signature> = msg.signatures().iter().collect();
        let signature = check_signatures(&sigs, signers, |i, c| {
            verifies(sigs[i], c, signed_text.as_bytes())
        });
        let signatures = sigs.iter().filter_map(|s| serialize_signature(s)).collect();
        return Ok(CheckedMessage {
            signatures,
            // The signed text without dash-escaping, with this Mac's line endings.
            text: signed_text.replace("\r\n", "\n").into_bytes(),
            signature,
            cleartext: true,
        });
    }

    let mut msg = match crate::detect::armor_block(input) {
        Some((ArmorKind::Message, block)) => Message::from_string(block)?.0,
        _ => Message::from_bytes(input)?,
    };
    while msg.is_compressed() {
        msg = msg.decompress()?;
    }
    if !msg.is_signed() {
        bail!("This message isn't signed");
    }
    let text = read_limited(&mut msg).map_err(|e| {
        anyhow::anyhow!(e.unwrap_or_else(|| "The message is damaged or was changed".into()))
    })?;
    let signature = message_signatures(&msg, signers);
    Ok(CheckedMessage {
        signatures: serialized_signatures(&msg),
        text,
        signature,
        cleartext: false,
    })
}

/// Encrypt `data` to every recipient (each one's encryption subkeys) and, if `signer` is
/// given, sign it inside the encryption. The caller includes the user's own key among the
/// recipients ("encrypted to self"). Output: ASCII-armored message, SEIPDv1 + AES-256 (D14).
pub fn encrypt_and_sign(
    data: &[u8],
    recipients: &[&SignedPublicKey],
    signer: Option<&dyn SigningKey>,
) -> anyhow::Result<String> {
    let out = build_encrypted(data, "", recipients, signer, true)?;
    Ok(String::from_utf8(out)?)
}

/// Encrypt a file's bytes to every recipient (the caller includes the user), signed if `signer`
/// is given. Output: binary OpenPGP (`.gpg`). `file_name` is passed to rPGP, which (0.20,
/// 0.21) writes an empty name anyway, as RFC 9580 suggests.
pub fn encrypt_file(
    data: &[u8],
    file_name: &str,
    recipients: &[&SignedPublicKey],
    signer: Option<&dyn SigningKey>,
) -> anyhow::Result<Vec<u8>> {
    build_encrypted(data, file_name, recipients, signer, false)
}

fn build_encrypted(
    data: &[u8],
    file_name: &str,
    recipients: &[&SignedPublicKey],
    signer: Option<&dyn SigningKey>,
    armor: bool,
) -> anyhow::Result<Vec<u8>> {
    let mut builder = MessageBuilder::from_bytes(file_name.to_string(), data.to_vec())
        .seipd_v1(thread_rng(), SymmetricKeyAlgorithm::AES256);
    let mut any = false;
    for cert in recipients {
        let subkeys = encryption_subkeys(cert);
        if subkeys.is_empty() {
            bail!(
                "{} has no key that can be used for encryption",
                fp_hex(&cert.primary_key.fingerprint())
            );
        }
        for sk in subkeys {
            builder.encrypt_to_key(thread_rng(), &sk.key)?;
            any = true;
        }
    }
    if !any {
        bail!("No recipients");
    }
    if let Some(key) = signer {
        builder.sign(key, Password::empty(), key.hash_alg());
    }
    Ok(if armor {
        builder
            .to_armored_string(thread_rng(), ArmorOptions::default())?
            .into_bytes()
    } else {
        builder.to_vec(thread_rng())?
    })
}

/// `data` signed but not encrypted, as binary OpenPGP (what `gpg --sign` writes): a signed
/// archive (D18), readable with GnuPG and checked by Lacre like any signed message.
pub fn sign_binary(key: &dyn SigningKey, data: &[u8], file_name: &str) -> anyhow::Result<Vec<u8>> {
    let mut builder = MessageBuilder::from_bytes(file_name.to_string(), data.to_vec());
    builder.sign(key, Password::empty(), key.hash_alg());
    Ok(builder.to_vec(thread_rng())?)
}

/// A detached signature over a file, as a binary `.sig` (what `gpg --detach-sign` writes).
pub fn sign_file(key: &impl SigningKey, data: &[u8]) -> anyhow::Result<Vec<u8>> {
    Ok(pgp::ser::Serialize::to_bytes(&sign_detached(key, data)?)?)
}

/// Check a file against a detached signature (binary or armored), with all the keys we know.
pub fn check_file_signature(
    data: &[u8],
    signature: &[u8],
    signers: &[SignedPublicKey],
) -> SignatureCheck {
    match parse_signature(signature) {
        Ok(sig) => {
            let sigs = [&sig.signature];
            check_signatures(&sigs, signers, |_, c| verifies(&sig.signature, c, data))
        }
        Err(_) => SignatureCheck::Bad { signer: None },
    }
}

/// A file name from inside a message, made safe to suggest in a Save panel: no folders, no
/// hidden or empty names, one plain line (see `detect::plain_line`).
pub(crate) fn safe_file_name(name: &str) -> Option<String> {
    let base = crate::detect::plain_line(name.rsplit(['/', '\\']).next()?);
    (!base.is_empty() && !base.starts_with('.') && base != "_CONSOLE").then_some(base)
}

/// `text` ending with a line break, like any text file, so it doesn't run into whatever a
/// terminal prints next (e.g. `gpg -d`).
pub fn with_final_newline(text: &str) -> Zeroizing<String> {
    Zeroizing::new(if text.is_empty() || text.ends_with('\n') {
        text.to_string()
    } else {
        format!("{text}\n")
    })
}

/// Encrypt `text` to `recipients` and the user (just the user if there are none), without
/// signing (Compose "Encrypt", UX §4). Software only: no YubiKey.
pub fn encrypt_text(
    text: &str,
    own: &SignedPublicKey,
    recipients: &[SignedPublicKey],
) -> anyhow::Result<String> {
    let text = with_final_newline(text);
    let mut to: Vec<&SignedPublicKey> = recipients.iter().collect();
    to.push(own);
    encrypt_and_sign(text.as_bytes(), &to, None)
}

/// Sign `text` as readable text with a signature ("BEGIN PGP SIGNED MESSAGE"), for messages
/// with no recipients (UX decision C).
pub fn sign_cleartext(text: &str, key: &impl SigningKey) -> anyhow::Result<String> {
    let msg = CleartextSignedMessage::sign(thread_rng(), text, key, &Password::empty())?;
    Ok(msg.to_armored_string(ArmorOptions::default())?)
}

/// Create a detached, binary-mode signature over `data` with `key` (card or software).
pub fn sign_detached(key: &impl SigningKey, data: &[u8]) -> anyhow::Result<DetachedSignature> {
    Ok(DetachedSignature::sign_binary_data(
        thread_rng(),
        key,
        &Password::empty(),
        key.hash_alg(),
        data,
    )?)
}

pub fn armor_signature(sig: &DetachedSignature) -> anyhow::Result<String> {
    Ok(sig.to_armored_string(ArmorOptions::default())?)
}

pub fn parse_signature(bytes: &[u8]) -> anyhow::Result<DetachedSignature> {
    let (sig, _) = DetachedSignature::from_reader_single(bytes)
        .context("That doesn't look like an OpenPGP signature")?;
    Ok(sig)
}

/// Check a detached signature against the signing keys of `cert` (D16).
/// Returns the fingerprint (hex) of the component that made it.
pub fn verify_detached(
    cert: &SignedPublicKey,
    sig: &DetachedSignature,
    data: &[u8],
) -> anyhow::Result<String> {
    match check_signatures(&[&sig.signature], std::slice::from_ref(cert), |_, c| {
        verifies(&sig.signature, c, data)
    }) {
        SignatureCheck::Good {
            key_fingerprint, ..
        } => Ok(key_fingerprint),
        SignatureCheck::Rejected { reason, .. } => {
            bail!("The signature checks out, but isn't accepted: {reason:?}")
        }
        SignatureCheck::UnknownSigner { issuers, .. } => bail!(
            "This was signed by a different key ({}), not by this public key.",
            issuers.join(", ")
        ),
        SignatureCheck::Bad { .. } | SignatureCheck::NotSigned => {
            bail!("The signature doesn't match. The file may have been changed.")
        }
    }
}

/// Automated tests: software keys only. They exercise the same functions the card path uses,
/// with `pgp::packet::SecretSubkey` standing in for `CardSlot` (both implement the rPGP key
/// traits). No test here touches a smart card.
#[cfg(test)]
mod tests {
    use pgp::{
        composed::{
            EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder,
        },
        crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm},
    };

    use super::*;
    use crate::keys::{component_by_fingerprint, load_cert};

    /// Card-like shape: certify-only primary, plus signing and encryption subkeys.
    fn keygen(primary: KeyType, sign: KeyType, enc: KeyType, uid: &str) -> SignedSecretKey {
        let mut s = SubkeyParamsBuilder::default();
        s.key_type(sign)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .can_authenticate(false);
        let mut e = SubkeyParamsBuilder::default();
        e.key_type(enc)
            .can_sign(false)
            .can_encrypt(EncryptionCaps::All)
            .can_authenticate(false);
        let mut p = SecretKeyParamsBuilder::default();
        p.key_type(primary)
            .can_certify(true)
            .can_sign(false)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id(uid.into())
            .subkeys(vec![s.build().unwrap(), e.build().unwrap()]);
        p.build().unwrap().generate(thread_rng()).unwrap()
    }

    fn cv25519(uid: &str) -> SignedSecretKey {
        keygen(
            KeyType::Ed25519Legacy,
            KeyType::Ed25519Legacy,
            KeyType::ECDH(ECCCurve::Curve25519Legacy),
            uid,
        )
    }

    fn rsa(uid: &str) -> SignedSecretKey {
        keygen(
            KeyType::Rsa(2048),
            KeyType::Rsa(2048),
            KeyType::Rsa(2048),
            uid,
        )
    }

    struct Parts {
        cert: SignedPublicKey,
        tsk: SignedSecretKey,
    }

    impl Parts {
        fn new(tsk: SignedSecretKey) -> Self {
            let cert = load_cert(&pgp::ser::Serialize::to_bytes(&tsk.to_public_key()).unwrap())
                .expect("generated cert parses and verifies");
            Parts { cert, tsk }
        }
        fn signer(&self) -> &pgp::packet::SecretSubkey {
            &self.tsk.secret_subkeys[0].key
        }
        fn decrypter(&self) -> &pgp::packet::SecretSubkey {
            &self.tsk.secret_subkeys[1].key
        }
    }

    fn round_trip(p: &Parts) {
        let msg = b"Ola Ana! \xF0\x9F\x94\x90 multi-line\r\nmessage\n";
        let armored = encrypt(&p.cert, msg, None).unwrap();
        assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"));

        let prepared = prepare_decryption(armored.as_bytes(), p.decrypter()).unwrap();
        let out =
            finish_decryption(prepared, p.decrypter(), std::slice::from_ref(&p.cert)).unwrap();
        assert_eq!(&out.plaintext[..], msg);
        assert_eq!(out.signature, SignatureCheck::NotSigned);
    }

    /// (signer index, component fingerprint) of a good signature.
    pub(super) fn good(check: &SignatureCheck) -> Option<(usize, String)> {
        match check {
            SignatureCheck::Good {
                signer,
                key_fingerprint,
                created,
            } => {
                assert!(created.is_some(), "signatures carry a creation time");
                Some((*signer, key_fingerprint.clone()))
            }
            _ => None,
        }
    }

    #[test]
    fn encrypt_and_sign_round_trip() {
        for (me, ana) in [
            (
                Parts::new(cv25519("Me <me@example.org>")),
                Parts::new(rsa("Ana <ana@example.org>")),
            ),
            (
                Parts::new(rsa("Me <me@example.org>")),
                Parts::new(cv25519("Ana <ana@example.org>")),
            ),
        ] {
            let text = "Olá Ana,\nsee you tomorrow.\n";
            let armored =
                encrypt_and_sign(text.as_bytes(), &[&ana.cert, &me.cert], Some(me.signer()))
                    .unwrap();

            // Ana reads it; she knows my key.
            let prep = prepare_decryption(armored.as_bytes(), ana.decrypter()).unwrap();
            let signers = [ana.cert.clone(), me.cert.clone()];
            let out = finish_decryption(prep, ana.decrypter(), &signers).unwrap();
            assert_eq!(&out.plaintext[..], text.as_bytes());
            assert_eq!(
                good(&out.signature),
                Some((1, fp_hex(&me.signer().fingerprint())))
            );

            // Encrypted to self: I can read it too.
            let prep = prepare_decryption(armored.as_bytes(), me.decrypter()).unwrap();
            let out = finish_decryption(prep, me.decrypter(), &[]).unwrap();
            assert_eq!(&out.plaintext[..], text.as_bytes());
        }
    }

    #[test]
    fn encrypt_only_reaches_recipient_and_self_unsigned() {
        let me = Parts::new(cv25519("Me <me@example.org>"));
        let ana = Parts::new(rsa("Ana <ana@example.org>"));
        let armored =
            encrypt_text("no signature", &me.cert, std::slice::from_ref(&ana.cert)).unwrap();
        for p in [&ana, &me] {
            let prep = prepare_decryption(armored.as_bytes(), p.decrypter()).unwrap();
            let out = finish_decryption(prep, p.decrypter(), &[]).unwrap();
            assert_eq!(&out.plaintext[..], b"no signature\n");
            assert_eq!(out.signature, SignatureCheck::NotSigned);
        }
        // To yourself alone.
        let armored = encrypt_text("note to self", &me.cert, &[]).unwrap();
        let prep = prepare_decryption(armored.as_bytes(), me.decrypter()).unwrap();
        let out = finish_decryption(prep, me.decrypter(), &[]).unwrap();
        assert_eq!(&out.plaintext[..], b"note to self\n");
        assert!(prepare_decryption(armored.as_bytes(), ana.decrypter()).is_err());
    }

    #[test]
    fn files_round_trip_with_name_and_signatures() {
        let me = Parts::new(cv25519("Me <me@example.org>"));
        let ana = Parts::new(rsa("Ana <ana@example.org>"));
        let data: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();

        let gpg = encrypt_file(
            &data,
            "Report.pdf",
            &[&ana.cert, &me.cert],
            Some(me.signer()),
        )
        .unwrap();
        assert_ne!(gpg[0] & 0x80, 0, "binary, not armored");
        let prep = prepare_decryption(&gpg[..], ana.decrypter()).unwrap();
        let out = finish_decryption(prep, ana.decrypter(), std::slice::from_ref(&me.cert)).unwrap();
        assert_eq!(&out.plaintext[..], &data[..]);
        // rPGP 0.20 and 0.21 write an empty name (RFC 9580: don't rely on it); the app suggests the
        // dropped file's name without ".gpg" instead. Names GnuPG stores are still read.
        assert_eq!(out.file_name, None);
        assert_eq!(
            good(&out.signature),
            Some((0, fp_hex(&me.signer().fingerprint())))
        );

        let sig = sign_file(me.signer(), &data).unwrap();
        let signers = [ana.cert.clone(), me.cert.clone()];
        assert_eq!(
            good(&check_file_signature(&data, &sig, &signers)),
            Some((1, fp_hex(&me.signer().fingerprint())))
        );
        let mut changed = data.clone();
        changed[10] ^= 1;
        assert_eq!(
            check_file_signature(&changed, &sig, &signers),
            SignatureCheck::Bad { signer: Some(1) }
        );
        assert!(matches!(
            check_file_signature(&data, &sig, std::slice::from_ref(&ana.cert)),
            SignatureCheck::UnknownSigner { .. }
        ));
    }

    #[test]
    fn file_names_from_messages_are_made_safe() {
        assert_eq!(
            safe_file_name("../../etc/passwd").as_deref(),
            Some("passwd")
        );
        assert_eq!(safe_file_name("C:\\x\\a.txt").as_deref(), Some("a.txt"));
        assert_eq!(safe_file_name(".hidden"), None);
        assert_eq!(safe_file_name(""), None);
        assert_eq!(safe_file_name("_CONSOLE"), None);
        assert_eq!(
            safe_file_name("report\u{202E}fdp.exe").as_deref(),
            Some("reportfdp.exe")
        );
        assert_eq!(safe_file_name("\u{200E}.hidden"), None);
    }

    #[test]
    fn a_key_without_encryption_is_refused() {
        let me = Parts::new(cv25519("Me <me@example.org>"));
        let mut no_enc = me.cert.clone();
        no_enc
            .public_subkeys
            .retain(|sk| !sk.key.algorithm().can_encrypt());
        assert!(encrypt_and_sign(b"x", &[&no_enc], None).is_err());
        assert!(encrypt_and_sign(b"x", &[], None).is_err());
    }

    #[test]
    fn cleartext_signatures() {
        let me = Parts::new(cv25519("Me <me@example.org>"));
        let ana = Parts::new(cv25519("Ana <ana@example.org>"));
        let text = "Public announcement.\n- dashes are escaped\nBye\n";
        let armored = sign_cleartext(text, me.signer()).unwrap();
        assert!(armored.starts_with("-----BEGIN PGP SIGNED MESSAGE-----"));

        // Pasted with text around it, as from an email.
        let pasted = format!("Hi,\n\n{armored}\n-- \nsent from my phone\n");
        let checked = read_signed(pasted.as_bytes(), &[ana.cert.clone(), me.cert.clone()]).unwrap();
        assert_eq!(
            good(&checked.signature),
            Some((1, fp_hex(&me.signer().fingerprint())))
        );
        assert_eq!(
            String::from_utf8(checked.text).unwrap().trim_end(),
            text.trim_end()
        );

        // Changed text: the signature names my key but doesn't verify.
        let tampered = armored.replace("Public announcement.", "Public announcement!");
        let checked = read_signed(tampered.as_bytes(), std::slice::from_ref(&me.cert)).unwrap();
        assert_eq!(checked.signature, SignatureCheck::Bad { signer: Some(0) });

        // Someone we don't know.
        let checked = read_signed(armored.as_bytes(), std::slice::from_ref(&ana.cert)).unwrap();
        assert!(matches!(
            checked.signature,
            SignatureCheck::UnknownSigner { .. }
        ));
    }

    #[test]
    fn inline_signed_message_without_encryption() {
        let me = Parts::new(rsa("Me <me@example.org>"));
        let mut b = MessageBuilder::from_bytes("", b"signed, not encrypted".to_vec());
        b.sign(me.signer(), Password::empty(), HashAlgorithm::Sha256);
        let armored = b
            .to_armored_string(thread_rng(), ArmorOptions::default())
            .unwrap();
        let checked = read_signed(armored.as_bytes(), std::slice::from_ref(&me.cert)).unwrap();
        assert!(!checked.cleartext);
        assert_eq!(checked.text, b"signed, not encrypted");
        assert_eq!(
            good(&checked.signature),
            Some((0, fp_hex(&me.signer().fingerprint())))
        );
    }

    #[test]
    fn encrypt_decrypt_cv25519() {
        round_trip(&Parts::new(cv25519("Test <t@example.org>")));
    }

    #[test]
    fn encrypt_decrypt_rsa() {
        round_trip(&Parts::new(rsa("Test RSA <rsa@example.org>")));
    }

    #[test]
    fn message_for_someone_else_is_detected_before_any_key_use() {
        let alice = Parts::new(cv25519("Alice <a@example.org>"));
        let bob = Parts::new(cv25519("Bob <b@example.org>"));
        let armored = encrypt(&alice.cert, b"for alice", None).unwrap();

        // Matching uses only public key details; no DecryptionKey is involved yet.
        let bob_pub = component_by_fingerprint(
            &bob.cert,
            bob.cert.public_subkeys[1].key.fingerprint().as_bytes(),
        )
        .unwrap();
        match prepare_decryption(armored.as_bytes(), &bob_pub) {
            Err(PrepareError::NotForUs(r)) => assert_eq!(r.len(), 1),
            other => panic!("expected NotForUs, got {:?}", other.err()),
        }
    }

    #[test]
    fn plain_text_is_not_encrypted() {
        let p = Parts::new(cv25519("T <t@example.org>"));
        let signed = pgp::composed::MessageBuilder::from_bytes("", b"hi".to_vec())
            .to_armored_string(thread_rng(), ArmorOptions::default())
            .unwrap();
        assert!(matches!(
            prepare_decryption(signed.as_bytes(), p.decrypter()),
            Err(PrepareError::NotEncrypted)
        ));
        assert!(matches!(
            prepare_decryption(&b"just some words"[..], p.decrypter()),
            Err(PrepareError::Parse(_))
        ));
    }

    #[test]
    fn signed_and_encrypted_message_verifies() {
        let me = Parts::new(cv25519("Me <me@example.org>"));
        let ana = Parts::new(cv25519("Ana <ana@example.org>"));

        // Ana signs and encrypts to me (what GnuPG/Thunderbird produce).
        let mut b = MessageBuilder::from_bytes("", b"signed hello".to_vec())
            .seipd_v1(thread_rng(), SymmetricKeyAlgorithm::AES256);
        b.sign(ana.signer(), Password::empty(), HashAlgorithm::Sha256);
        b.encrypt_to_key(thread_rng(), &me.cert.public_subkeys[1].key)
            .unwrap();
        let armored = b
            .to_armored_string(thread_rng(), ArmorOptions::default())
            .unwrap();

        let prep = prepare_decryption(armored.as_bytes(), me.decrypter()).unwrap();
        let signers = [me.cert.clone(), ana.cert.clone()];
        let out = finish_decryption(prep, me.decrypter(), &signers).unwrap();
        assert_eq!(&out.plaintext[..], b"signed hello");
        assert_eq!(
            good(&out.signature),
            Some((1, fp_hex(&ana.signer().fingerprint())))
        );

        // Same message, but Ana isn't among the keys we know.
        let prep = prepare_decryption(armored.as_bytes(), me.decrypter()).unwrap();
        let out = finish_decryption(prep, me.decrypter(), std::slice::from_ref(&me.cert)).unwrap();
        // ...until her key is added: checked again without decrypting.
        assert_eq!(
            good(&recheck_signatures(
                &out.plaintext,
                &out.signatures,
                &signers
            )),
            Some((1, fp_hex(&ana.signer().fingerprint())))
        );
        assert_eq!(
            recheck_signatures(b"signed hellO", &out.signatures, &signers),
            SignatureCheck::Bad { signer: Some(1) }
        );
        assert!(matches!(
            out.signature,
            SignatureCheck::UnknownSigner { ref issuers, .. }
                if issuers == &[fp_hex(&ana.signer().fingerprint())]
        ));
    }

    fn detached(p: &Parts) {
        let data = b"the file contents\n";
        let sig = sign_detached(p.signer(), data).unwrap();
        let armored = armor_signature(&sig).unwrap();
        assert!(armored.starts_with("-----BEGIN PGP SIGNATURE-----"));

        let parsed = parse_signature(armored.as_bytes()).unwrap();
        let fp = verify_detached(&p.cert, &parsed, data).unwrap();
        assert_eq!(fp, fp_hex(&p.signer().fingerprint()));

        let err = verify_detached(&p.cert, &parsed, b"the file contentz\n").unwrap_err();
        assert!(err.to_string().contains("doesn't match"), "{err}");
    }

    #[test]
    fn detached_sign_verify_cv25519() {
        detached(&Parts::new(cv25519("S <s@example.org>")));
    }

    #[test]
    fn detached_sign_verify_rsa() {
        detached(&Parts::new(rsa("S RSA <s@example.org>")));
    }

    #[test]
    fn signature_by_other_key_is_reported_as_such() {
        let a = Parts::new(cv25519("A <a@example.org>"));
        let b = Parts::new(cv25519("B <b@example.org>"));
        let sig = sign_detached(a.signer(), b"x").unwrap();
        let err = verify_detached(&b.cert, &sig, b"x").unwrap_err();
        assert!(err.to_string().contains("different key"), "{err}");
    }

    #[test]
    fn component_lookup_matches_card_style_fingerprints() {
        let p = Parts::new(cv25519("C <c@example.org>"));
        for sk in &p.cert.public_subkeys {
            let fp = sk.key.fingerprint();
            let as_primary = component_by_fingerprint(&p.cert, fp.as_bytes()).unwrap();
            // Re-wrapping a subkey as a primary-key packet must not change its fingerprint:
            // CardSlot relies on this for ECDH KDF parameters.
            assert_eq!(as_primary.fingerprint(), fp);
        }
        assert!(component_by_fingerprint(&p.cert, &[0u8; 20]).is_none());
    }

    // Signature policy (D16): only signing keys, and only signatures on messages and files,
    // with strong hashes, made while their key was valid.

    use pgp::{
        composed::SignedPublicSubKey,
        packet::{
            KeyFlags, RevocationCode, SignatureConfig, SignatureType, Subpacket, SubpacketData,
        },
        types::{Duration, Timestamp},
    };

    /// A signature over `data` by `key`, dated `created`, with `extra` hashed subpackets.
    fn signature(
        key: &impl SigningKey,
        typ: SignatureType,
        hash: HashAlgorithm,
        created: u32,
        extra: Vec<Subpacket>,
        data: &[u8],
    ) -> Signature {
        let mut c = SignatureConfig::v4(typ, key.algorithm(), hash);
        c.hashed_subpackets = vec![
            Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                created,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).unwrap(),
        ];
        c.hashed_subpackets.extend(extra);
        c.sign(key, &Password::empty(), data).unwrap()
    }

    fn check_at(
        sig: &Signature,
        data: &[u8],
        signers: &[SignedPublicKey],
        at: u32,
    ) -> SignatureCheck {
        check_signatures_at(&[sig], signers, |_, c| verifies(sig, c, data), at)
    }

    fn rejected(check: &SignatureCheck) -> Option<Rejection> {
        match check {
            SignatureCheck::Rejected { reason, .. } => Some(*reason),
            _ => None,
        }
    }

    /// A binding of `sub` to `owner`'s key, signed by `owner`'s primary key.
    fn binding(
        owner: &Parts,
        sub: &pgp::packet::PublicSubkey,
        flags: KeyFlags,
        extra: Vec<Subpacket>,
    ) -> Signature {
        let primary = &owner.tsk.primary_key;
        let mut c = SignatureConfig::v4(
            SignatureType::SubkeyBinding,
            primary.algorithm(),
            HashAlgorithm::Sha256,
        );
        c.hashed_subpackets = vec![
            Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::critical(SubpacketData::KeyFlags(flags)).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        c.hashed_subpackets.extend(extra);
        c.sign_subkey_binding(primary, &owner.cert.primary_key, &Password::empty(), sub)
            .unwrap()
    }

    #[test]
    fn nobody_can_claim_someone_elses_signing_key() {
        let alice = Parts::new(cv25519("Alice <alice@example.org>"));
        let mallory = Parts::new(cv25519("Mallory <mallory@example.org>"));
        let alice_signing = alice.cert.public_subkeys[0].key.clone();

        // Mallory binds Alice's public signing key to her own key: as an encryption key (no
        // secret needed), and as a signing key without Alice's back-signature.
        let mut forged = mallory.cert.clone();
        let mut encrypts = KeyFlags::default();
        encrypts.set_encrypt_comms(true);
        encrypts.set_encrypt_storage(true);
        let mut signs = KeyFlags::default();
        signs.set_sign(true);
        for flags in [encrypts, signs] {
            let b = binding(&mallory, &alice_signing, flags, vec![]);
            forged
                .public_subkeys
                .push(SignedPublicSubKey::new(alice_signing.clone(), vec![b]));
        }
        let forged = crate::keys::clean(forged).unwrap();
        assert_eq!(
            forged.public_subkeys.len(),
            3,
            "only the encryption binding stays"
        );

        let sig = sign_file(alice.signer(), b"data").unwrap();
        assert!(matches!(
            check_file_signature(b"data", &sig, std::slice::from_ref(&forged)),
            SignatureCheck::UnknownSigner { .. }
        ));
        assert_eq!(
            good(&check_file_signature(
                b"data",
                &sig,
                &[forged, alice.cert.clone()]
            )),
            Some((1, fp_hex(&alice.signer().fingerprint())))
        );
        // Encryption keys never sign: Alice's own encryption key can't make a valid signature
        // either.
        assert_eq!(crate::keys::signing_components(&alice.cert).count(), 1);
    }

    #[test]
    fn the_same_signing_key_in_two_keys_is_ambiguous() {
        // Alice binds her signing key to a second key of hers, with a valid back-signature.
        // Lacre can't tell which of the two signed.
        let alice = Parts::new(cv25519("Alice <alice@example.org>"));
        let other = Parts::new(cv25519("Alice at work <alice@work.example>"));
        let sub = alice.cert.public_subkeys[0].key.clone();
        let mut back = SignatureConfig::v4(
            SignatureType::KeyBinding,
            alice.signer().algorithm(),
            HashAlgorithm::Sha256,
        );
        back.hashed_subpackets = vec![
            Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(sub.fingerprint())).unwrap(),
        ];
        let back = back
            .sign_primary_key_binding(
                alice.signer(),
                &sub,
                &Password::empty(),
                &other.cert.primary_key,
            )
            .unwrap();
        let mut signs = KeyFlags::default();
        signs.set_sign(true);
        let b = binding(
            &other,
            &sub,
            signs,
            vec![Subpacket::regular(SubpacketData::EmbeddedSignature(Box::new(back))).unwrap()],
        );
        let mut both = other.cert.clone();
        both.public_subkeys
            .push(SignedPublicSubKey::new(sub, vec![b]));
        let both = crate::keys::clean(both).unwrap();
        assert_eq!(crate::keys::signing_components(&both).count(), 2);

        let sig = sign_file(alice.signer(), b"data").unwrap();
        let check = check_file_signature(b"data", &sig, &[alice.cert.clone(), both.clone()]);
        assert_eq!(rejected(&check), Some(Rejection::Ambiguous));
        // Your own key listed twice is still one signer.
        let check = check_file_signature(b"data", &sig, &[alice.cert.clone(), alice.cert.clone()]);
        assert_eq!(
            good(&check),
            Some((0, fp_hex(&alice.signer().fingerprint())))
        );
    }

    #[test]
    fn only_signatures_on_messages_with_strong_hashes_count() {
        let alice = Parts::new(cv25519("Alice <alice@example.org>"));
        let signers = std::slice::from_ref(&alice.cert);
        let t = now();
        let data = b"the file";
        let sig = |typ, hash| signature(alice.signer(), typ, hash, t, vec![], data);
        assert!(
            good(&check_at(
                &sig(SignatureType::Binary, HashAlgorithm::Sha256),
                data,
                signers,
                t
            ))
            .is_some()
        );
        assert!(
            good(&check_at(
                &sig(SignatureType::Text, HashAlgorithm::Sha512),
                data,
                signers,
                t
            ))
            .is_some()
        );
        // Alice certifies Bob's key; Bob passes her certification off as her signature on a
        // file made of the certified bytes.
        let bob = Parts::new(cv25519("Bob <bob@example.org>"));
        let uid = &bob.cert.details.users[0].id;
        let mut c = SignatureConfig::v4(
            SignatureType::CertGeneric,
            alice.signer().algorithm(),
            HashAlgorithm::Sha256,
        );
        c.hashed_subpackets = vec![
            Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                t,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                alice.signer().fingerprint(),
            ))
            .unwrap(),
        ];
        let certification = c
            .sign_certification_third_party(
                alice.signer(),
                &Password::empty(),
                &bob.cert.primary_key,
                pgp::types::Tag::UserId,
                uid,
            )
            .unwrap();
        let key = pgp::ser::Serialize::to_bytes(&bob.cert.primary_key).unwrap();
        let id = pgp::ser::Serialize::to_bytes(uid).unwrap();
        let mut file = vec![0x99];
        file.extend((key.len() as u16).to_be_bytes());
        file.extend(&key);
        file.push(0xB4);
        file.extend((id.len() as u32).to_be_bytes());
        file.extend(&id);
        assert!(good(&check_at(&certification, &file, signers, t)).is_none());
        // Standalone and timestamp signatures cover no message. rPGP 0.20 checked them against
        // the first byte only, so they "verified" over any data that starts with it; 0.21 no
        // longer checks them over data. Either way they never count.
        for typ in [SignatureType::Standalone, SignatureType::Timestamp] {
            // rPGP won't make these; other programs do.
            let mut c = SignatureConfig::v4(typ, alice.signer().algorithm(), HashAlgorithm::Sha256);
            c.hashed_subpackets = vec![
                Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    t,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(
                    alice.signer().fingerprint(),
                ))
                .unwrap(),
            ];
            let mut hasher = HashAlgorithm::Sha256.new_hasher().unwrap();
            c.hash_data_to_sign(&mut hasher, &data[..]).unwrap();
            let len = c.hash_signature_data(&mut hasher).unwrap();
            hasher.update(&c.trailer(len).unwrap());
            let hash = hasher.finalize();
            let raw = SigningKey::sign(
                alice.signer(),
                &Password::empty(),
                HashAlgorithm::Sha256,
                &hash,
            )
            .unwrap();
            let s = Signature::from_config(c, [hash[0], hash[1]], raw).unwrap();
            for data in [&data[..], b"totally different"] {
                assert!(good(&check_at(&s, data, signers, t)).is_none());
            }
        }
        // Weak hashes (with RSA: EdDSA can't use them). rPGP won't make RSA keys under 2048
        // bits, which are refused too.
        let bob = Parts::new(rsa("Bob <bob@example.org>"));
        // After making the key: an RSA key can take more than a second, and a signature older
        // than its key doesn't count.
        let t = now();
        let bobs = std::slice::from_ref(&bob.cert);
        let weak = |hash| signature(bob.signer(), SignatureType::Binary, hash, t, vec![], data);
        assert!(good(&check_at(&weak(HashAlgorithm::Sha256), data, bobs, t)).is_some());
        for hash in [
            HashAlgorithm::Sha1,
            HashAlgorithm::Md5,
            HashAlgorithm::Ripemd160,
        ] {
            assert_eq!(
                rejected(&check_at(&weak(hash), data, bobs, t)),
                Some(Rejection::Weak)
            );
            // Changed data is still just bad.
            assert_eq!(
                check_at(&weak(hash), b"other", bobs, t),
                SignatureCheck::Bad { signer: Some(0) }
            );
        }
    }

    #[test]
    fn signatures_must_be_dated_while_the_key_was_valid() {
        let alice = Parts::new(cv25519("Alice <alice@example.org>"));
        let t = now();
        let data = b"the file";
        let sig = |created, extra| {
            signature(
                alice.signer(),
                SignatureType::Binary,
                HashAlgorithm::Sha256,
                created,
                extra,
                data,
            )
        };
        let at = |s: &Signature, cert: &SignedPublicKey, when| {
            check_at(s, data, std::slice::from_ref(cert), when)
        };

        // In the future (more than the clock allowance), or before the key existed.
        assert_eq!(
            rejected(&at(&sig(t + 7200, vec![]), &alice.cert, t)),
            Some(Rejection::BadDate)
        );
        assert!(
            good(&at(&sig(t + 600, vec![]), &alice.cert, t)).is_some(),
            "clocks differ a little"
        );
        let made = alice.signer().created_at().as_secs();
        assert_eq!(
            rejected(&at(&sig(made - 100, vec![]), &alice.cert, t)),
            Some(Rejection::BadDate)
        );

        // The signature's own expiry.
        let expiring = sig(
            t + 10,
            vec![
                Subpacket::regular(SubpacketData::SignatureExpirationTime(Duration::from_secs(
                    60,
                )))
                .unwrap(),
            ],
        );
        assert!(good(&at(&expiring, &alice.cert, t + 30)).is_some());
        assert_eq!(
            rejected(&at(&expiring, &alice.cert, t + 600)),
            Some(Rejection::SignatureExpired)
        );

        // The key expires in two days: a signature made before then stays good; one made after
        // it expired doesn't.
        let renewed =
            crate::keys::renew(&alice.cert, &alice.tsk.primary_key, t + 2 * 86_400).unwrap();
        let later = t + 4 * 86_400;
        assert!(good(&at(&sig(t, vec![]), &renewed, later)).is_some());
        assert_eq!(
            rejected(&at(&sig(t + 3 * 86_400, vec![]), &renewed, later)),
            Some(Rejection::KeyExpired)
        );
    }

    #[test]
    fn revoked_signing_keys() {
        let alice = Parts::new(cv25519("Alice <alice@example.org>"));
        let t = now();
        let data = b"the file";
        let sig = |created| {
            signature(
                alice.signer(),
                SignatureType::Binary,
                HashAlgorithm::Sha256,
                created,
                vec![],
                data,
            )
        };
        let revoked = |code: RevocationCode| {
            let primary = &alice.tsk.primary_key;
            let mut c = SignatureConfig::v4(
                SignatureType::SubkeyRevocation,
                primary.algorithm(),
                HashAlgorithm::Sha256,
            );
            c.hashed_subpackets = vec![
                Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                    t + 100,
                )))
                .unwrap(),
                Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))
                    .unwrap(),
                Subpacket::regular(SubpacketData::RevocationReason(code, "test".into())).unwrap(),
            ];
            let r = c
                .sign_subkey_binding(
                    primary,
                    &alice.cert.primary_key,
                    &Password::empty(),
                    &alice.cert.public_subkeys[0].key,
                )
                .unwrap();
            let mut cert = alice.cert.clone();
            cert.public_subkeys[0].signatures.push(r);
            crate::keys::clean(cert).unwrap()
        };
        let at = |s: &Signature, cert: &SignedPublicKey| {
            check_at(s, data, std::slice::from_ref(cert), t + 600)
        };

        // Retired a little later: signatures from before still count; later ones don't.
        let retired = revoked(RevocationCode::KeyRetired);
        assert!(good(&at(&sig(t + 10), &retired)).is_some());
        assert_eq!(
            rejected(&at(&sig(t + 200), &retired)),
            Some(Rejection::Revoked)
        );
        // Compromised: none count.
        let compromised = revoked(RevocationCode::KeyCompromised);
        assert_eq!(
            rejected(&at(&sig(t + 10), &compromised)),
            Some(Rejection::Revoked)
        );
    }

    #[test]
    fn debug_and_trace_logging_are_compiled_out() {
        // SAFETY (D6): openpgp-card logs PINs and session keys at debug/trace.
        assert!(log::STATIC_MAX_LEVEL <= log::LevelFilter::Info);
    }
}

/// Fixed test vectors produced by GnuPG (see testdata/gnupg/README.md and
/// scripts/make-gnupg-fixtures.sh). Software test keys only.
#[cfg(test)]
mod gnupg_vectors {
    use super::tests::good;
    use pgp::{composed::SignedSecretKey, packet::SecretSubkey};

    use super::*;
    use crate::keys::load_cert;

    macro_rules! fixture {
        ($($part:expr),+) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../testdata/gnupg/",
                $($part),+
            ))
            .as_slice()
        };
    }

    const PLAIN: &[u8] = fixture!("plain.txt");

    struct Vector {
        public: &'static [u8],
        secret: &'static [u8],
        encrypted: &'static [u8],
        signed_encrypted: &'static [u8],
        detached_sig: &'static [u8],
        clearsigned: &'static [u8],
        container: &'static [u8],
    }

    macro_rules! vector {
        ($dir:literal) => {
            Vector {
                public: fixture!($dir, "/public.asc"),
                secret: fixture!($dir, "/secret-TEST-ONLY.asc"),
                encrypted: fixture!($dir, "/encrypted.asc"),
                signed_encrypted: fixture!($dir, "/signed-encrypted.asc"),
                detached_sig: fixture!($dir, "/plain.txt.sig.asc"),
                clearsigned: fixture!($dir, "/clearsigned.asc"),
                container: fixture!($dir, "/container.txt"),
            }
        };
    }

    /// The subkey whose binding signature allows `flag` (like a card slot holds one subkey).
    fn subkey_with(tsk: &SignedSecretKey, encrypt: bool) -> &SecretSubkey {
        &tsk.secret_subkeys
            .iter()
            .find(|k| {
                k.signatures.iter().any(|s| {
                    let f = s.key_flags();
                    if encrypt {
                        f.encrypt_comms() || f.encrypt_storage()
                    } else {
                        f.sign()
                    }
                })
            })
            .expect("fixture has the subkey")
            .key
    }

    fn check(v: Vector, expected_container: &str) {
        assert_eq!(
            std::str::from_utf8(v.container).unwrap().trim(),
            expected_container,
            "fixture was generated with an unexpected container; regenerate or update the test"
        );
        let cert = load_cert(v.public).unwrap();
        let (tsk, _) = SignedSecretKey::from_reader_single(v.secret).unwrap();
        let dec = subkey_with(&tsk, true);
        let signer_fp = fp_hex(&subkey_with(&tsk, false).fingerprint());

        // Encrypted only.
        let prep = prepare_decryption(v.encrypted, dec).unwrap();
        let out = finish_decryption(prep, dec, std::slice::from_ref(&cert)).unwrap();
        assert_eq!(&out.plaintext[..], PLAIN);
        assert_eq!(out.signature, SignatureCheck::NotSigned);

        // Signed and encrypted (a typical reply from a GnuPG user).
        let prep = prepare_decryption(v.signed_encrypted, dec).unwrap();
        let out = finish_decryption(prep, dec, std::slice::from_ref(&cert)).unwrap();
        assert_eq!(&out.plaintext[..], PLAIN);
        assert_eq!(good(&out.signature), Some((0, signer_fp.clone())));

        // Readable text with a signature (gpg --clearsign).
        let checked = read_signed(v.clearsigned, std::slice::from_ref(&cert)).unwrap();
        assert!(checked.cleartext);
        assert_eq!(good(&checked.signature), Some((0, signer_fp.clone())));
        assert_eq!(
            String::from_utf8(checked.text).unwrap().trim_end(),
            std::str::from_utf8(PLAIN).unwrap().trim_end()
        );

        // Detached signature.
        let sig = parse_signature(v.detached_sig).unwrap();
        assert_eq!(verify_detached(&cert, &sig, PLAIN).unwrap(), signer_fp);
        assert!(verify_detached(&cert, &sig, b"tampered").is_err());
    }

    /// Regression test for the first manual run on a YubiKey: GnuPG 2.5 encrypted to a YubiKey key that
    /// advertises AEAD, producing OCB packet type 20, which rPGP rejects unless opted in.
    #[test]
    fn gnupg_cv25519_aead_ocb() {
        check(vector!("cv25519"), "aead-ocb");
    }

    #[test]
    fn gnupg_rsa_aead_ocb() {
        check(vector!("rsa"), "aead-ocb");
    }

    #[test]
    fn gnupg_cv25519_seipdv1() {
        check(vector!("cv25519-noaead"), "seipdv1");
    }
}
