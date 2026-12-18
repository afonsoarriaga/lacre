//! "Drop anything, get the right result": classify dropped or pasted input.
//!
//! Detection is read-only and needs no key: it never decrypts and never touches the YubiKey.
//! The UI maps each [`Detected`] variant to exactly one obvious action (docs/UX.md §3.2).

use pgp::{
    composed::{
        CleartextSignedMessage, Deserializable, DetachedSignature, Esk, Message, SignedPublicKey,
    },
    packet::{PublicKeyEncryptedSessionKey, Signature},
    types::KeyDetails,
};

use crate::keys::fp_hex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detected {
    /// An encrypted message (armored text or a binary `.gpg` file).
    Encrypted {
        /// Recipient key IDs (16 hex digits) or v6 fingerprints. All zeros = anonymous.
        recipients: Vec<String>,
        /// Also (or only) decryptable with a password.
        password: bool,
        armored: bool,
    },
    /// A signed message that isn't encrypted.
    Signed {
        /// Readable text with a signature (`BEGIN PGP SIGNED MESSAGE`), versus an opaque signed
        /// message (`gpg --sign`).
        cleartext: bool,
        /// Issuer fingerprints (hex) where the signature names them.
        issuers: Vec<String>,
    },
    /// A signature on its own; the signed file is needed to check it.
    DetachedSignature { issuers: Vec<String> },
    /// One or more public keys (a single key, or an export of many).
    PublicKeys { keys: Vec<KeySummary> },
    /// A private key. Lacre never imports these: keys live on the YubiKey.
    PrivateKey,
    /// Ordinary text: offer to encrypt it.
    PlainText,
    /// Looks like an OpenPGP block, but couldn't be read (truncated or changed).
    Damaged { kind: ArmorKind },
    /// Binary data that isn't OpenPGP (e.g. an ordinary file), or empty input.
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmorKind {
    Message,
    SignedMessage,
    Signature,
    PublicKey,
    PrivateKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySummary {
    /// Primary key fingerprint, uppercase hex.
    pub fingerprint: String,
    /// All user IDs as text, primary first.
    pub user_ids: Vec<String>,
    /// From the primary user ID, e.g. "Ana Silva".
    pub name: Option<String>,
    /// From the primary user ID, e.g. "ana@example.org".
    pub email: Option<String>,
}

/// Classify `input`. Never fails: anything unknown is [`Detected::Unrecognized`] or
/// [`Detected::PlainText`].
pub fn detect(input: &[u8]) -> Detected {
    if let Some(found) = crate::email::pgp(input) {
        return detect_email(found);
    }
    let first = input.iter().copied().find(|b| !b.is_ascii_whitespace());
    let Some(first) = first else {
        return Detected::Unrecognized;
    };

    // Binary OpenPGP packets always start with a byte that has the high bit set.
    if first & 0x80 != 0 {
        let d = detect_binary(input);
        if d != Detected::Unrecognized {
            return d;
        }
    }

    match std::str::from_utf8(input) {
        Ok(text) => match find_armor(text) {
            Some((kind, block)) => detect_armored(kind, block),
            None => Detected::PlainText,
        },
        Err(_) => Detected::Unrecognized,
    }
}

/// An email carrying OpenPGP is what it carries: an encrypted or a signed message. Encrypted
/// emails always open as text (an email), never as a file to save.
fn detect_email(found: crate::email::Pgp) -> Detected {
    use crate::email::Pgp;
    let damaged = Detected::Damaged {
        kind: ArmorKind::Message,
    };
    match found {
        Pgp::Encrypted(payload) => match detect(&payload) {
            Detected::Encrypted {
                recipients,
                password,
                ..
            } => Detected::Encrypted {
                recipients,
                password,
                armored: true,
            },
            _ => damaged,
        },
        Pgp::Signed { signature, .. } => {
            match DetachedSignature::from_reader_single(&signature[..]) {
                Ok((sig, _)) => Detected::Signed {
                    cleartext: true,
                    issuers: issuers(std::slice::from_ref(&sig.signature)),
                },
                Err(_) => Detected::Damaged {
                    kind: ArmorKind::SignedMessage,
                },
            }
        }
        Pgp::Inline(text) => match find_armor(&text) {
            Some((kind, block)) => detect_armored(kind, block),
            None => damaged,
        },
    }
}

/// Find the first OpenPGP armor block in `text`, ignoring anything around it (e.g. the rest of
/// an email that was copied along with the message).
pub(crate) fn find_armor(text: &str) -> Option<(ArmorKind, &str)> {
    const BEGIN: &str = "-----BEGIN PGP ";
    let start = text.match_indices(BEGIN).find_map(|(i, _)| {
        let at_line_start = i == 0 || text[..i].ends_with('\n');
        at_line_start.then_some(i)
    })?;
    let rest = &text[start + BEGIN.len()..];
    let (label, end_label) = [
        ("SIGNED MESSAGE-----", "-----END PGP SIGNATURE-----"),
        ("MESSAGE-----", "-----END PGP MESSAGE-----"),
        ("SIGNATURE-----", "-----END PGP SIGNATURE-----"),
        (
            "PUBLIC KEY BLOCK-----",
            "-----END PGP PUBLIC KEY BLOCK-----",
        ),
        (
            "PRIVATE KEY BLOCK-----",
            "-----END PGP PRIVATE KEY BLOCK-----",
        ),
    ]
    .into_iter()
    .find(|(l, _)| rest.starts_with(l))?;

    let kind = match label {
        "SIGNED MESSAGE-----" => ArmorKind::SignedMessage,
        "MESSAGE-----" => ArmorKind::Message,
        "SIGNATURE-----" => ArmorKind::Signature,
        "PUBLIC KEY BLOCK-----" => ArmorKind::PublicKey,
        _ => ArmorKind::PrivateKey,
    };

    // Include the END line if present; if it's missing, hand over the rest and let parsing fail.
    let block = match text[start..].find(end_label) {
        Some(e) => &text[start..start + e + end_label.len()],
        None => &text[start..],
    };
    Some((kind, block))
}

fn detect_armored(kind: ArmorKind, block: &str) -> Detected {
    let damaged = Detected::Damaged { kind };
    match kind {
        ArmorKind::PrivateKey => Detected::PrivateKey,
        ArmorKind::SignedMessage => match CleartextSignedMessage::from_string(block) {
            Ok((msg, _)) => Detected::Signed {
                cleartext: true,
                issuers: issuers(msg.signatures()),
            },
            Err(_) => damaged,
        },
        ArmorKind::Signature => match DetachedSignature::from_string(block) {
            Ok((sig, _)) => Detected::DetachedSignature {
                issuers: issuers(std::slice::from_ref(&sig.signature)),
            },
            Err(_) => damaged,
        },
        ArmorKind::PublicKey => match SignedPublicKey::from_string_many(block) {
            Ok((keys, _)) => public_keys(keys).unwrap_or(damaged),
            Err(_) => damaged,
        },
        ArmorKind::Message => match Message::from_string(block) {
            Ok((msg, _)) => classify_message(msg, true).unwrap_or(damaged),
            Err(_) => damaged,
        },
    }
}

fn detect_binary(input: &[u8]) -> Detected {
    match first_packet_tag(input) {
        // PKESK, SKESK, one-pass signature, compressed data, literal data
        Some(1 | 3 | 4 | 8 | 11) => Message::from_bytes(input)
            .ok()
            .and_then(|m| classify_message(m, false))
            .unwrap_or(Detected::Unrecognized),
        // Signature first: a detached signature (old-style inline-signed messages are rare)
        // A signature version rPGP doesn't know is junk: a PNG file (0x89 'P') reads as one.
        Some(2) => match DetachedSignature::from_bytes(input) {
            Ok(sig) if sig.signature.config().is_some() => Detected::DetachedSignature {
                issuers: issuers(std::slice::from_ref(&sig.signature)),
            },
            _ => Detected::Unrecognized,
        },
        // Secret key
        Some(5) => Detected::PrivateKey,
        // Public key (possibly many)
        Some(6) => match SignedPublicKey::from_bytes_many(input) {
            Ok(keys) => public_keys(keys).unwrap_or(Detected::Unrecognized),
            Err(_) => Detected::Unrecognized,
        },
        _ => Detected::Unrecognized,
    }
}

/// Packet tag of the first OpenPGP packet header (RFC 9580 §4), or `None` if the first byte
/// isn't a packet header.
fn first_packet_tag(input: &[u8]) -> Option<u8> {
    let b = *input.first()?;
    if b & 0x80 == 0 {
        return None;
    }
    Some(if b & 0x40 != 0 {
        b & 0x3f // new format
    } else {
        (b >> 2) & 0x0f // legacy format
    })
}

fn classify_message(msg: Message<'_>, armored: bool) -> Option<Detected> {
    let mut msg = msg;
    // Unwrap compression to see whether the content is signed (gpg --sign compresses first).
    for _ in 0..4 {
        match msg {
            Message::Encrypted { ref esk, .. } => {
                let mut recipients = Vec::new();
                let mut password = false;
                for e in esk {
                    match e {
                        Esk::PublicKeyEncryptedSessionKey(p) => recipients.push(recipient_id(p)),
                        Esk::SymKeyEncryptedSessionKey(_) => password = true,
                    }
                }
                return Some(Detected::Encrypted {
                    recipients,
                    password,
                    armored,
                });
            }
            Message::Signed { .. } => {
                return Some(Detected::Signed {
                    cleartext: false,
                    issuers: vec![],
                });
            }
            Message::Compressed { .. } => msg = msg.decompress().ok()?,
            Message::Literal { .. } => return None,
        }
    }
    None
}

fn recipient_id(p: &PublicKeyEncryptedSessionKey) -> String {
    match p {
        PublicKeyEncryptedSessionKey::V6 {
            fingerprint: Some(fp),
            ..
        } => fp_hex(fp),
        _ => p
            .id()
            .map(|id| hex::encode_upper(id.as_ref()))
            .unwrap_or_default(),
    }
}

fn issuers(sigs: &[Signature]) -> Vec<String> {
    let mut v: Vec<String> = sigs
        .iter()
        .flat_map(|s| s.issuer_fingerprint().into_iter().map(fp_hex))
        .collect();
    v.dedup();
    v
}

/// The first armored block in `input`, if it is text and has one.
pub(crate) fn armor_block(input: &[u8]) -> Option<(ArmorKind, &str)> {
    find_armor(std::str::from_utf8(input).ok()?)
}

/// Every public key in `input`: an armored block (possibly with text around it) or binary.
/// Keys that fail to parse are skipped.
pub fn parse_public_keys(input: &[u8]) -> Vec<SignedPublicKey> {
    if let Ok(mut text) = std::str::from_utf8(input)
        && let Some((ArmorKind::PublicKey, _)) = find_armor(text)
    {
        // Every public key block (exports may hold several, one after the other).
        let mut keys = Vec::new();
        while let Some((kind, block)) = find_armor(text) {
            if kind == ArmorKind::PublicKey
                && let Ok((parsed, _)) = SignedPublicKey::from_string_many(block)
            {
                keys.extend(parsed.filter_map(Result::ok));
            }
            let end = block.as_ptr() as usize - text.as_ptr() as usize + block.len();
            text = &text[end..];
        }
        return keys;
    }
    match SignedPublicKey::from_bytes_many(input) {
        Ok(keys) => keys.filter_map(Result::ok).collect(),
        Err(_) => Vec::new(),
    }
}

fn public_keys(
    keys: Box<dyn Iterator<Item = pgp::errors::Result<SignedPublicKey>> + '_>,
) -> Option<Detected> {
    let keys: Vec<KeySummary> = keys.filter_map(Result::ok).map(|k| summarize(&k)).collect();
    (!keys.is_empty()).then_some(Detected::PublicKeys { keys })
}

pub fn summarize(key: &SignedPublicKey) -> KeySummary {
    // Only addresses still in use (a retired one's newest signature is a revocation).
    let mut users: Vec<_> = crate::keys::active_users(key).collect();
    // Primary user ID first, otherwise keep the key's order.
    users.sort_by_key(|u| !u.is_primary());
    let user_ids: Vec<String> = users
        .iter()
        .map(|u| plain_line(&String::from_utf8_lossy(u.id.id())))
        .collect();
    let (name, email) = user_ids
        .first()
        .map(|u| split_user_id(u))
        .unwrap_or((None, None));
    KeySummary {
        fingerprint: fp_hex(&key.primary_key.fingerprint()),
        user_ids,
        name,
        email,
    }
}

/// Text from other people (names, email subjects, file names) as one plain line (D17): no
/// bidirectional-text controls, which can reorder what is shown (e.g. disguise a file's
/// extension), no invisible characters (zero-width spaces, soft hyphens, fillers, tags; the
/// joiners emoji and some scripts need stay), and control characters and line or paragraph separators become spaces.
pub fn plain_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            // Bidirectional controls, and characters that show as nothing or as blank space
            // (zero-width, joiners, soft hyphen, fillers, invisible operators, tags).
            '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}' => {}
            c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            }
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// Split "Ana Silva <ana@example.org>" into name and email. Tolerates "ana@example.org" and
/// "<ana@example.org>" and names with comments ("Ana (work) <…>").
pub fn split_user_id(uid: &str) -> (Option<String>, Option<String>) {
    let uid = uid.trim();
    if let (Some(lt), Some(gt)) = (uid.rfind('<'), uid.rfind('>'))
        && lt < gt
    {
        let email = uid[lt + 1..gt].trim();
        let name = uid[..lt].trim();
        return (
            (!name.is_empty()).then(|| name.to_string()),
            (!email.is_empty()).then(|| email.to_string()),
        );
    }
    if uid.contains('@') && !uid.contains(' ') {
        return (None, Some(uid.to_string()));
    }
    ((!uid.is_empty()).then(|| uid.to_string()), None)
}

#[cfg(test)]
mod tests {
    use pgp::{
        composed::{ArmorOptions, MessageBuilder, SignedSecretKey},
        crypto::hash::HashAlgorithm,
        ser::Serialize,
        types::Password,
    };
    use rand::thread_rng;

    use super::*;

    macro_rules! fixture {
        ($($part:expr),+) => {
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/gnupg/", $($part),+))
                .as_slice()
        };
    }

    fn fpr(dir: &str) -> String {
        let s = match dir {
            "cv25519" => fixture!("cv25519/fingerprint.txt"),
            _ => fixture!("rsa/fingerprint.txt"),
        };
        std::str::from_utf8(s).unwrap().trim().to_string()
    }

    fn cv_cert() -> SignedPublicKey {
        SignedPublicKey::from_reader_single(fixture!("cv25519/public.asc"))
            .unwrap()
            .0
    }

    #[test]
    fn gnupg_encrypted_message() {
        let cert = cv_cert();
        let enc_key_id = hex::encode_upper(cert.public_subkeys[1].key.legacy_key_id().as_ref());
        for input in [
            fixture!("cv25519/encrypted.asc"),
            fixture!("cv25519/signed-encrypted.asc"),
        ] {
            match detect(input) {
                Detected::Encrypted {
                    recipients,
                    password,
                    armored,
                } => {
                    assert!(recipients.contains(&enc_key_id), "{recipients:?}");
                    assert!(!password);
                    assert!(armored);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn message_inside_a_copied_email() {
        let msg = std::str::from_utf8(fixture!("cv25519/encrypted.asc")).unwrap();
        let email = format!("Hi!\n\nHere it is:\n\n{msg}\nCheers,\nAna\n");
        assert!(matches!(
            detect(email.as_bytes()),
            Detected::Encrypted { .. }
        ));
    }

    #[test]
    fn cleartext_signed_and_detached_signature() {
        let signer_fp = {
            let cert = cv_cert();
            fp_hex(&cert.public_subkeys[0].key.fingerprint())
        };
        assert_eq!(
            detect(fixture!("cv25519/clearsigned.asc")),
            Detected::Signed {
                cleartext: true,
                issuers: vec![signer_fp.clone()]
            }
        );
        assert_eq!(
            detect(fixture!("cv25519/plain.txt.sig.asc")),
            Detected::DetachedSignature {
                issuers: vec![signer_fp]
            }
        );
    }

    #[test]
    fn public_key_and_private_key() {
        match detect(fixture!("cv25519/public.asc")) {
            Detected::PublicKeys { keys } => {
                assert_eq!(keys.len(), 1);
                assert_eq!(keys[0].fingerprint, fpr("cv25519"));
                assert_eq!(keys[0].name.as_deref(), Some("Lacre Test cv25519"));
                assert_eq!(keys[0].email.as_deref(), Some("cv25519@test.invalid"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            detect(fixture!("rsa/secret-TEST-ONLY.asc")),
            Detected::PrivateKey
        );
    }

    #[test]
    fn binary_forms() {
        // Two public keys, binary, concatenated (like `gpg --export` of several keys).
        let mut both = cv_cert().to_bytes().unwrap();
        both.extend(
            SignedPublicKey::from_reader_single(fixture!("rsa/public.asc"))
                .unwrap()
                .0
                .to_bytes()
                .unwrap(),
        );
        match detect(&both) {
            Detected::PublicKeys { keys } => {
                assert_eq!(keys.len(), 2);
                assert_eq!(keys[1].fingerprint, fpr("rsa"));
            }
            other => panic!("{other:?}"),
        }

        // Binary encrypted file (.gpg).
        let cert = cv_cert();
        let mut b = MessageBuilder::from_bytes("", b"file".to_vec()).seipd_v1(
            thread_rng(),
            pgp::crypto::sym::SymmetricKeyAlgorithm::AES256,
        );
        b.encrypt_to_key(thread_rng(), &cert.public_subkeys[1].key)
            .unwrap();
        let bin = b.to_vec(thread_rng()).unwrap();
        assert!(matches!(
            detect(&bin),
            Detected::Encrypted { armored: false, .. }
        ));

        // Binary detached signature (.sig).
        let sig = DetachedSignature::from_string(
            std::str::from_utf8(fixture!("rsa/plain.txt.sig.asc")).unwrap(),
        )
        .unwrap()
        .0;
        assert!(matches!(
            detect(&sig.to_bytes().unwrap()),
            Detected::DetachedSignature { .. }
        ));
    }

    #[test]
    fn opaque_signed_message() {
        let (tsk, _) =
            SignedSecretKey::from_reader_single(fixture!("cv25519/secret-TEST-ONLY.asc")).unwrap();
        let mut b = MessageBuilder::from_bytes("", b"signed".to_vec());
        b.sign(
            &tsk.secret_subkeys[0].key,
            Password::empty(),
            HashAlgorithm::Sha256,
        );
        let armored = b
            .to_armored_string(thread_rng(), ArmorOptions::default())
            .unwrap();
        assert!(matches!(
            detect(armored.as_bytes()),
            Detected::Signed {
                cleartext: false,
                ..
            }
        ));
    }

    #[test]
    fn text_damage_and_junk() {
        assert_eq!(detect(b"Hello Ana, see you tomorrow."), Detected::PlainText);
        assert_eq!(detect(b"   \n\t "), Detected::Unrecognized);
        assert_eq!(detect(b""), Detected::Unrecognized);
        assert_eq!(
            detect(
                b"-----BEGIN PGP MESSAGE-----\n\nnot base64 at all\n-----END PGP MESSAGE-----\n"
            ),
            Detected::Damaged {
                kind: ArmorKind::Message
            }
        );
        // Truncated: the second half of the message is missing.
        let msg = fixture!("cv25519/encrypted.asc");
        assert!(matches!(
            detect(&msg[..msg.len() / 2]),
            Detected::Damaged { .. }
        ));
        // PNG: binary, not OpenPGP. Its first bytes read as a signature packet of an unknown
        // version, 0x504e bytes long, so the file must be at least that long.
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.resize(30_000, 0);
        assert_eq!(detect(&png), Detected::Unrecognized);
        assert_eq!(detect(&png[..10]), Detected::Unrecognized);
        // JPEG header has the high bit set too.
        assert_eq!(
            detect(&[0xff, 0xd8, 0xff, 0xe0, 0, 0x10]),
            Detected::Unrecognized
        );
    }

    #[test]
    fn user_id_parsing() {
        assert_eq!(
            split_user_id("Ana Silva <ana@example.org>"),
            (Some("Ana Silva".into()), Some("ana@example.org".into()))
        );
        assert_eq!(
            split_user_id("ana@example.org"),
            (None, Some("ana@example.org".into()))
        );
        assert_eq!(
            split_user_id("<ana@example.org>"),
            (None, Some("ana@example.org".into()))
        );
        assert_eq!(split_user_id("Ana Silva"), (Some("Ana Silva".into()), None));
    }

    #[test]
    fn text_from_strangers_is_one_plain_line() {
        // "invoice\u{202E}fdp.exe" shows as "invoiceexe.pdf".
        assert_eq!(plain_line("invoice\u{202E}fdp.exe"), "invoicefdp.exe");
        assert_eq!(
            plain_line("Ana\nSilva\r\n\t<a@b.org>"),
            "Ana Silva <a@b.org>"
        );
        assert_eq!(plain_line("\u{2067}Mallory\u{2069}\u{200B}"), "Mallory");
        // Ordinary right-to-left names and emoji stay as they are.
        assert_eq!(plain_line("שלום עולם"), "שלום עולם");
        assert_eq!(plain_line("Ana 👩\u{200D}💻"), "Ana 👩\u{200D}💻");
    }
}
