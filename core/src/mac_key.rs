//! A key kept on this Mac (DECISIONS D10), for people without a YubiKey.
//!
//! The whole key comes from 32 random bytes, the *recovery secret*, written down as a 24-word
//! BIP39 recovery phrase. The app keeps the secret locked by the Mac's Secure Enclave (Swift
//! side) and hands it here only for one operation at a time.
//!
//! - Bytes 0–27 are random; bytes 28–31 are the key's creation time (Unix seconds, big-endian),
//!   so the phrase alone gives back the same key, with the same fingerprint.
//! - The main key (Ed25519, certifies and signs) and the encryption subkey (Curve25519) are
//!   HKDF-SHA256 outputs of the whole secret, with the salt [`SALT`] and one label each. The
//!   Curve25519 key is clamped as in RFC 7748. Both are OpenPGP v4 keys, the shape of the keys
//!   Lacre puts on a YubiKey ([`NewKey`]), so the key can move onto a YubiKey later.
//!
//! Changing anything here changes everyone's keys: `fixed_secret_gives_fixed_fingerprints`
//! guards it.

use anyhow::Context;
use hkdf::Hkdf;
use pgp::{
    composed::SignedPublicKey,
    crypto::{
        ecdh, ed25519, eddsa_legacy, hash::HashAlgorithm, public_key::PublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    packet::{PubKeyInner, PublicKey, PublicSubkey, SecretKey, SecretSubkey},
    types::{
        EcdhKdfType, EcdhPublicParams, KeyDetails, KeyVersion, PlainSecretParams, PublicParams,
        SecretParams, Timestamp,
    },
};
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    card::ops::{self, KeyEdit, OpError},
    keys,
    message::Decrypted,
    new_key::NewKey,
};

/// HKDF salt: names the scheme, so the same phrase can never give these keys by accident in
/// another app.
const SALT: &[u8] = b"Lacre key on this Mac, v1";
const MAIN_KEY: &[u8] = b"Ed25519 main key";
const ENCRYPTION_KEY: &[u8] = b"Curve25519 encryption key";

/// Words in a recovery phrase (256 bits).
pub const PHRASE_WORDS: usize = 24;

/// The recovery secret. Zeroized when dropped; never printed.
pub struct Recovery {
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Recovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Recovery { .. }")
    }
}

/// Why a recovery phrase can't be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PhraseError {
    #[error("a recovery phrase has 24 words, not {count}")]
    WordCount { count: usize },
    /// `position` counts from 1.
    #[error("word {position} isn't a recovery phrase word")]
    UnknownWord { position: usize, word: String },
    /// Every word is real, but they don't fit together: a word is wrong or out of place.
    #[error("the words don't fit together")]
    Mistyped,
}

impl Recovery {
    /// A new secret, created now.
    pub fn generate() -> Recovery {
        Self::generate_at(keys::now())
    }

    fn generate_at(created: u32) -> Recovery {
        let mut secret = Zeroizing::new([0u8; 32]);
        // Straight from the operating system (getrandom), not a user-space generator.
        rand::rngs::OsRng.fill_bytes(&mut secret[..28]);
        secret[28..].copy_from_slice(&created.to_be_bytes());
        Recovery { secret }
    }

    /// The secret as the app stored it (32 bytes).
    pub fn from_secret(bytes: &[u8]) -> Option<Recovery> {
        let mut secret = Zeroizing::new([0u8; 32]);
        if bytes.len() != secret.len() {
            return None;
        }
        secret.copy_from_slice(bytes);
        Some(Recovery { secret })
    }

    /// The secret, for the app to lock with the Secure Enclave.
    pub fn secret(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.secret.to_vec())
    }

    /// Read a recovery phrase as people type or paste it: any case, numbered or not, separated
    /// by spaces, new lines, commas or dots.
    pub fn from_phrase(phrase: &str) -> Result<Recovery, PhraseError> {
        let lower = Zeroizing::new(phrase.to_lowercase());
        let words: Vec<&str> = lower
            .split(|c: char| !c.is_alphabetic())
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() != PHRASE_WORDS {
            return Err(PhraseError::WordCount { count: words.len() });
        }
        let wordlist = bip39::Language::English.word_list();
        if let Some((i, word)) = words
            .iter()
            .enumerate()
            .find(|(_, w)| wordlist.binary_search(w).is_err())
        {
            return Err(PhraseError::UnknownWord {
                position: i + 1,
                word: (*word).to_string(),
            });
        }
        let joined = Zeroizing::new(words.join(" "));
        let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &joined)
            .map_err(|_| PhraseError::Mistyped)?;
        let (entropy, len) = mnemonic.to_entropy_array();
        let entropy = Zeroizing::new(entropy);
        Self::from_secret(&entropy[..len]).ok_or(PhraseError::Mistyped)
    }

    /// The 24-word recovery phrase.
    pub fn phrase(&self) -> Zeroizing<String> {
        let mnemonic = bip39::Mnemonic::from_entropy_in(bip39::Language::English, &self.secret[..])
            .expect("32 bytes is a valid BIP39 entropy length");
        let words: Vec<&str> = mnemonic.words().collect();
        Zeroizing::new(words.join(" "))
    }

    /// When the key was created (Unix seconds).
    pub fn created(&self) -> u32 {
        u32::from_be_bytes(self.secret[28..].try_into().expect("4 bytes"))
    }

    fn derive(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(SALT), &self.secret[..])
            .expand(label, &mut out[..])
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        out
    }

    /// The main key and the encryption subkey, as secret key packets.
    fn secret_keys(&self) -> anyhow::Result<(SecretKey, SecretSubkey)> {
        let created = Timestamp::from_secs(self.created());

        let main =
            ed25519::SecretKey::try_from_bytes(*self.derive(MAIN_KEY), ed25519::Mode::EdDSALegacy)
                .context("Couldn't make the main key")?;
        let main_public = PublicParams::EdDSALegacy((&main).into());
        let main_public = PublicKey::from_inner(PubKeyInner::new(
            KeyVersion::V4,
            PublicKeyAlgorithm::EdDSALegacy,
            created,
            None,
            main_public,
        )?)?;
        let primary = SecretKey::new(
            main_public,
            SecretParams::Plain(PlainSecretParams::EdDSALegacy(
                eddsa_legacy::SecretKey::Ed25519(main),
            )),
        )?;

        // RFC 7748 clamping; rPGP takes the scalar in OpenPGP's reversed byte order.
        let mut scalar = self.derive(ENCRYPTION_KEY);
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
        let reversed: Zeroizing<Vec<u8>> = Zeroizing::new(scalar.iter().rev().copied().collect());
        let encryption = ecdh::SecretKey::Curve25519Legacy(
            ecdh::Curve25519Legacy::try_from_bytes_rev(&reversed)
                .context("Couldn't make the encryption key")?,
        );
        // Fixed KDF parameters (those GnuPG uses for Curve25519): part of the fingerprint.
        let EcdhPublicParams::Curve25519Legacy { p, .. } = EcdhPublicParams::try_from(&encryption)?
        else {
            anyhow::bail!("Couldn't make the encryption key");
        };
        let encryption_public = PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy {
            p,
            hash: HashAlgorithm::Sha256,
            alg_sym: SymmetricKeyAlgorithm::AES128,
            ecdh_kdf_type: EcdhKdfType::Native,
        });
        let encryption_public = PublicSubkey::from_inner(PubKeyInner::new(
            KeyVersion::V4,
            PublicKeyAlgorithm::ECDH,
            created,
            None,
            encryption_public,
        )?)?;
        let subkey = SecretSubkey::new(
            encryption_public,
            SecretParams::Plain(PlainSecretParams::ECDH(encryption)),
        )?;
        Ok((primary, subkey))
    }

    /// Fingerprints (hex) of the main key and the encryption subkey.
    pub fn fingerprints(&self) -> anyhow::Result<[String; 2]> {
        let (primary, subkey) = self.secret_keys()?;
        Ok([
            keys::fp_hex(&primary.fingerprint()),
            keys::fp_hex(&subkey.fingerprint()),
        ])
    }

    /// The key with a new public key for `user_id` ("Name <email>"), valid until `expires_at`
    /// (Unix seconds): at setup, or when restoring and the public key can't be found.
    pub fn new_key(&self, user_id: &str, expires_at: u32) -> anyhow::Result<NewKey> {
        if crate::detect::split_user_id(user_id.trim()).1.is_none() {
            anyhow::bail!("That isn't an email address");
        }
        let (primary, subkey) = self.secret_keys()?;
        NewKey::sign(primary, subkey, user_id.trim(), expires_at)
    }

    /// The key with the user's current public key (renewed, emails added since): for each
    /// operation, and to move it onto a YubiKey.
    pub fn with_public_key(&self, own: &SignedPublicKey) -> Result<NewKey, OpError> {
        let (primary, subkey) = self
            .secret_keys()
            .map_err(|e| OpError::Card(e.to_string()))?;
        NewKey::from_parts(primary, subkey, own.clone()).map_err(|_| OpError::KeyMismatch)
    }

    /// Decrypt `input` and check its signature against `signers`.
    pub fn decrypt(
        &self,
        input: &[u8],
        own: &SignedPublicKey,
        signers: &[SignedPublicKey],
    ) -> Result<Decrypted, OpError> {
        let key = self.with_public_key(own)?;
        let public =
            keys::component_by_fingerprint(own, key.decryption_key().fingerprint().as_bytes())
                .ok_or(OpError::KeyMismatch)?;
        ops::decrypt_with(&public, key.decryption_key(), input, signers)
    }

    /// Decrypt `input`, then each of `attachments` encrypted to you (`ops::decrypt_email`).
    pub fn decrypt_email(
        &self,
        input: &[u8],
        attachments: &[Vec<u8>],
        own: &SignedPublicKey,
        signers: &[SignedPublicKey],
    ) -> Result<(Decrypted, Vec<Option<Decrypted>>), OpError> {
        let key = self.with_public_key(own)?;
        let public =
            keys::component_by_fingerprint(own, key.decryption_key().fingerprint().as_bytes())
                .ok_or(OpError::KeyMismatch)?;
        ops::decrypt_email_with(&public, key.decryption_key(), input, attachments, signers)
    }

    /// Compose (UX §4): with `encrypt`, to `recipients` and the user, signed; without, signed
    /// as readable text.
    pub fn write(
        &self,
        text: &str,
        own: &SignedPublicKey,
        recipients: &[SignedPublicKey],
        encrypt: bool,
    ) -> Result<String, OpError> {
        let key = self.with_public_key(own)?;
        let text = crate::message::with_final_newline(text);
        ops::write_with(key.signing_key(), &text, own, recipients, encrypt)
    }

    /// A file: with `encrypt`, a signed `.gpg` for `recipients` and the user; without, a `.sig`.
    pub fn sign_file(
        &self,
        data: &[u8],
        file_name: &str,
        own: &SignedPublicKey,
        recipients: &[SignedPublicKey],
        encrypt: bool,
    ) -> Result<Vec<u8>, OpError> {
        let key = self.with_public_key(own)?;
        ops::sign_file_with(key.signing_key(), data, file_name, own, recipients, encrypt)
    }

    /// An email from Apple Mail: see `ops::sign_email`.
    pub fn sign_email(
        &self,
        email: &[u8],
        own: &SignedPublicKey,
        recipients: Option<&[SignedPublicKey]>,
    ) -> Result<Vec<u8>, OpError> {
        let key = self.with_public_key(own)?;
        ops::sign_email_with(key.signing_key(), email, own, recipients)
    }

    /// An archive (several files, or a message with files): see `ops::sign_archive`.
    pub fn sign_archive(
        &self,
        archive: &[u8],
        own: &SignedPublicKey,
        recipients: &[SignedPublicKey],
        encrypt: bool,
    ) -> Result<Vec<u8>, OpError> {
        let key = self.with_public_key(own)?;
        ops::archive_with(key.signing_key(), archive, own, recipients, encrypt)
    }

    /// Renew, add or retire an email. Returns the updated public key.
    pub fn edit(&self, own: &SignedPublicKey, edit: &KeyEdit) -> Result<SignedPublicKey, OpError> {
        let key = self.with_public_key(own)?;
        ops::edit_with(key.signing_key(), own, edit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{self, SignatureCheck};

    const IN_TWO_YEARS: u32 = 2 * 365 * 86_400;
    const ANA: &str = "Ana Silva <ana@example.org>";

    fn own(recovery: &Recovery) -> SignedPublicKey {
        recovery
            .new_key(ANA, keys::now() + IN_TWO_YEARS)
            .unwrap()
            .public_key()
            .clone()
    }

    /// The scheme is fixed forever: a phrase written down today must give the same key in
    /// every later version of Lacre.
    #[test]
    fn fixed_secret_gives_fixed_fingerprints() {
        let mut secret = [0u8; 32];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = i as u8;
        }
        let r = Recovery::from_secret(&secret).unwrap();
        assert_eq!(r.created(), 0x1C1D1E1F);
        assert_eq!(
            r.phrase().as_str(),
            "abandon amount liar amount expire adjust cage candy arch gather drum bullet \
             absurd math era live bid rhythm alien crouch range attend journey unaware"
        );
        assert_eq!(
            r.fingerprints().unwrap(),
            [
                "FF52568F88C311A1711F5B5F45338D25894F7B8C".to_string(),
                "1826ACDE41B89A8C1C57D0672C59ACA7E0BA5F4B".to_string()
            ]
        );
    }

    #[test]
    fn the_phrase_gives_the_same_key_back() {
        let r = Recovery::generate();
        let again = Recovery::from_phrase(&r.phrase()).unwrap();
        assert_eq!(again.fingerprints().unwrap(), r.fingerprints().unwrap());
        assert_eq!(again.created(), r.created());
        // As people type it: capitals, numbers, new lines.
        let typed: String = r
            .phrase()
            .split(' ')
            .enumerate()
            .map(|(i, w)| format!("{}. {}\n", i + 1, w.to_uppercase()))
            .collect();
        let typed = Recovery::from_phrase(&typed).unwrap();
        assert_eq!(typed.fingerprints().unwrap(), r.fingerprints().unwrap());
        // A fresh secret each time.
        assert_ne!(
            Recovery::generate().fingerprints().unwrap(),
            r.fingerprints().unwrap()
        );
    }

    #[test]
    fn wrong_phrases_say_what_is_wrong() {
        let r = Recovery::generate();
        let phrase = r.phrase();
        let words: Vec<&str> = phrase.split(' ').collect();
        assert_eq!(
            Recovery::from_phrase(&words[..12].join(" ")).unwrap_err(),
            PhraseError::WordCount { count: 12 }
        );
        let mut typo = words.clone();
        typo[4] = "lacre";
        assert_eq!(
            Recovery::from_phrase(&typo.join(" ")).unwrap_err(),
            PhraseError::UnknownWord {
                position: 5,
                word: "lacre".into()
            }
        );
        // Two words swapped: all real words, but the checksum catches it (almost always).
        let mut swapped = words.clone();
        let (a, b) = (0..23)
            .map(|i| (i, i + 1))
            .find(|&(i, j)| words[i] != words[j])
            .unwrap();
        swapped.swap(a, b);
        let swapped = Recovery::from_phrase(&swapped.join(" "));
        assert!(
            swapped.is_err()
                || swapped.unwrap().fingerprints().unwrap() != r.fingerprints().unwrap()
        );
    }

    #[test]
    fn key_has_the_yubikey_shape_and_the_secret_time() {
        let r = Recovery::generate_at(1_700_000_000);
        let cert = own(&r);
        assert_eq!(
            keys::roles(&cert),
            (
                Some("EdDSA (Ed25519)".into()),
                Some("ECDH (Curve25519)".into())
            )
        );
        assert_eq!(cert.primary_key.created_at().as_secs(), 1_700_000_000);
        assert_eq!(
            keys::fp_hex(&cert.primary_key.fingerprint()),
            r.fingerprints().unwrap()[0]
        );
        // The same key from setup and from the stored public key.
        assert!(r.with_public_key(&cert).is_ok());
        assert!(matches!(
            Recovery::generate().with_public_key(&cert),
            Err(OpError::KeyMismatch)
        ));
    }

    #[test]
    fn decrypts_and_signs_like_a_yubikey() {
        let r = Recovery::generate();
        let cert = own(&r);
        // Someone writes to you.
        let encrypted = message::encrypt(&cert, b"hello from Lacre", None).unwrap();
        let opened = r.decrypt(encrypted.as_bytes(), &cert, &[]).unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"hello from Lacre");

        // You write, signed and encrypted to yourself: it opens and checks against your key.
        let written = r.write("hi", &cert, &[], true).unwrap();
        let opened = r
            .decrypt(written.as_bytes(), &cert, std::slice::from_ref(&cert))
            .unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"hi\n");
        assert!(matches!(opened.signature, SignatureCheck::Good { .. }));

        // A detached signature on a file.
        let sig = r
            .sign_file(b"report", "report.pdf", &cert, &[], false)
            .unwrap();
        assert!(matches!(
            message::check_file_signature(b"report", &sig, std::slice::from_ref(&cert)),
            SignatureCheck::Good { .. }
        ));

        // Another phrase can't open it.
        assert!(matches!(
            Recovery::generate().decrypt(encrypted.as_bytes(), &cert, &[]),
            Err(OpError::KeyMismatch)
        ));
    }

    /// An inline-PGP email whose file was encrypted on its own (as Mailvelope sends files):
    /// one unlock decrypts both; a file that wasn't encrypted stays as it came.
    #[test]
    fn decrypts_an_inline_emails_files_too() {
        fn base64(data: &[u8]) -> String {
            const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let n = chunk
                    .iter()
                    .enumerate()
                    .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
                for i in 0..4 {
                    out.push(if i <= chunk.len() {
                        A[(n >> (18 - 6 * i)) as usize & 63] as char
                    } else {
                        '='
                    });
                }
            }
            out
        }
        let r = Recovery::generate();
        let cert = own(&r);
        let text = message::encrypt(&cert, b"see the file", None).unwrap();
        let file = message::encrypt_file(b"secret notes\n", "notes.txt", &[&cert], None).unwrap();
        let email = format!(
            "From: Ana <ana@example.org>\r\nSubject: Files\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\n\
             Content-Type: text/plain\r\n\r\n{text}\r\n--b\r\n\
             Content-Type: application/pgp-encrypted; name=\"notes.txt.pgp\"\r\n\
             Content-Disposition: attachment; filename=\"notes.txt.pgp\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b\r\n\
             Content-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"plain.bin\"\r\n\r\nAAAA\r\n--b--\r\n",
            base64(&file)
        );
        let files: Vec<Vec<u8>> = crate::email::inline_attachments(email.as_bytes())
            .into_iter()
            .map(|a| a.data.to_vec())
            .collect();
        assert_eq!(files.len(), 2);
        let message = crate::email::message_to_decrypt(email.as_bytes());
        let (main, decrypted) = r.decrypt_email(&message, &files, &cert, &[]).unwrap();
        assert_eq!(main.plaintext.as_slice(), b"see the file");
        let notes = decrypted[0].as_ref().unwrap();
        assert_eq!(notes.plaintext.as_slice(), b"secret notes\n");
        assert!(decrypted[1].is_none());
    }

    /// An email as Apple Mail sends it (LF line endings, as Mail may hand them over), signed,
    /// encrypted, or both, then read back the way a recipient's Lacre reads it.
    #[test]
    fn emails_from_mail_are_signed_and_encrypted() {
        use crate::email;
        let r = Recovery::generate();
        let cert = own(&r);
        let sent = "From: Ana Silva <ana@example.org>\nTo: Rui <rui@example.org>\nSubject: Lunch\n\
                    Date: Sun, 29 Nov 2026 12:00:00 +0100\nMIME-Version: 1.0\n\
                    Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\n\
                    Ol=C3=A1 Rui, lunch at one?\n";
        let me = std::slice::from_ref(&cert);

        // Signed only: a multipart/signed whose signature checks, subject still readable.
        let signed = r.sign_email(sent.as_bytes(), &cert, None).unwrap();
        let text = String::from_utf8(signed.clone()).unwrap();
        assert!(text.contains("Subject: Lunch\r\n"));
        assert!(text.contains("Content-Type: multipart/signed; micalg=pgp-sha"));
        let (shown, checked) = email::check_signed(&signed, me).unwrap().unwrap();
        assert!(matches!(checked.signature, SignatureCheck::Good { .. }));
        assert_eq!(shown.text.trim_end(), "Olá Rui, lunch at one?");
        assert_eq!(shown.subject.as_deref(), Some("Lunch"));

        // Signed and encrypted: decrypts to the email, signed inside.
        let both = r.sign_email(sent.as_bytes(), &cert, Some(&[])).unwrap();
        assert!(String::from_utf8_lossy(&both).contains("multipart/encrypted"));
        let message = email::message_to_decrypt(&both);
        let (out, _) = r.decrypt_email(&message, &[], &cert, me).unwrap();
        assert!(matches!(out.signature, SignatureCheck::Good { .. }));
        let shown = email::decrypted(&both, &out.plaintext).unwrap();
        assert_eq!(shown.text.trim_end(), "Olá Rui, lunch at one?");

        // Encrypted only (no key needed): not signed.
        let plain = crate::outgoing::encrypted(sent.as_bytes(), &[&cert], None).unwrap();
        let message = email::message_to_decrypt(&plain);
        let (out, _) = r.decrypt_email(&message, &[], &cert, me).unwrap();
        assert!(matches!(out.signature, SignatureCheck::NotSigned));
        assert_eq!(
            email::decrypted(&plain, &out.plaintext)
                .unwrap()
                .text
                .trim_end(),
            "Olá Rui, lunch at one?"
        );
    }

    #[test]
    fn renews_and_keeps_working() {
        let r = Recovery::generate();
        let cert = own(&r);
        let later = keys::now() + 3 * IN_TWO_YEARS;
        let renewed = r.edit(&cert, &KeyEdit::Renew(later)).unwrap();
        assert_eq!(
            renewed.primary_key.fingerprint(),
            cert.primary_key.fingerprint()
        );
        let encrypted = message::encrypt(&renewed, b"still you", None).unwrap();
        assert!(r.decrypt(encrypted.as_bytes(), &renewed, &[]).is_ok());
        let added = r
            .edit(
                &renewed,
                &KeyEdit::AddUserId("Ana Silva <ana@example.net>".into()),
            )
            .unwrap();
        assert!(r.with_public_key(&added).is_ok());
    }

    /// My Key says so once your key has expired: older messages still open, and Renew works.
    #[test]
    fn an_expired_key_still_decrypts_and_renews() {
        let r = Recovery::generate();
        let cert = own(&r);
        let encrypted = message::encrypt(&cert, b"from before", None).unwrap();
        let short = r.edit(&cert, &KeyEdit::Renew(keys::now() + 1)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let expires = keys::validity(&short).encryption_expires;
        assert!(expires.is_some_and(|e| e < keys::now()), "expired");
        assert!(message::encrypt(&short, b"too late", None).is_err());
        assert!(r.decrypt(encrypted.as_bytes(), &short, &[]).is_ok());
        let later = keys::now() + IN_TWO_YEARS;
        let renewed = r.edit(&short, &KeyEdit::Renew(later)).unwrap();
        assert_eq!(
            keys::validity(&renewed).encryption_expires,
            Some(later),
            "renewed"
        );
        assert!(message::encrypt(&renewed, b"again", None).is_ok());
    }

    #[test]
    fn never_prints_the_secret() {
        let r = Recovery::generate();
        assert_eq!(format!("{r:?}"), "Recovery { .. }");
    }
}
