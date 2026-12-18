//! A key with its secret keys, ready to put on an empty YubiKey (DECISIONS D8,
//! D11).
//!
//! Every key Lacre makes comes from a recovery phrase ([`crate::mac_key::Recovery`]): an
//! Ed25519 main key that certifies and signs (for the YubiKey's signing slot) and a Curve25519
//! encryption subkey (for its decryption slot). The public key is signed with
//! [`keys::make_key`], so it has the same shape and preferences as a key made from a card (D12).
//!
//! The secret keys never leave this type except onto a card (`card::provision`) or for one
//! operation with a key on this Mac. rPGP zeroizes secret key material when it is dropped.

use anyhow::bail;
use pgp::{
    composed::{ArmorOptions, SignedPublicKey, SignedSecretKey, SignedSecretSubKey},
    packet::{PubKeyInner, PublicKey, SecretKey, SecretSubkey},
    types::KeyDetails,
};

use crate::keys;

/// A key made by Lacre: the secret keys and the public key that goes with them.
pub struct NewKey {
    secret: SignedSecretKey,
    public: SignedPublicKey,
}

impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print secret key material.
        f.debug_struct("NewKey")
            .field(
                "fingerprint",
                &keys::fp_hex(&self.public.primary_key.fingerprint()),
            )
            .finish_non_exhaustive()
    }
}

impl NewKey {
    /// Sign the public key with Lacre's shape and preferences (`keys::make_key`), and keep the
    /// secret keys with the same signatures.
    pub(crate) fn sign(
        primary: SecretKey,
        subkey: SecretSubkey,
        user_id: &str,
        expires_at: u32,
    ) -> anyhow::Result<NewKey> {
        let sub = subkey.public_key();
        let decryption = PublicKey::from_inner(PubKeyInner::new(
            sub.version(),
            sub.algorithm(),
            sub.created_at(),
            sub.legacy_v3_expiration_days(),
            sub.public_params().clone(),
        )?)?;
        let public = keys::make_key(
            primary.public_key().clone(),
            Some(decryption),
            None,
            user_id,
            expires_at,
            &primary,
        )?;
        Self::from_parts(primary, subkey, public)
    }

    /// The secret key with the public key's signatures, after checking they belong together.
    pub(crate) fn from_parts(
        primary: SecretKey,
        subkey: SecretSubkey,
        public: SignedPublicKey,
    ) -> anyhow::Result<NewKey> {
        let [binding] = public.public_subkeys.as_slice() else {
            bail!("The key should have one encryption key");
        };
        if binding.key.fingerprint() != subkey.fingerprint()
            || public.primary_key.fingerprint() != primary.fingerprint()
        {
            bail!("The secret keys don't match the public key");
        }
        let secret = SignedSecretKey::new(
            primary,
            public.details.clone(),
            Vec::new(),
            vec![SignedSecretSubKey::new(subkey, binding.signatures.clone())],
        );
        Ok(NewKey { secret, public })
    }

    /// The public key, to save in setup and share.
    pub fn public_key(&self) -> &SignedPublicKey {
        &self.public
    }

    /// The public key, armored.
    pub fn public_key_armored(&self) -> anyhow::Result<String> {
        Ok(self.public.to_armored_string(ArmorOptions::default())?)
    }

    /// The secret main key (for the YubiKey's signing slot).
    pub(crate) fn signing_key(&self) -> &SecretKey {
        &self.secret.primary_key
    }

    /// The secret encryption subkey (for the YubiKey's decryption slot).
    pub(crate) fn decryption_key(&self) -> &SecretSubkey {
        &self.secret.secret_subkeys[0].key
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pgp::{crypto::ecc_curve::ECCCurve, types::PublicParams};

    const IN_TWO_YEARS: u32 = 2 * 365 * 86_400;

    fn new_key() -> NewKey {
        crate::mac_key::Recovery::generate()
            .new_key("Ana Silva <ana@example.org>", keys::now() + IN_TWO_YEARS)
            .unwrap()
    }

    #[test]
    fn makes_a_key_shaped_like_a_card_key() {
        let key = new_key();
        let public = key.public_key();
        // Parses and checks like any public key, with the expiry and an encryption key.
        let cert = keys::load_cert(
            public
                .to_armored_string(ArmorOptions::default())
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
        let v = keys::validity(&cert);
        assert!(v.has_encryption_key);
        assert!(v.expires.is_some());
        // The main key signs; the subkey encrypts.
        assert_eq!(
            keys::roles(&cert),
            (
                Some("EdDSA (Ed25519)".into()),
                Some("ECDH (Curve25519)".into())
            )
        );
        assert!(matches!(
            public.primary_key.public_params(),
            PublicParams::EdDSALegacy(_)
        ));
        assert!(matches!(
            public.public_subkeys[0].key.public_params(),
            PublicParams::ECDH(e) if e.curve() == ECCCurve::Curve25519Legacy
        ));
        // A fresh key each time.
        assert_ne!(
            new_key().public_key().primary_key.fingerprint(),
            public.primary_key.fingerprint()
        );
    }

    #[test]
    fn needs_an_email() {
        assert!(
            crate::mac_key::Recovery::generate()
                .new_key("Ana Silva", keys::now() + IN_TWO_YEARS)
                .is_err()
        );
    }

    #[test]
    fn debug_shows_no_secrets() {
        let key = new_key();
        let shown = format!("{key:?}");
        assert!(shown.starts_with("NewKey { fingerprint:"));
        assert!(!shown.contains("secret"));
    }
}
