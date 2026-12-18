//! Other people's public keys: reading them from files and lookups, and finding them by email.
//!
//! Storage and the "verified" flag live in the app; this module only parses and checks.

use pgp::{
    composed::{ArmorOptions, SignedPublicKey},
    types::KeyDetails,
};

use crate::{
    detect,
    keys::{self, components, load_cert_checked},
    own_key::{Lookup, LookupSource, wkd_urls},
};

/// One person's public key, as the app stores and shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyDetails {
    /// Primary fingerprint, uppercase hex.
    pub fingerprint: String,
    pub name: Option<String>,
    pub email: Option<String>,
    /// All user IDs, primary first.
    pub user_ids: Vec<String>,
    /// Unix seconds.
    pub created: u32,
    /// 16 hex digits, as older tools show it.
    pub key_id: String,
    /// e.g. ["EdDSA (Ed25519)", "ECDH (Curve25519)"]: the primary key, then each subkey.
    pub algorithms: Vec<String>,
    pub signing_algorithm: Option<String>,
    pub encryption_algorithm: Option<String>,
    /// The owner retired (revoked) the key.
    pub retired: bool,
    /// It has an encryption subkey that isn't revoked (it may have expired).
    pub can_encrypt: bool,
    /// Until when it can be encrypted to (Unix seconds); `None`: no expiry.
    pub encryption_expires: Option<u32>,
    /// Public parts only, armored.
    pub armored: String,
}

/// The result of comparing a key someone dropped or a refresh found with the stored one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyUpdate {
    /// Nothing new.
    Unchanged,
    /// The same key with new parts (user IDs, subkeys, new expiry, a revocation).
    Updated(Box<PublicKeyDetails>),
    /// A different key, or nothing usable.
    NotTheSameKey,
}

/// Merge the first key in `incoming` that is the same key as `current` (armored).
pub fn update(current: &str, incoming: &[u8]) -> KeyUpdate {
    let Ok(old) = crate::keys::load_cert(current.as_bytes()) else {
        return KeyUpdate::NotTheSameKey;
    };
    let merged = detect::parse_public_keys(incoming)
        .into_iter()
        .find_map(|new| crate::keys::merge(&old, &new));
    match merged {
        None => KeyUpdate::NotTheSameKey,
        Some(m) if m == old => KeyUpdate::Unchanged,
        Some(m) => details(&m).map_or(KeyUpdate::NotTheSameKey, |d| {
            KeyUpdate::Updated(Box::new(d))
        }),
    }
}

/// Every usable public key in `input` (armored or binary; an export may hold many). Keys whose
/// self-signatures don't verify are skipped.
pub fn public_keys(input: &[u8]) -> Vec<PublicKeyDetails> {
    detect::parse_public_keys(input)
        .into_iter()
        .filter_map(|k| load_cert_checked(k).ok())
        .filter_map(|cert| details(&cert))
        .collect()
}

/// The keys in `input` with a user ID for `email` (case-insensitive). Used for lookups by
/// email: a server could return keys for other addresses.
pub fn keys_for_email(input: &[u8], email: &str) -> Vec<PublicKeyDetails> {
    let email = email.trim().to_lowercase();
    public_keys(input)
        .into_iter()
        .filter(|k| {
            k.user_ids.iter().any(|uid| {
                detect::split_user_id(uid)
                    .1
                    .is_some_and(|e| e.to_lowercase() == email)
            })
        })
        .collect()
}

pub fn details(cert: &SignedPublicKey) -> Option<PublicKeyDetails> {
    let summary = detect::summarize(cert);
    let v = keys::validity(cert);
    let (signing_algorithm, encryption_algorithm) = keys::roles(cert);
    Some(PublicKeyDetails {
        fingerprint: summary.fingerprint,
        name: summary.name,
        email: summary.email,
        user_ids: summary.user_ids,
        created: cert.primary_key.created_at().as_secs(),
        key_id: hex::encode_upper(cert.primary_key.legacy_key_id().as_ref()),
        algorithms: std::iter::once(keys::algorithm_name(cert.primary_key.public_params()))
            .chain(
                cert.public_subkeys
                    .iter()
                    .map(|s| keys::algorithm_name(s.key.public_params())),
            )
            .collect(),
        signing_algorithm,
        encryption_algorithm,
        retired: v.retired,
        can_encrypt: v.has_encryption_key,
        encryption_expires: v.encryption_expires,
        armored: cert.to_armored_string(ArmorOptions::default()).ok()?,
    })
}

/// Where to look for someone's key by email (UX §4 "Find Key for {email}"): keys.openpgp.org,
/// then their email domain's Web Key Directory.
pub fn lookup_by_email(email: &str) -> Vec<Lookup> {
    let email = email.trim();
    let mut plan = Vec::new();
    if wkd_urls(email).is_none() {
        return plan; // Not an email address.
    }
    plan.push(Lookup {
        url: format!(
            "https://keys.openpgp.org/vks/v1/by-email/{}",
            percent_encode(email)
        ),
        source: LookupSource::KeysOpenpgpOrg,
    });
    plan.extend(wkd_urls(email).into_iter().flatten().map(|url| Lookup {
        url,
        source: LookupSource::Wkd,
    }));
    plan
}

/// Where to look for a key by fingerprint or 16-digit key ID ("Find Their Key" for an unknown
/// signer, UX §7.5). keys.openpgp.org only finds *primary* keys (checked 2026-11-09), so this
/// fails for people who sign with a subkey; the UI then says it couldn't find the key.
pub fn lookup_by_fingerprint(fingerprint: &str) -> Vec<Lookup> {
    let fp = fingerprint.trim().to_ascii_uppercase();
    if fp.len() != 40 && fp.len() != 64 && fp.len() != 16
        || !fp.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Vec::new();
    }
    let kind = if fp.len() == 16 {
        "by-keyid"
    } else {
        "by-fingerprint"
    };
    vec![Lookup {
        url: format!("https://keys.openpgp.org/vks/v1/{kind}/{fp}"),
        source: LookupSource::KeysOpenpgpOrg,
    }]
}

/// For each recipient key ID (16 hex digits) or fingerprint, the index of the key in `certs`
/// that has it (primary or subkey), if any. Used to name who a message was encrypted for.
pub fn owners_of(ids: &[String], certs: &[SignedPublicKey]) -> Vec<Option<usize>> {
    ids.iter()
        .map(|id| {
            let id = id.to_ascii_uppercase();
            certs
                .iter()
                .position(|cert| components(cert).any(|c| c.fp_hex() == id || c.key_id_hex() == id))
        })
        .collect()
}

/// `text` for a URL path segment: everything but unreserved characters (RFC 3986) is
/// percent-encoded.
fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::fp_hex;

    macro_rules! fixture {
        ($($path:expr),+) => {
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/gnupg/", $($path),+))
        };
    }

    #[test]
    fn reads_keys_and_filters_by_email() {
        let keys = public_keys(fixture!("cv25519/public.asc"));
        assert_eq!(keys.len(), 1);
        let k = &keys[0];
        assert!(k.can_encrypt);
        assert!(k.created > 0);
        let email = k.email.clone().expect("fixture has an email");

        assert_eq!(
            keys_for_email(fixture!("cv25519/public.asc"), &email.to_uppercase()).len(),
            1
        );
        assert!(keys_for_email(fixture!("cv25519/public.asc"), "someone@else.org").is_empty());
        assert!(public_keys(b"hello").is_empty());
        assert!(public_keys(fixture!("cv25519/secret-TEST-ONLY.asc")).is_empty());
    }

    macro_rules! validity {
        ($name:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../testdata/gnupg/validity/",
                $name
            ))
        };
    }

    #[test]
    fn details_show_validity() {
        let k = &public_keys(validity!("expired.asc"))[0];
        assert!(k.can_encrypt && !k.retired && k.encryption_expires.is_some());
        let k = &public_keys(validity!("revoked.asc"))[0];
        assert!(k.retired);
        let k = &public_keys(validity!("certified.asc"))[0];
        assert_eq!(k.algorithms, ["EdDSA (Ed25519)", "ECDH (Curve25519)"]);
        assert_eq!(k.key_id.len(), 16);
        assert!(k.fingerprint.ends_with(&k.key_id));
    }

    #[test]
    fn exports_with_several_armored_blocks() {
        let mut both = validity!("certified.asc").to_vec();
        both.extend_from_slice(b"\n");
        both.extend_from_slice(validity!("revoked.asc"));
        assert_eq!(public_keys(&both).len(), 2);
    }

    #[test]
    fn updates_are_recognised() {
        let old = &public_keys(validity!("updated-old.asc"))[0].armored;
        let KeyUpdate::Updated(new) = update(old, validity!("updated-new.asc")) else {
            panic!("expected an update")
        };
        assert_eq!(new.algorithms.len(), 3);
        assert_eq!(
            update(&new.armored, validity!("updated-old.asc")),
            KeyUpdate::Unchanged
        );
        assert_eq!(
            update(old, validity!("revoked.asc")),
            KeyUpdate::NotTheSameKey
        );
    }

    #[test]
    fn lookup_plans() {
        let plan = lookup_by_email("Ana@Example.org");
        assert_eq!(
            plan[0].url,
            "https://keys.openpgp.org/vks/v1/by-email/Ana%40Example.org"
        );
        assert_eq!(plan.len(), 3);
        assert!(lookup_by_email("not an email").is_empty());

        let fp = "08E3887DEE4EE816B69B349521D120C04DEB4FA9";
        assert_eq!(
            lookup_by_fingerprint(&fp.to_lowercase())[0].url,
            format!("https://keys.openpgp.org/vks/v1/by-fingerprint/{fp}")
        );
        assert!(lookup_by_fingerprint("xyz").is_empty());
    }

    #[test]
    fn recipients_are_matched_to_keys() {
        let cv = detect::parse_public_keys(fixture!("cv25519/public.asc")).remove(0);
        let rsa = detect::parse_public_keys(fixture!("rsa/public.asc")).remove(0);
        let sub = &cv.public_subkeys[0].key;
        let sub_id = hex::encode_upper(sub.legacy_key_id().as_ref());
        let owners = owners_of(
            &[
                sub_id,
                "0000000000000000".into(),
                fp_hex(&rsa.primary_key.fingerprint()),
            ],
            &[rsa.clone(), cv.clone()],
        );
        assert_eq!(owners, [Some(1), None, Some(0)]);
    }
}
