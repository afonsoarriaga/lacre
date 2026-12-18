//! Finding and checking the user's own public key during setup (UX §2).
//!
//! The YubiKey holds only private keys. The matching public key is looked up on the network
//! (by Swift, D2) or dropped by the user; here we decide where to look, and whether a
//! candidate really belongs to the YubiKey (every key on the card must be part of it).

use pgp::{composed::ArmorOptions, types::KeyDetails};
use sha1::{Digest, Sha1};

use crate::{
    detect::{self, Detected},
    keys::{fp_hex, load_cert_checked},
};

/// The user's public key, checked against their YubiKey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnKey {
    /// Primary key fingerprint, uppercase hex.
    pub fingerprint: String,
    /// From the primary user ID. `None` if the key carries no user ID (keys.openpgp.org strips
    /// user IDs whose email wasn't confirmed).
    pub name: Option<String>,
    pub email: Option<String>,
    /// Just this key, public parts only, armored. Safe to store and share.
    pub armored: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OwnKeyError {
    #[error("this isn't a public key")]
    NotAKey,
    /// A private key was given. We never use or store it.
    #[error("this is a private key")]
    PrivateKey,
    /// Public key(s), but none contains every key on the YubiKey.
    #[error("this key doesn't belong to this YubiKey")]
    NotThisYubiKey,
    /// The YubiKey has no keys to match against.
    #[error("the YubiKey has no keys")]
    NoCardKeys,
    #[error("couldn't save the key: {0}")]
    Export(String),
}

/// Pick the key in `input` that contains every fingerprint in `card_fingerprints` (hex, any
/// case). `input` may be armored or binary and may hold several keys (an export).
pub fn match_own_key(input: &[u8], card_fingerprints: &[&str]) -> Result<OwnKey, OwnKeyError> {
    let wanted: Vec<String> = card_fingerprints
        .iter()
        .map(|f| f.to_ascii_uppercase())
        .collect();
    if wanted.is_empty() {
        return Err(OwnKeyError::NoCardKeys);
    }
    match detect::detect(input) {
        Detected::PublicKeys { .. } => {}
        Detected::PrivateKey => return Err(OwnKeyError::PrivateKey),
        _ => return Err(OwnKeyError::NotAKey),
    }

    let cert = detect::parse_public_keys(input)
        .into_iter()
        .filter_map(|k| load_cert_checked(k).ok())
        .find(|cert| {
            let have: Vec<String> = std::iter::once(fp_hex(&cert.primary_key.fingerprint()))
                .chain(
                    cert.public_subkeys
                        .iter()
                        .map(|s| fp_hex(&s.key.fingerprint())),
                )
                .collect();
            wanted.iter().all(|w| have.contains(w))
        })
        .ok_or(OwnKeyError::NotThisYubiKey)?;

    let summary = detect::summarize(&cert);
    let armored = cert
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| OwnKeyError::Export(e.to_string()))?;
    Ok(OwnKey {
        fingerprint: summary.fingerprint,
        name: summary.name,
        email: summary.email,
        armored,
    })
}

/// Where a lookup URL came from (shown in Details: "Looked up on keys.openpgp.org").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupSource {
    /// The URL stored on the YubiKey.
    CardUrl,
    KeysOpenpgpOrg,
    /// Web Key Directory: the email's own domain.
    Wkd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub url: String,
    pub source: LookupSource,
}

/// The fixed lookup order (UX §2): the YubiKey's URL, then keys.openpgp.org by each card
/// fingerprint, then WKD for `email`. Only https URLs are used.
///
/// keys.openpgp.org only finds keys by their *primary* fingerprint, and the card doesn't say
/// which of its keys is the primary one, so every card fingerprint is tried (signing first: it
/// is usually the primary key).
pub fn lookup_plan(
    card_url: Option<&str>,
    card_fingerprints: &[&str],
    email: Option<&str>,
) -> Vec<Lookup> {
    let mut plan = Vec::new();
    if let Some(url) = card_url.map(str::trim)
        && url.starts_with("https://")
    {
        plan.push(Lookup {
            url: url.to_string(),
            source: LookupSource::CardUrl,
        });
    }
    for fp in card_fingerprints {
        let url = format!(
            "https://keys.openpgp.org/vks/v1/by-fingerprint/{}",
            fp.to_ascii_uppercase()
        );
        if !plan.iter().any(|l| l.url == url) {
            plan.push(Lookup {
                url,
                source: LookupSource::KeysOpenpgpOrg,
            });
        }
    }
    if let Some(urls) = email.and_then(wkd_urls) {
        plan.extend(urls.into_iter().map(|url| Lookup {
            url,
            source: LookupSource::Wkd,
        }));
    }
    plan
}

/// Web Key Directory URLs for `email`: the "advanced" method first, then the "direct" one
/// (draft-koch-openpgp-webkey-service). `None` if it isn't a usable email address.
pub fn wkd_urls(email: &str) -> Option<[String; 2]> {
    let (local, domain) = email.trim().rsplit_once('@')?;
    let domain = domain.to_ascii_lowercase();
    // A host name with a top-level domain: never an IP address (its last label would be all
    // digits), "localhost" or an empty label.
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.chars().any(|c| c.is_ascii_alphabetic()));
    if local.is_empty() || !domain_ok {
        return None;
    }
    let hash = zbase32(&Sha1::digest(local.to_lowercase().as_bytes()));
    let l = percent_encode(local);
    Some([
        format!("https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={l}"),
        format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={l}"),
    ])
}

/// z-base-32 (an encoding, not cryptography), as WKD requires.
fn zbase32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn percent_encode(s: &str) -> String {
    s.bytes()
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

    macro_rules! fixture {
        ($($path:expr),+) => {
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/gnupg/", $($path),+))
        };
    }

    fn fingerprint(dir: &str) -> String {
        let raw = match dir {
            "cv25519" => &fixture!("cv25519/fingerprint.txt")[..],
            _ => &fixture!("rsa/fingerprint.txt")[..],
        };
        String::from_utf8_lossy(raw).trim().to_string()
    }

    fn subkey_fingerprints(input: &[u8]) -> Vec<String> {
        let cert = detect::parse_public_keys(input).remove(0);
        cert.public_subkeys
            .iter()
            .map(|s| fp_hex(&s.key.fingerprint()))
            .collect()
    }

    #[test]
    fn wkd_matches_the_spec_example() {
        // draft-koch-openpgp-webkey-service, section 3.1.
        let [advanced, direct] = wkd_urls("Joe.Doe@Example.ORG").unwrap();
        assert_eq!(
            advanced,
            "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
        assert_eq!(
            direct,
            "https://example.org/.well-known/openpgpkey/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q?l=Joe.Doe"
        );
        assert_eq!(wkd_urls("not an email"), None);
        assert_eq!(wkd_urls("a@localhost"), None);
        assert_eq!(wkd_urls("a@192.168.1.1"), None);
        assert_eq!(wkd_urls("a@127.0.0.1"), None);
        assert_eq!(wkd_urls("a@example..org"), None);
        assert!(wkd_urls("a@mail.example-1.org").is_some());
        assert_eq!(wkd_urls("@example.org"), None);
    }

    #[test]
    fn lookup_order_is_fixed() {
        let plan = lookup_plan(
            Some("https://example.org/key.asc"),
            &["aaaa", "BBBB", "AAAA"],
            Some("ana@example.org"),
        );
        let sources: Vec<_> = plan.iter().map(|l| l.source).collect();
        assert_eq!(
            sources,
            [
                LookupSource::CardUrl,
                LookupSource::KeysOpenpgpOrg,
                LookupSource::KeysOpenpgpOrg,
                LookupSource::Wkd,
                LookupSource::Wkd,
            ]
        );
        assert_eq!(
            plan[1].url,
            "https://keys.openpgp.org/vks/v1/by-fingerprint/AAAA"
        );
        // Plain http and empty values are skipped.
        assert_eq!(
            lookup_plan(Some("http://example.org/k"), &[], None),
            Vec::new()
        );
    }

    #[test]
    fn own_key_matches_when_every_card_key_is_in_it() {
        for dir in ["cv25519", "rsa"] {
            let public = match dir {
                "cv25519" => &fixture!("cv25519/public.asc")[..],
                _ => &fixture!("rsa/public.asc")[..],
            };
            let primary = fingerprint(dir);
            let subs = subkey_fingerprints(public);
            let mut card: Vec<&str> = vec![&primary];
            card.extend(subs.iter().map(String::as_str));

            let key = match_own_key(public, &card).unwrap();
            assert_eq!(key.fingerprint, primary);
            assert!(key.email.is_some(), "{dir}: email from the user ID");
            assert!(
                key.armored
                    .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            );
            // The stored copy round-trips.
            assert_eq!(match_own_key(key.armored.as_bytes(), &card).unwrap(), key);
            // Lowercase card fingerprints work too.
            assert!(match_own_key(public, &[&primary.to_lowercase()]).is_ok());
        }
    }

    #[test]
    fn picks_the_right_key_from_an_export() {
        // A binary export with two keys, as `gpg --export` writes it.
        let rsa = detect::parse_public_keys(fixture!("rsa/public.asc")).remove(0);
        let cv = detect::parse_public_keys(fixture!("cv25519/public.asc")).remove(0);
        let mut binary = Vec::new();
        pgp::ser::Serialize::to_writer(&rsa, &mut binary).unwrap();
        pgp::ser::Serialize::to_writer(&cv, &mut binary).unwrap();

        let key = match_own_key(&binary, &[&fingerprint("cv25519")]).unwrap();
        assert_eq!(key.fingerprint, fingerprint("cv25519"));
    }

    #[test]
    fn rejects_keys_that_dont_belong() {
        let cv = fingerprint("cv25519");
        assert_eq!(
            match_own_key(fixture!("rsa/public.asc"), &[&cv]),
            Err(OwnKeyError::NotThisYubiKey)
        );
        // One card key in the file, another not: still no.
        let rsa = fingerprint("rsa");
        assert_eq!(
            match_own_key(fixture!("cv25519/public.asc"), &[&cv, &rsa]),
            Err(OwnKeyError::NotThisYubiKey)
        );
        assert_eq!(
            match_own_key(fixture!("cv25519/secret-TEST-ONLY.asc"), &[&cv]),
            Err(OwnKeyError::PrivateKey)
        );
        assert_eq!(match_own_key(b"hello", &[&cv]), Err(OwnKeyError::NotAKey));
        assert_eq!(
            match_own_key(fixture!("cv25519/public.asc"), &[]),
            Err(OwnKeyError::NoCardKeys)
        );
    }
}
