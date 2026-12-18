//! Public keys: parsing and cleaning, validity (expiry, revocation), merging updates,
//! finding component keys, fingerprints.

use anyhow::Context;
pub use pgp::composed::SignedPublicKey;
use pgp::{
    composed::{Deserializable, SignedKeyDetails, SignedPublicSubKey},
    packet::{
        PubKeyInner, PublicKey, PublicSubkey, Signature, SignatureConfig, SignatureType, Subpacket,
        SubpacketData,
    },
    types::{
        Duration, Fingerprint, KeyDetails, Password, PublicParams, SignedUser, SigningKey, Tag,
        Timestamp, VerifyingKey,
    },
};

/// Parse a public key (armored or binary), keeping only its valid self-signatures.
pub fn load_cert(bytes: &[u8]) -> anyhow::Result<SignedPublicKey> {
    let (cert, _) = SignedPublicKey::from_reader_single(bytes)
        .context("That doesn't look like an OpenPGP public key")?;
    load_cert_checked(cert)
}

/// Keep only the parts of `cert` that its primary key validly signed (see [`clean`]).
pub fn load_cert_checked(cert: SignedPublicKey) -> anyhow::Result<SignedPublicKey> {
    clean(cert).context("The key has no valid self-signatures")
}

/// Keep the signatures the primary key made and that verify; drop everything else.
///
/// Keys from GnuPG often carry certifications by *other* people on their user IDs, and keys can
/// carry broken or foreign signatures. rPGP's `verify_bindings` rejects the whole key for any of
/// these, so instead we filter, like GnuPG's import does:
/// - key revocations and direct-key signatures: kept if they verify;
/// - user IDs: kept with their valid self-certifications (and dropped if none is left);
/// - subkeys: kept with their valid bindings and revocations (a signing subkey's binding also
///   needs a valid back-signature), and dropped if none is left;
/// - photo IDs are dropped (Lacre doesn't use them).
///
/// Returns `None` if nothing at all is validly signed (no user ID, no subkey, no direct
/// signature), since then nothing about the key can be trusted.
pub fn clean(cert: SignedPublicKey) -> Option<SignedPublicKey> {
    let primary = cert.primary_key;
    let d = cert.details;
    let revocation_signatures: Vec<Signature> = d
        .revocation_signatures
        .into_iter()
        .filter(|s| s.verify_key(&primary).is_ok())
        .collect();
    let direct_signatures: Vec<Signature> = d
        .direct_signatures
        .into_iter()
        .filter(|s| strong_self_signature(s) && s.verify_key(&primary).is_ok())
        .collect();
    let users: Vec<SignedUser> = d
        .users
        .into_iter()
        .filter_map(|u| {
            let sigs: Vec<Signature> = u
                .signatures
                .into_iter()
                .filter(|s| {
                    strong_self_signature(s)
                        && s.verify_certification(&primary, Tag::UserId, &u.id).is_ok()
                })
                .collect();
            (!sigs.is_empty()).then(|| SignedUser::new(u.id, sigs))
        })
        .collect();
    let subkeys: Vec<SignedPublicSubKey> = cert
        .public_subkeys
        .into_iter()
        .filter_map(|sk| {
            let sigs: Vec<Signature> = sk
                .signatures
                .into_iter()
                .filter(|s| {
                    strong_self_signature(s)
                        && s.verify_subkey_binding(&primary, &sk.key).is_ok()
                        && (s.typ() != Some(SignatureType::SubkeyBinding)
                            || !s.key_flags().sign()
                            || s.embedded_signature().is_some_and(|back| {
                                strong_self_signature(back)
                                    && back.verify_primary_key_binding(&sk.key, &primary).is_ok()
                            }))
                })
                .collect();
            sigs.iter()
                .any(|s| s.typ() == Some(SignatureType::SubkeyBinding))
                .then(|| SignedPublicSubKey::new(sk.key, sigs))
        })
        .collect();

    if users.is_empty() && subkeys.is_empty() && direct_signatures.is_empty() {
        return None;
    }
    let details = SignedKeyDetails::new(revocation_signatures, direct_signatures, users, vec![]);
    Some(SignedPublicKey::new(primary, details, subkeys))
}

/// Combine a newer copy of a key (e.g. from a refresh) with the one we have: every user ID,
/// subkey and signature from either, then cleaned. `None` if they aren't the same key.
pub fn merge(old: &SignedPublicKey, new: &SignedPublicKey) -> Option<SignedPublicKey> {
    if old.primary_key.fingerprint() != new.primary_key.fingerprint() {
        return None;
    }
    fn add_all(into: &mut Vec<Signature>, from: &[Signature]) {
        for s in from {
            if !into.contains(s) {
                into.push(s.clone());
            }
        }
    }
    let mut m = old.clone();
    add_all(
        &mut m.details.revocation_signatures,
        &new.details.revocation_signatures,
    );
    add_all(
        &mut m.details.direct_signatures,
        &new.details.direct_signatures,
    );
    for u in &new.details.users {
        match m.details.users.iter_mut().find(|mu| mu.id == u.id) {
            Some(mu) => add_all(&mut mu.signatures, &u.signatures),
            None => m.details.users.push(u.clone()),
        }
    }
    for sk in &new.public_subkeys {
        match m
            .public_subkeys
            .iter_mut()
            .find(|msk| msk.key.fingerprint() == sk.key.fingerprint())
        {
            Some(msk) => add_all(&mut msk.signatures, &sk.signatures),
            None => m.public_subkeys.push(sk.clone()),
        }
    }
    clean(m)
}

/// Whether a key can be used, from its (cleaned, so valid) self-signatures. Times are Unix
/// seconds. Expiry is only stored here; whether it has passed is decided at the time of use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validity {
    /// The owner revoked the whole key ("no longer uses this key").
    pub retired: bool,
    /// When the key as a whole expires, if ever.
    pub expires: Option<u32>,
    /// It has an encryption subkey that isn't revoked (expired or not).
    pub has_encryption_key: bool,
    /// Until when it can be encrypted to: the latest expiry of its encryption subkeys, capped
    /// by the key's own expiry. `None`: no expiry.
    pub encryption_expires: Option<u32>,
}

pub fn validity(cert: &SignedPublicKey) -> Validity {
    let created = cert.primary_key.created_at().as_secs();
    let self_sigs = cert.details.direct_signatures.iter().chain(
        cert.details
            .users
            .iter()
            .flat_map(|u| u.signatures.iter())
            .filter(|s| is_certification(s)),
    );
    let expires = latest(self_sigs).and_then(|s| expiry(created, s));

    let mut has_encryption_key = false;
    let mut never = false;
    let mut latest_expiry: Option<u32> = None;
    for sk in &cert.public_subkeys {
        if let Some(exp) = encryption_subkey_expiry(sk) {
            has_encryption_key = true;
            match exp {
                None => never = true,
                Some(t) => latest_expiry = Some(latest_expiry.map_or(t, |l| l.max(t))),
            }
        }
    }
    let sub = if never { None } else { latest_expiry };
    let encryption_expires = match (sub, expires) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    Validity {
        retired: !cert.details.revocation_signatures.is_empty(),
        expires,
        has_encryption_key,
        encryption_expires,
    }
}

/// For a non-revoked, encryption-capable subkey: `Some(expiry)` (`Some(None)` = never).
fn encryption_subkey_expiry(sk: &SignedPublicSubKey) -> Option<Option<u32>> {
    if sk
        .signatures
        .iter()
        .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
    {
        return None;
    }
    let binding = latest(
        sk.signatures
            .iter()
            .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding)),
    )?;
    let flags = binding.key_flags();
    (sk.key.algorithm().can_encrypt() && (flags.encrypt_comms() || flags.encrypt_storage()))
        .then(|| expiry(sk.key.created_at().as_secs(), binding))
}

fn is_certification(s: &Signature) -> bool {
    matches!(
        s.typ(),
        Some(
            SignatureType::CertGeneric
                | SignatureType::CertPersona
                | SignatureType::CertCasual
                | SignatureType::CertPositive
        )
    )
}

fn latest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0))
}

fn expiry(created: u32, sig: &Signature) -> Option<u32> {
    sig.key_expiration_time()
        .map(|d| d.as_secs())
        .filter(|&d| d > 0)
        .map(|d| created.saturating_add(d))
}

/// Renew a key until `expires_at` (Unix seconds): new self-signatures, made by `signer`, which
/// must be the primary key (on the YubiKey: its signing slot). Each new signature copies the
/// latest one it replaces (key flags, preferences, primary user ID…) and changes only its
/// creation time and key expiry. The old signatures stay; the newest wins (D13).
///
/// Renewed: every user ID's self-certification, a direct-key signature that carries an expiry,
/// and each encryption subkey's binding. Signing subkeys would need a back-signature made by
/// the subkey itself, so they are left as they are.
pub fn renew(
    cert: &SignedPublicKey,
    signer: &impl SigningKey,
    expires_at: u32,
) -> anyhow::Result<SignedPublicKey> {
    use anyhow::bail;
    if signer.fingerprint() != cert.primary_key.fingerprint() {
        bail!("The main key isn't the one signing; it isn't on this YubiKey");
    }
    let created = cert.primary_key.created_at().as_secs();
    if expires_at <= now() || expires_at <= created {
        bail!("The new expiry date must be in the future");
    }
    let config = |old: &Signature, key_created: u32| -> anyhow::Result<SignatureConfig> {
        let typ = old.typ().context("signature without a type")?;
        let mut c = SignatureConfig::v4(typ, signer.algorithm(), signer.hash_alg());
        c.hashed_subpackets = vec![
            Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::regular(SubpacketData::KeyExpirationTime(Duration::from_secs(
                expires_at.saturating_sub(key_created),
            )))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
        ];
        if let Some(old) = old.config() {
            c.hashed_subpackets.extend(
                old.hashed_subpackets
                    .iter()
                    .filter(|p| {
                        !matches!(
                            p.data,
                            SubpacketData::SignatureCreationTime(_)
                                | SubpacketData::KeyExpirationTime(_)
                                | SubpacketData::IssuerFingerprint(_)
                                | SubpacketData::SignatureExpirationTime(_)
                        )
                    })
                    .cloned(),
            );
        }
        c.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
            signer.legacy_key_id(),
        ))?];
        Ok(c)
    };

    let mut new = cert.clone();
    for user in &mut new.details.users {
        let Some(old) = latest(user.signatures.iter().filter(|s| is_certification(s))) else {
            continue;
        };
        let sig = config(old, created)?.sign_certification(
            signer,
            &cert.primary_key,
            &Password::empty(),
            Tag::UserId,
            &user.id,
        )?;
        user.signatures.push(sig);
    }
    if let Some(old) = latest(new.details.direct_signatures.iter())
        && old.key_expiration_time().is_some()
    {
        let sig = config(old, created)?.sign_key(signer, &Password::empty(), &cert.primary_key)?;
        new.details.direct_signatures.push(sig);
    }
    for sk in &mut new.public_subkeys {
        if encryption_subkey_expiry(sk).is_none() {
            continue; // Revoked, or not an encryption subkey.
        }
        let Some(old) = latest(
            sk.signatures
                .iter()
                .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding)),
        ) else {
            continue;
        };
        if old.key_flags().sign() {
            continue; // Would need a back-signature by the subkey.
        }
        let sig = config(old, sk.key.created_at().as_secs())?.sign_subkey_binding(
            signer,
            &cert.primary_key,
            &Password::empty(),
            &sk.key,
        )?;
        sk.signatures.push(sig);
    }
    let renewed = clean(new).context("The renewed key didn't check out")?;
    if validity(&renewed).expires != Some(expires_at) {
        bail!("The renewed key doesn't show the new expiry");
    }
    Ok(renewed)
}

/// The user IDs that are in use: their newest self-signature is a certification, not a
/// revocation ("Stop Using"). Re-adding an address after revoking it makes it active again.
/// Your key as you share it: without retired user IDs and their revocations, the way
/// keys.openpgp.org serves keys. The stored key keeps them, so an older copy merged in later
/// can't bring a retired address back (D13).
pub fn without_retired(cert: &SignedPublicKey) -> SignedPublicKey {
    let users: Vec<SignedUser> = active_users(cert).cloned().collect();
    let mut shared = cert.clone();
    if !users.is_empty() {
        shared.details.users = users;
    }
    shared
}

pub fn active_users(cert: &SignedPublicKey) -> impl Iterator<Item = &SignedUser> {
    cert.details.users.iter().filter(|u| {
        latest(
            u.signatures
                .iter()
                .filter(|s| is_certification(s) || s.typ() == Some(SignatureType::CertRevocation)),
        )
        .is_some_and(|s| s.typ() != Some(SignatureType::CertRevocation))
    })
}

/// The hashed subpackets of the newest self-certification, for new signatures to copy.
fn template(cert: &SignedPublicKey) -> Vec<Subpacket> {
    let primary_first =
        |u: &&SignedUser| !latest(u.signatures.iter()).is_some_and(|s| s.is_primary());
    let mut users: Vec<&SignedUser> = active_users(cert).collect();
    users.sort_by_key(primary_first);
    users
        .first()
        .and_then(|u| latest(u.signatures.iter().filter(|s| is_certification(s))))
        .and_then(|s| s.config())
        .map(|c| c.hashed_subpackets.clone())
        .unwrap_or_default()
}

/// Add an email (a user ID such as "Ana Silva <ana@example.org>") to a key, signed by `signer`
/// (the primary key, on the YubiKey). If it was retired before, it is in use again (D13).
pub fn add_user_id(
    cert: &SignedPublicKey,
    signer: &impl SigningKey,
    user_id: &str,
) -> anyhow::Result<SignedPublicKey> {
    use anyhow::bail;
    use pgp::{packet::UserId, types::PacketHeaderVersion};
    if signer.fingerprint() != cert.primary_key.fingerprint() {
        bail!("The main key isn't on this YubiKey");
    }
    let user_id = user_id.trim();
    if crate::detect::split_user_id(user_id).1.is_none() {
        bail!("That isn't an email address");
    }
    let id = UserId::from_str(PacketHeaderVersion::New, user_id)?;
    let mut config = SignatureConfig::v4(
        SignatureType::CertPositive,
        signer.algorithm(),
        signer.hash_alg(),
    );
    config.hashed_subpackets = vec![
        Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
    ];
    // Same key flags, preferences and expiry as the other addresses; never the primary one.
    config
        .hashed_subpackets
        .extend(template(cert).into_iter().filter(|p| {
            !matches!(
                p.data,
                SubpacketData::SignatureCreationTime(_)
                    | SubpacketData::IssuerFingerprint(_)
                    | SubpacketData::SignatureExpirationTime(_)
                    | SubpacketData::IsPrimary(_)
            )
        }));
    config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
        signer.legacy_key_id(),
    ))?];
    let sig = config.sign_certification(
        signer,
        &cert.primary_key,
        &Password::empty(),
        Tag::UserId,
        &id,
    )?;

    let mut new = cert.clone();
    match new.details.users.iter_mut().find(|u| u.id == id) {
        Some(existing) => existing.signatures.push(sig),
        None => new.details.users.push(SignedUser::new(id, vec![sig])),
    }
    clean(new).context("The updated key didn't check out")
}

/// Make a public key from the keys on a YubiKey (or other card), when the user has no copy of
/// theirs: `primary` is the card's signing key (the main key when GnuPG generated the keys on
/// the card), `decryption` and `authentication` become subkeys, and `user_id` ("Name <email>")
/// is certified. Every signature is made by `signer`, the card's signing key, so the result is
/// the same key GnuPG made (same fingerprint), with new signatures. It expires at `expires_at`
/// (Unix seconds), like a renewed key (D12).
pub fn make_key(
    primary: PublicKey,
    decryption: Option<PublicKey>,
    authentication: Option<PublicKey>,
    user_id: &str,
    expires_at: u32,
    signer: &impl SigningKey,
) -> anyhow::Result<SignedPublicKey> {
    use anyhow::bail;
    use pgp::{
        crypto::{hash::HashAlgorithm, public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm},
        packet::{Features, KeyFlags, UserId},
        types::{CompressionAlgorithm, PacketHeaderVersion},
    };
    if signer.fingerprint() != primary.fingerprint() {
        bail!("The signing key isn't the main key");
    }
    let user_id = user_id.trim();
    if crate::detect::split_user_id(user_id).1.is_none() {
        bail!("That isn't an email address");
    }
    let created = primary.created_at().as_secs();
    if expires_at <= now() || expires_at <= created {
        bail!("The expiry date must be in the future");
    }
    let lifetime = |key_created: u32| {
        Subpacket::regular(SubpacketData::KeyExpirationTime(Duration::from_secs(
            expires_at.saturating_sub(key_created),
        )))
    };
    let base = |typ: SignatureType, flags: KeyFlags| -> anyhow::Result<SignatureConfig> {
        let mut c = SignatureConfig::v4(typ, signer.algorithm(), signer.hash_alg());
        c.hashed_subpackets = vec![
            Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
            Subpacket::critical(SubpacketData::KeyFlags(flags))?,
            Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
        ];
        c.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
            signer.legacy_key_id(),
        ))?];
        Ok(c)
    };

    // The email, with the main key's roles, expiry and preferences. Only SEIPDv1 is advertised,
    // so everyone (GnuPG 2.2, Thunderbird, Mailvelope) writes messages we can read.
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    let mut config = base(SignatureType::CertPositive, flags)?;
    let mut features = Features::default();
    features.set_seipd_v1(true);
    config.hashed_subpackets.extend([
        lifetime(created)?,
        Subpacket::regular(SubpacketData::IsPrimary(true))?,
        Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(
            vec![
                SymmetricKeyAlgorithm::AES256,
                SymmetricKeyAlgorithm::AES192,
                SymmetricKeyAlgorithm::AES128,
            ]
            .into(),
        ))?,
        Subpacket::regular(SubpacketData::PreferredHashAlgorithms(
            vec![
                HashAlgorithm::Sha512,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha256,
            ]
            .into(),
        ))?,
        Subpacket::regular(SubpacketData::PreferredCompressionAlgorithms(
            vec![
                CompressionAlgorithm::ZLIB,
                CompressionAlgorithm::ZIP,
                CompressionAlgorithm::Uncompressed,
            ]
            .into(),
        ))?,
        Subpacket::regular(SubpacketData::Features(features))?,
    ]);
    let id = UserId::from_str(PacketHeaderVersion::New, user_id)?;
    let certification =
        config.sign_certification(signer, &primary, &Password::empty(), Tag::UserId, &id)?;

    let mut subkeys = Vec::new();
    for (key, encrypts) in [(decryption, true), (authentication, false)] {
        let Some(key) = key else { continue };
        if encrypts
            && !matches!(
                key.algorithm(),
                PublicKeyAlgorithm::ECDH | PublicKeyAlgorithm::RSA
            )
        {
            bail!("The decryption key can't encrypt");
        }
        let sub = PublicSubkey::from_inner(PubKeyInner::new(
            key.version(),
            key.algorithm(),
            key.created_at(),
            key.legacy_v3_expiration_days(),
            key.public_params().clone(),
        )?)?;
        let mut flags = KeyFlags::default();
        if encrypts {
            flags.set_encrypt_comms(true);
            flags.set_encrypt_storage(true);
        } else {
            flags.set_authentication(true);
        }
        let mut config = base(SignatureType::SubkeyBinding, flags)?;
        config
            .hashed_subpackets
            .push(lifetime(sub.created_at().as_secs())?);
        let binding = config.sign_subkey_binding(signer, &primary, &Password::empty(), &sub)?;
        subkeys.push(SignedPublicSubKey::new(sub, vec![binding]));
    }

    let details = SignedKeyDetails::new(
        Vec::new(),
        Vec::new(),
        vec![SignedUser::new(id, vec![certification])],
        Vec::new(),
    );
    let made = clean(SignedPublicKey::new(primary, details, subkeys))
        .context("The new key didn't check out")?;
    if validity(&made).expires != Some(expires_at) {
        bail!("The new key doesn't show its expiry");
    }
    Ok(made)
}

/// "Stop Using" an email: a revocation of that user ID, signed by `signer` (the primary key).
/// The address stays in the key's history but is marked as no longer used (D13).
pub fn revoke_user_id(
    cert: &SignedPublicKey,
    signer: &impl SigningKey,
    email: &str,
) -> anyhow::Result<SignedPublicKey> {
    use anyhow::bail;
    use pgp::packet::RevocationCode;
    if signer.fingerprint() != cert.primary_key.fingerprint() {
        bail!("The main key isn't on this YubiKey");
    }
    let has_email = |u: &SignedUser| {
        crate::detect::split_user_id(&String::from_utf8_lossy(u.id.id()))
            .1
            .is_some_and(|e| e.eq_ignore_ascii_case(email.trim()))
    };
    let active: Vec<&SignedUser> = active_users(cert).collect();
    let Some(target) = active.iter().find(|u| has_email(u)) else {
        bail!("This address isn't on your key");
    };
    if active.len() == 1 {
        bail!("This is your only address");
    }
    let mut config = SignatureConfig::v4(
        SignatureType::CertRevocation,
        signer.algorithm(),
        signer.hash_alg(),
    );
    config.hashed_subpackets = vec![
        Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(signer.fingerprint()))?,
        Subpacket::regular(SubpacketData::RevocationReason(
            RevocationCode::CertUserIdInvalid,
            "No longer used".into(),
        ))?,
    ];
    config.unhashed_subpackets = vec![Subpacket::regular(SubpacketData::IssuerKeyId(
        signer.legacy_key_id(),
    ))?];
    let sig = config.sign_certification(
        signer,
        &cert.primary_key,
        &Password::empty(),
        Tag::UserId,
        &target.id,
    )?;

    let mut new = cert.clone();
    if let Some(user) = new.details.users.iter_mut().find(|u| u.id == target.id) {
        user.signatures.push(sig);
    }
    clean(new).context("The updated key didn't check out")
}

/// What signs and what encrypts, e.g. ("EdDSA (Ed25519)", "ECDH (Curve25519)") or
/// ("RSA 4096", "RSA 4096"). `None` if the key has no such key.
pub fn roles(cert: &SignedPublicKey) -> (Option<String>, Option<String>) {
    let primary_signs = primary_self_signature(cert).is_some_and(|s| s.key_flags().sign());
    let signing = if primary_signs {
        Some(algorithm_name(cert.primary_key.public_params()))
    } else {
        cert.public_subkeys
            .iter()
            .filter(|sk| {
                !sk.signatures
                    .iter()
                    .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation))
            })
            .filter(|sk| {
                latest(
                    sk.signatures
                        .iter()
                        .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding)),
                )
                .is_some_and(|s| s.key_flags().sign())
            })
            .max_by_key(|sk| sk.key.created_at().as_secs())
            .map(|sk| algorithm_name(sk.key.public_params()))
    };
    let encryption = cert
        .public_subkeys
        .iter()
        .filter(|sk| encryption_subkey_expiry(sk).is_some())
        .max_by_key(|sk| sk.key.created_at().as_secs())
        .map(|sk| algorithm_name(sk.key.public_params()));
    (signing, encryption)
}

/// Short algorithm names for Details, e.g. "EdDSA (Ed25519)", "ECDH (Curve25519)", "RSA".
pub fn algorithm_name(params: &PublicParams) -> String {
    let curve = |c: &dyn std::fmt::Debug| format!("{c:?}").replace("Legacy", "");
    match params {
        // An RSA key's modulus is serialized first, as an MPI: its 2-byte bit length.
        PublicParams::RSA(_) => match rsa_bits(params) {
            Some(bits) => format!("RSA {}", bits.next_multiple_of(1024).min(16384)),
            None => "RSA".into(),
        },
        PublicParams::EdDSALegacy(p) => format!("EdDSA ({})", curve(&p.curve())),
        PublicParams::Ed25519(_) => "EdDSA (Ed25519)".into(),
        PublicParams::ECDH(p) => format!("ECDH ({})", curve(&p.curve())),
        PublicParams::X25519(_) => "ECDH (X25519)".into(),
        PublicParams::ECDSA(p) => format!("ECDSA ({})", curve(&p.curve())),
        other => format!("{other:?}")
            .split('(')
            .next()
            .unwrap_or("Other")
            .to_string(),
    }
}

/// Find the component key (primary or subkey) with this fingerprint, as a `PublicKey` packet.
///
/// `CardSlot` models every card key as a primary-key packet; the fingerprint computation is the
/// same for primary keys and subkeys, so this is a lossless conversion for our purposes.
pub fn component_by_fingerprint(cert: &SignedPublicKey, fp: &[u8]) -> Option<PublicKey> {
    if cert.primary_key.fingerprint().as_bytes() == fp {
        return Some(cert.primary_key.clone());
    }
    cert.public_subkeys
        .iter()
        .find(|sk| sk.key.fingerprint().as_bytes() == fp)
        .and_then(|sk| {
            let k = &sk.key;
            let inner = PubKeyInner::new(
                k.version(),
                k.algorithm(),
                k.created_at(),
                k.legacy_v3_expiration_days(),
                k.public_params().clone(),
            )
            .ok()?;
            PublicKey::from_inner(inner).ok()
        })
}

/// The subkeys that can be encrypted to at `now` (Unix seconds): encryption-capable, not
/// revoked, not expired, and the key as a whole neither revoked nor expired.
pub(crate) fn encryption_subkeys_at(cert: &SignedPublicKey, now: u32) -> Vec<&SignedPublicSubKey> {
    let v = validity(cert);
    if v.retired || v.expires.is_some_and(|e| e <= now) {
        return Vec::new();
    }
    cert.public_subkeys
        .iter()
        .filter(|sk| !too_small(sk.key.public_params()))
        .filter(|sk| matches!(encryption_subkey_expiry(sk), Some(e) if e.is_none_or(|t| t > now)))
        .collect()
}

/// Every encryption-capable subkey of `cert`, as `PublicKey` packets (for matching a message's
/// recipients when it isn't known which YubiKey will decrypt it).
pub fn encryption_components(cert: &SignedPublicKey) -> Vec<PublicKey> {
    cert.public_subkeys
        .iter()
        .filter(|sk| encryption_subkey_expiry(sk).is_some())
        .filter_map(|sk| component_by_fingerprint(cert, sk.key.fingerprint().as_bytes()))
        .collect()
}

/// [`encryption_subkeys_at`] now.
pub(crate) fn encryption_subkeys(cert: &SignedPublicKey) -> Vec<&SignedPublicSubKey> {
    encryption_subkeys_at(cert, now())
}

pub(crate) fn now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(u64::from(u32::MAX)) as u32)
        .unwrap_or(0)
}

/// A component key of a certificate (primary key or subkey).
#[derive(Clone, Copy)]
pub(crate) enum Component<'a> {
    Primary(&'a PublicKey),
    Sub(&'a SignedPublicSubKey),
}

impl Component<'_> {
    pub(crate) fn verifier(&self) -> &dyn VerifyingKey {
        match self {
            Component::Primary(k) => *k,
            Component::Sub(sk) => &sk.key,
        }
    }

    pub(crate) fn fp_hex(&self) -> String {
        match self {
            Component::Primary(k) => fp_hex(&k.fingerprint()),
            Component::Sub(sk) => fp_hex(&sk.key.fingerprint()),
        }
    }

    /// The 16-digit key ID that older signatures use to name their key.
    pub(crate) fn key_id_hex(&self) -> String {
        let id = match self {
            Component::Primary(k) => k.legacy_key_id(),
            Component::Sub(sk) => sk.key.legacy_key_id(),
        };
        hex::encode_upper(id.as_ref())
    }

    fn created(&self) -> u32 {
        match self {
            Component::Primary(k) => k.created_at().as_secs(),
            Component::Sub(sk) => sk.key.created_at().as_secs(),
        }
    }

    fn params(&self) -> &PublicParams {
        match self {
            Component::Primary(k) => k.public_params(),
            Component::Sub(sk) => sk.key.public_params(),
        }
    }
}

/// Whether `fingerprint` (hex, any case) is one of the component keys of `cert`.
pub fn has_component(cert: &SignedPublicKey, fingerprint: &str) -> bool {
    components(cert).any(|c| c.fp_hex().eq_ignore_ascii_case(fingerprint.trim()))
}

/// Every component key, whatever it may be used for (for matching key IDs to owners).
pub(crate) fn components(cert: &SignedPublicKey) -> impl Iterator<Item = Component<'_>> {
    std::iter::once(Component::Primary(&cert.primary_key))
        .chain(cert.public_subkeys.iter().map(Component::Sub))
}

/// The component keys that may make signatures (D16): the primary key if its newest
/// self-signature allows signing (or, as on old keys, sets no key flags), and the subkeys whose
/// newest binding allows signing. A signing subkey's binding needs the subkey's back-signature
/// ([`clean`] checked it), so nobody can claim someone else's signing key as theirs.
pub(crate) fn signing_components(cert: &SignedPublicKey) -> impl Iterator<Item = Component<'_>> {
    let primary_signs = cert.primary_key.algorithm().can_sign()
        && primary_self_signature(cert).is_none_or(|s| !has_key_flags(s) || s.key_flags().sign());
    primary_signs
        .then_some(Component::Primary(&cert.primary_key))
        .into_iter()
        .chain(
            cert.public_subkeys
                .iter()
                .filter(|sk| {
                    sk.key.algorithm().can_sign()
                        && latest_binding(sk).is_some_and(|b| b.key_flags().sign())
                })
                .map(Component::Sub),
        )
}

/// The newest self-signature that says what the primary key is for.
fn primary_self_signature(cert: &SignedPublicKey) -> Option<&Signature> {
    latest(
        cert.details
            .direct_signatures
            .iter()
            .chain(active_users(cert).flat_map(|u| u.signatures.iter()))
            .filter(|s| is_certification(s) || s.typ() == Some(SignatureType::Key)),
    )
}

fn latest_binding(sk: &SignedPublicSubKey) -> Option<&Signature> {
    latest(
        sk.signatures
            .iter()
            .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding)),
    )
}

fn has_key_flags(sig: &Signature) -> bool {
    sig.config().is_some_and(|c| {
        c.hashed_subpackets
            .iter()
            .any(|p| matches!(p.data, SubpacketData::KeyFlags(_)))
    })
}

/// Why a signature that checks out mathematically still isn't accepted (D16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// Not a signature on a message or file: e.g. a certification of someone's key.
    NotOnAMessage,
    /// Made with MD5, SHA-1 or RIPEMD-160, or with an RSA key shorter than 2048 bits.
    Weak,
    /// Made by a key revoked as compromised (or with no reason given), or made after its owner
    /// stopped using it.
    Revoked,
    /// Made after the key (or its signing subkey) expired.
    KeyExpired,
    /// The signature's own expiry date has passed.
    SignatureExpired,
    /// Dated more than an hour in the future, before its key was made, or not dated at all.
    BadDate,
    /// More than one of the keys you have contains the key that made it.
    Ambiguous,
}

/// How far a signature may be dated in the future, for clocks that are a little off.
const CLOCK_SKEW: u32 = 60 * 60;

/// The checks a data signature must pass, after it verified with `key`, a component of `cert`
/// returned by [`signing_components`]. `now` is Unix seconds.
pub(crate) fn check_data_signature(
    sig: &Signature,
    cert: &SignedPublicKey,
    key: &Component<'_>,
    now: u32,
) -> Result<(), Rejection> {
    use pgp::crypto::hash::HashAlgorithm;
    if !matches!(sig.typ(), Some(SignatureType::Binary | SignatureType::Text)) {
        return Err(Rejection::NotOnAMessage);
    }
    if !matches!(sig.hash_alg(), Some(h) if !matches!(h, HashAlgorithm::Md5 | HashAlgorithm::Sha1 | HashAlgorithm::Ripemd160))
        || too_small(key.params())
    {
        return Err(Rejection::Weak);
    }
    let Some(made) = sig.created().map(|t| t.as_secs()) else {
        return Err(Rejection::BadDate);
    };
    if made > now.saturating_add(CLOCK_SKEW) || made < key.created() {
        return Err(Rejection::BadDate);
    }
    if let Some(d) = sig.signature_expiration_time().map(|d| d.as_secs())
        && d > 0
        && made.saturating_add(d) <= now
    {
        return Err(Rejection::SignatureExpired);
    }
    let sub_revocations = match key {
        Component::Primary(_) => &[][..],
        Component::Sub(sk) => &sk.signatures[..],
    };
    let revoked = cert
        .details
        .revocation_signatures
        .iter()
        .chain(
            sub_revocations
                .iter()
                .filter(|s| s.typ() == Some(SignatureType::SubkeyRevocation)),
        )
        .any(|r| revokes(r, made));
    if revoked {
        return Err(Rejection::Revoked);
    }
    if validity(cert).expires.is_some_and(|e| e <= made) {
        return Err(Rejection::KeyExpired);
    }
    if let Component::Sub(sk) = key
        && latest_binding(sk)
            .and_then(|b| expiry(sk.key.created_at().as_secs(), b))
            .is_some_and(|e| e <= made)
    {
        return Err(Rejection::KeyExpired);
    }
    Ok(())
}

/// Whether a revocation counts against a signature made at `made`: always if the key was
/// compromised or no (known) reason is given; if it was superseded or retired, only for
/// signatures made after that.
fn revokes(revocation: &Signature, made: u32) -> bool {
    use pgp::packet::RevocationCode;
    match revocation.revocation_reason_code() {
        Some(RevocationCode::KeySuperseded | RevocationCode::KeyRetired) => {
            revocation.created().is_none_or(|t| t.as_secs() <= made)
        }
        _ => true,
    }
}

/// An RSA key's size in bits (its modulus is serialized first, as an MPI).
/// Self-signatures (user IDs, subkeys, direct): never MD5 or RIPEMD-160, and SHA-1 only if
/// made before February 2023, as old keys still have them (Sequoia's standard policy; RFC 9580
/// §9.5). Revocations are kept whatever their hash: they only ever take trust away.
fn strong_self_signature(sig: &Signature) -> bool {
    use pgp::crypto::hash::HashAlgorithm;
    const SHA1_UNTIL: u32 = 1_675_209_600; // 2023-02-01
    match sig.hash_alg() {
        Some(HashAlgorithm::Md5 | HashAlgorithm::Ripemd160) | None => false,
        Some(HashAlgorithm::Sha1) => sig.created().is_some_and(|t| t.as_secs() < SHA1_UNTIL),
        Some(_) => true,
    }
}

/// RSA, DSA and ElGamal keys under 2048 bits: too small to sign or encrypt with (NIST
/// SP 800-131A). Elliptic-curve keys are never too small.
pub(crate) fn too_small(params: &PublicParams) -> bool {
    match params {
        // The first MPI (n or p) starts with its length in bits.
        PublicParams::RSA(_) | PublicParams::DSA(_) | PublicParams::Elgamal(_) => {
            pgp::ser::Serialize::to_bytes(params)
                .ok()
                .filter(|b| b.len() >= 2)
                .is_none_or(|b| u16::from_be_bytes([b[0], b[1]]).next_multiple_of(8) < 2048)
        }
        _ => false,
    }
}

fn rsa_bits(params: &PublicParams) -> Option<u16> {
    match params {
        PublicParams::RSA(_) => pgp::ser::Serialize::to_bytes(params)
            .ok()
            .filter(|b| b.len() >= 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]])),
        _ => None,
    }
}

pub fn fp_hex(fp: &Fingerprint) -> String {
    hex::encode_upper(fp.as_bytes())
}

/// Fingerprint in the familiar grouped form used by GnuPG and Thunderbird
/// (UX decision B): `08E3 887D EE4E E816 B69B  3495 21D1 20C0 4DEB 4FA9`.
pub fn group_hex(hex: &str) -> String {
    let groups: Vec<&str> = hex
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex is ascii"))
        .collect();
    if groups.len() == 10 {
        format!("{}  {}", groups[..5].join(" "), groups[5..].join(" "))
    } else {
        groups.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! validity_fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../testdata/gnupg/validity/",
                $name
            ))
        };
    }

    fn raw(bytes: &[u8]) -> SignedPublicKey {
        SignedPublicKey::from_reader_single(bytes).unwrap().0
    }

    /// Mid-2026; fixtures were made 2026-11-09 except "expired" (2020).
    const LATER: u32 = 1_900_000_000;

    #[test]
    fn third_party_certifications_are_dropped_not_fatal() {
        let original = raw(validity_fixture!("certified.asc"));
        // rPGP alone rejects the whole key because of the other person's certification.
        assert!(original.verify_bindings().is_err());
        let cert = load_cert(validity_fixture!("certified.asc")).unwrap();
        assert_eq!(cert.details.users.len(), 1);
        assert_eq!(
            cert.details.users[0].signatures.len(),
            1,
            "only the self-signature stays"
        );
        assert!(cert.verify_bindings().is_ok());
        assert_eq!(encryption_subkeys_at(&cert, LATER).len(), 1);
    }

    #[test]
    fn expired_keys() {
        let cert = load_cert(validity_fixture!("expired.asc")).unwrap();
        let v = validity(&cert);
        assert!(!v.retired && v.has_encryption_key);
        // 2020-06-01T00:00:00Z or later that day (GnuPG rounds to the end of the day).
        let june_2020 = 1_590_969_600;
        assert!(matches!(v.expires, Some(t) if (june_2020..june_2020 + 86_400).contains(&t)));
        assert_eq!(v.encryption_expires, v.expires);
        assert!(encryption_subkeys_at(&cert, LATER).is_empty());
        assert_eq!(
            encryption_subkeys_at(&cert, 1_580_000_000).len(),
            1,
            "valid in Jan 2020"
        );
    }

    #[test]
    fn revoked_keys() {
        let cert = load_cert(validity_fixture!("revoked.asc")).unwrap();
        let v = validity(&cert);
        assert!(v.retired);
        assert!(encryption_subkeys_at(&cert, LATER).is_empty());
    }

    #[test]
    fn valid_keys_never_expire() {
        let cert = load_cert(validity_fixture!("updated-new.asc")).unwrap();
        let v = validity(&cert);
        assert_eq!(
            v,
            Validity {
                retired: false,
                expires: None,
                has_encryption_key: true,
                encryption_expires: None
            }
        );
        assert_eq!(encryption_subkeys_at(&cert, LATER).len(), 2);
    }

    /// A software key shaped like a YubiKey key: Ed25519 primary that signs, Cv25519 subkey.
    fn software_key() -> pgp::composed::SignedSecretKey {
        use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
        let mut e = SubkeyParamsBuilder::default();
        e.key_type(KeyType::ECDH(
            pgp::crypto::ecc_curve::ECCCurve::Curve25519Legacy,
        ))
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false);
        let mut p = SecretKeyParamsBuilder::default();
        p.key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .can_encrypt(EncryptionCaps::None)
            .primary_user_id("Me <me@example.org>".into())
            .user_ids(vec!["Me <me@work.example>".into()])
            .subkeys(vec![e.build().unwrap()]);
        p.build().unwrap().generate(rand::thread_rng()).unwrap()
    }

    #[test]
    fn renewing_sets_and_extends_the_expiry() {
        let tsk = software_key();
        let cert = load_cert_checked(tsk.to_public_key()).unwrap();
        assert_eq!(validity(&cert).expires, None);

        let in_two_years = now() + 2 * 365 * 86_400;
        let renewed = renew(&cert, &tsk.primary_key, in_two_years).unwrap();
        let v = validity(&renewed);
        assert_eq!(v.expires, Some(in_two_years));
        assert_eq!(
            v.encryption_expires,
            Some(in_two_years),
            "the subkey is renewed too"
        );
        assert!(renewed.verify_bindings().is_ok());
        assert_eq!(renewed.details.users.len(), 2);
        assert_eq!(
            renewed.primary_key.fingerprint(),
            cert.primary_key.fingerprint()
        );
        // The primary user ID stays primary.
        let primary_kept = renewed.details.users.iter().any(|u| {
            latest(u.signatures.iter()).is_some_and(|s| s.is_primary())
                && String::from_utf8_lossy(u.id.id()).contains("me@example.org")
        });
        assert!(primary_kept);

        // Renewing again pushes it further; others merging the update get the new date.
        let later = in_two_years + 86_400;
        let again = renew(&renewed, &tsk.primary_key, later).unwrap();
        assert_eq!(validity(&again).expires, Some(later));
        assert_eq!(
            validity(&merge(&cert, &again).unwrap()).expires,
            Some(later)
        );

        // A key that isn't the primary can't renew; nor can a date in the past.
        let other = software_key();
        assert!(renew(&cert, &other.primary_key, in_two_years).is_err());
        assert!(renew(&cert, &tsk.primary_key, 1_000).is_err());
    }

    #[test]
    fn making_a_key_from_the_cards_keys() {
        // The software key stands in for a card: its main key signs, its subkey decrypts.
        let tsk = software_key();
        let original = load_cert_checked(tsk.to_public_key()).unwrap();
        let primary = original.primary_key.clone();
        let sub_fp = original.public_subkeys[0].key.fingerprint();
        let decryption = component_by_fingerprint(&original, sub_fp.as_bytes()).unwrap();
        let in_two_years = now() + 2 * 365 * 86_400;

        let made = make_key(
            primary.clone(),
            Some(decryption.clone()),
            None,
            "Ana Silva <ana@example.org>",
            in_two_years,
            &tsk.primary_key,
        )
        .unwrap();
        assert!(made.verify_bindings().is_ok());
        // The same key: same fingerprint, same encryption subkey.
        assert_eq!(made.primary_key.fingerprint(), primary.fingerprint());
        assert_eq!(made.public_subkeys[0].key.fingerprint(), sub_fp);
        assert_eq!(encryption_subkeys(&made).len(), 1);
        let users: Vec<String> = made
            .details
            .users
            .iter()
            .map(|u| u.id.as_str().unwrap_or_default().to_string())
            .collect();
        assert_eq!(users, ["Ana Silva <ana@example.org>"]);
        let v = validity(&made);
        assert_eq!(v.expires, Some(in_two_years));
        assert_eq!(v.encryption_expires, Some(in_two_years));
        // It round-trips as armored text, as setup stores it.
        let armored = made.to_armored_string(Default::default()).unwrap();
        assert_eq!(
            load_cert(armored.as_bytes()).unwrap().fingerprint(),
            primary.fingerprint()
        );

        // Only the main key can sign it, and it needs an email and a future expiry.
        let other = software_key();
        assert!(
            make_key(
                primary.clone(),
                None,
                None,
                "a@b.org",
                in_two_years,
                &other.primary_key
            )
            .is_err()
        );
        assert!(
            make_key(
                primary.clone(),
                None,
                None,
                "No email",
                in_two_years,
                &tsk.primary_key
            )
            .is_err()
        );
        assert!(make_key(primary, None, None, "a@b.org", now() - 1, &tsk.primary_key).is_err());
    }

    #[test]
    fn adding_and_retiring_emails() {
        let tsk = software_key();
        let cert = load_cert_checked(tsk.to_public_key()).unwrap();
        let emails = |c: &SignedPublicKey| -> Vec<String> {
            active_users(c)
                .filter_map(|u| crate::detect::split_user_id(&String::from_utf8_lossy(u.id.id())).1)
                .collect()
        };
        assert_eq!(emails(&cert), ["me@example.org", "me@work.example"]);

        let added = add_user_id(&cert, &tsk.primary_key, "Me <me@new.example>").unwrap();
        assert_eq!(emails(&added).len(), 3);
        assert!(added.verify_bindings().is_ok());
        assert!(add_user_id(&cert, &tsk.primary_key, "no email here").is_err());

        let retired = revoke_user_id(&added, &tsk.primary_key, "me@work.example").unwrap();
        assert_eq!(emails(&retired), ["me@example.org", "me@new.example"]);
        assert_eq!(
            retired.details.users.len(),
            3,
            "the address stays in the history"
        );
        assert!(retired.verify_bindings().is_ok());

        // Shared without the retired address or its revocation; still a valid key.
        let shared = without_retired(&retired);
        assert_eq!(shared.details.users.len(), 2);
        assert_eq!(emails(&shared), emails(&retired));
        assert!(shared.verify_bindings().is_ok());
        assert_eq!(without_retired(&cert).details.users.len(), 2);

        // Adding it again: the newest signature wins, so it's in use again.
        let back = add_user_id(&retired, &tsk.primary_key, "Me <me@work.example>").unwrap();
        assert_eq!(emails(&back).len(), 3);
        // Others merging the updates see the same.
        assert_eq!(emails(&merge(&cert, &retired).unwrap()).len(), 2);

        // The last address can't be retired; another key can't do any of this.
        let one = revoke_user_id(&retired, &tsk.primary_key, "me@new.example").unwrap();
        assert!(revoke_user_id(&one, &tsk.primary_key, "me@example.org").is_err());
        assert!(add_user_id(&cert, &software_key().primary_key, "X <x@y.org>").is_err());
        // Renewing keeps the new address's expiry in line.
        let renewed = renew(&back, &tsk.primary_key, now() + 86_400 * 400).unwrap();
        assert_eq!(emails(&renewed).len(), 3);
    }

    #[test]
    fn roles_and_sizes() {
        let tsk = software_key();
        let cert = load_cert_checked(tsk.to_public_key()).unwrap();
        assert_eq!(
            roles(&cert),
            (
                Some("EdDSA (Ed25519)".into()),
                Some("ECDH (Curve25519)".into())
            )
        );
        let rsa = load_cert(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/gnupg/rsa/public.asc"
        )))
        .unwrap();
        assert_eq!(
            roles(&rsa),
            (Some("RSA 3072".into()), Some("RSA 3072".into()))
        );
    }

    #[test]
    fn merging_a_newer_copy() {
        let old = load_cert(validity_fixture!("updated-old.asc")).unwrap();
        let new = load_cert(validity_fixture!("updated-new.asc")).unwrap();
        assert_eq!(old.public_subkeys.len(), 1);
        let merged = merge(&old, &new).unwrap();
        assert_eq!(merged.public_subkeys.len(), 2);
        assert_eq!(merged, merge(&new, &old).unwrap());
        // Nothing new: unchanged.
        assert_eq!(merge(&new, &new).unwrap(), new);
        // A revocation arriving in a refresh is kept.
        let other = load_cert(validity_fixture!("revoked.asc")).unwrap();
        assert!(merge(&old, &other).is_none(), "different keys don't merge");
    }

    #[test]
    fn grouping() {
        assert_eq!(
            group_hex("0123456789ABCDEF0123456789ABCDEF01234567"),
            "0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123 4567"
        );
        assert_eq!(group_hex("ABCD1234"), "ABCD 1234");
    }
}
