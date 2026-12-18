//! Swift-facing API of Lacre, generated with UniFFI.
//!
//! This crate only maps `lacre-core` types to FFI-friendly ones. No logic lives here, and no
//! user-facing wording either: Swift owns the copy (docs/UX.md).
//!
//! Functions here are synchronous and some block on the YubiKey (PC/SC). Call them off the main
//! actor.

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use lacre_core::keys::SignedPublicKey;
use lacre_core::{card, contacts, detect, email, keys, message, new_key, own_key};
use secrecy::SecretString;

uniffi::setup_scaffolding!();

/// Run `f` on its own thread with a large stack, so deeply nested input can't overflow it, and
/// return `fallback()` if it panics, instead of crashing the app (D20). For every function that
/// reads input from outside: messages, signatures, keys.
fn guarded<T: Send>(fallback: impl FnOnce() -> T, f: impl FnOnce() -> T + Send) -> T {
    const STACK: usize = 64 * 1024 * 1024;
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("lacre-input".into())
            .stack_size(STACK)
            .spawn_scoped(scope, f)
            .ok()
            .and_then(|thread| thread.join().ok())
    })
    .unwrap_or_else(fallback)
}

/// What a failed read reports.
const CRASHED: &str = "Lacre couldn't read this. It may be damaged or made to cause problems.";

fn damaged() -> OperationError {
    OperationError::Damaged {
        detail: CRASHED.into(),
    }
}

/// Version of the Rust core.
#[uniffi::export]
pub fn core_version() -> String {
    lacre_core::version().to_string()
}

/// Fingerprint in grouped form: `08E3 887D EE4E E816 B69B  3495 21D1 20C0 4DEB 4FA9`.
#[uniffi::export]
pub fn grouped_fingerprint(hex: String) -> String {
    keys::group_hex(&hex)
}

// ---------------------------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------------------------

/// What was dropped or pasted. Read-only: never decrypts, never touches the YubiKey.
#[uniffi::export]
pub fn detect(input: Vec<u8>) -> DetectedInput {
    guarded(
        || DetectedInput::Unrecognized,
        move || detect::detect(&input).into(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DetectedInput {
    /// Recipients are key IDs (16 hex digits) or fingerprints; all zeros means anonymous.
    Encrypted {
        recipients: Vec<String>,
        password_protected: bool,
        armored: bool,
    },
    /// `readable`: text with a signature you can read without Lacre.
    Signed {
        readable: bool,
        signer_fingerprints: Vec<String>,
    },
    DetachedSignature {
        signer_fingerprints: Vec<String>,
    },
    PublicKeys {
        keys: Vec<KeyInfo>,
    },
    PrivateKey,
    PlainText,
    Damaged {
        kind: BlockKind,
    },
    Unrecognized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BlockKind {
    Message,
    SignedMessage,
    Signature,
    PublicKey,
    PrivateKey,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeyInfo {
    pub fingerprint: String,
    pub user_ids: Vec<String>,
    pub name: Option<String>,
    pub email: Option<String>,
}

impl From<detect::Detected> for DetectedInput {
    fn from(d: detect::Detected) -> Self {
        use detect::Detected as D;
        match d {
            D::Encrypted {
                recipients,
                password,
                armored,
            } => DetectedInput::Encrypted {
                recipients,
                password_protected: password,
                armored,
            },
            D::Signed { cleartext, issuers } => DetectedInput::Signed {
                readable: cleartext,
                signer_fingerprints: issuers,
            },
            D::DetachedSignature { issuers } => DetectedInput::DetachedSignature {
                signer_fingerprints: issuers,
            },
            D::PublicKeys { keys } => DetectedInput::PublicKeys {
                keys: keys
                    .into_iter()
                    .map(|k| KeyInfo {
                        fingerprint: k.fingerprint,
                        user_ids: k.user_ids,
                        name: k.name,
                        email: k.email,
                    })
                    .collect(),
            },
            D::PrivateKey => DetectedInput::PrivateKey,
            D::PlainText => DetectedInput::PlainText,
            D::Damaged { kind } => DetectedInput::Damaged {
                kind: match kind {
                    detect::ArmorKind::Message => BlockKind::Message,
                    detect::ArmorKind::SignedMessage => BlockKind::SignedMessage,
                    detect::ArmorKind::Signature => BlockKind::Signature,
                    detect::ArmorKind::PublicKey => BlockKind::PublicKey,
                    detect::ArmorKind::PrivateKey => BlockKind::PrivateKey,
                },
            },
            D::Unrecognized => DetectedInput::Unrecognized,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// YubiKey
// ---------------------------------------------------------------------------------------------

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ScanError {
    #[error("the smart card service isn't available")]
    NoService,
    #[error("no smart card readers")]
    NoReaders,
    #[error("smart card service error: {detail}")]
    Other { detail: String },
}

impl From<card::reader::ScanError> for ScanError {
    fn from(e: card::reader::ScanError) -> Self {
        use card::reader::ScanError as E;
        match e {
            E::NoService => ScanError::NoService,
            E::NoReaders => ScanError::NoReaders,
            E::Other(detail) => ScanError::Other { detail },
        }
    }
}

// Values are serialized across the FFI boundary, so the in-memory size difference between
// variants doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ReaderState {
    Ready {
        reader: String,
        yubikey: YubiKeyInfo,
    },
    Busy {
        reader: String,
    },
    Empty {
        reader: String,
    },
    NotOpenPgp {
        reader: String,
    },
    Failed {
        reader: String,
        detail: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct YubiKeyInfo {
    /// e.g. `0006:12345678`
    pub ident: String,
    pub serial: u32,
    pub manufacturer: String,
    pub firmware: Option<String>,
    pub cardholder_name: Option<String>,
    pub url: Option<String>,
    /// The card's login data field; often an email address.
    pub login: Option<String>,
    pub signing: CardSlotInfo,
    pub decryption: CardSlotInfo,
    pub authentication: CardSlotInfo,
    pub signatures_made: Option<u32>,
    pub pin_attempts_left: u8,
    pub admin_pin_attempts_left: u8,
    /// The card wants the PIN before every signature.
    pub signing_pin_every_time: bool,
    /// Whether Lacre can set this device up (D8).
    pub set_up: SetUpCheck,
}

/// Can Lacre set this device up (D8)?
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SetUpCheck {
    /// An empty YubiKey 5 that Lacre can set up.
    Possible,
    NotYubiKey,
    OldFirmware,
    HasKeys,
    PinLocked,
    AdminPinLocked,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardSlotInfo {
    pub key: Option<CardKeyInfo>,
    pub touch: TouchPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CardKeyInfo {
    pub fingerprint: String,
    pub algorithm: String,
    pub created: Option<SystemTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TouchPolicy {
    NotSupported,
    Off,
    EveryUse,
    Cached,
    Unknown,
}

/// Scan all readers and read each YubiKey's status. Read-only (SELECT + GET DATA; no PIN).
/// Blocks briefly on PC/SC: call off the main actor.
#[uniffi::export]
pub fn scan_yubikeys() -> Result<Vec<ReaderState>, ScanError> {
    Ok(card::summaries()?
        .into_iter()
        .map(|s| match s {
            card::ReaderSummary::Ready { reader, status } => ReaderState::Ready {
                reader,
                yubikey: (*status).into(),
            },
            card::ReaderSummary::Busy { reader } => ReaderState::Busy { reader },
            card::ReaderSummary::Empty { reader } => ReaderState::Empty { reader },
            card::ReaderSummary::NotOpenPgp { reader } => ReaderState::NotOpenPgp { reader },
            card::ReaderSummary::Failed { reader, detail } => {
                ReaderState::Failed { reader, detail }
            }
        })
        .collect())
}

impl From<card::status::CardStatus> for YubiKeyInfo {
    fn from(s: card::status::CardStatus) -> Self {
        let set_up = match card::provision::eligibility(&s) {
            Ok(()) => SetUpCheck::Possible,
            Err(n) => n.into(),
        };
        YubiKeyInfo {
            ident: s.ident,
            serial: s.serial,
            manufacturer: s.manufacturer,
            firmware: s.firmware,
            cardholder_name: s.cardholder_name,
            url: s.url,
            login: s.login,
            signing: s.signing.into(),
            decryption: s.decryption.into(),
            authentication: s.authentication.into(),
            signatures_made: s.signatures_made,
            set_up,
            pin_attempts_left: s.pin_attempts_left,
            admin_pin_attempts_left: s.admin_pin_attempts_left,
            signing_pin_every_time: s.signing_pin_valid_once,
        }
    }
}

impl From<card::status::SlotStatus> for CardSlotInfo {
    fn from(s: card::status::SlotStatus) -> Self {
        use card::status::Touch;
        CardSlotInfo {
            key: s.key.map(|k| CardKeyInfo {
                fingerprint: k.fingerprint,
                algorithm: k.algorithm,
                created: k
                    .created
                    .map(|t| UNIX_EPOCH + Duration::from_secs(u64::from(t))),
            }),
            touch: match s.touch {
                Touch::NotSupported => TouchPolicy::NotSupported,
                Touch::Off => TouchPolicy::Off,
                Touch::EveryUse => TouchPolicy::EveryUse,
                Touch::Cached => TouchPolicy::Cached,
                Touch::Unknown(_) => TouchPolicy::Unknown,
            },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// PIN
// ---------------------------------------------------------------------------------------------

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PinChangeError {
    /// Nothing was sent.
    #[error("the PIN is locked")]
    Locked,
    /// Nothing was sent.
    #[error("PIN too short")]
    TooShort { min: u32 },
    /// Nothing was sent.
    #[error("PIN too long")]
    TooLong { max: u32 },
    /// The current PIN was wrong. `attempts_left == 0`: now locked.
    #[error("wrong PIN")]
    Wrong { attempts_left: u8 },
    #[error("YubiKey busy")]
    Busy,
    /// Unplugged, or a different YubiKey is plugged in.
    #[error("YubiKey not found")]
    NotFound,
    #[error("card error: {detail}")]
    Other { detail: String },
}

/// Change the user PIN on the YubiKey `ident`: exactly one attempt, after reading the counter.
/// The caller has asked the user to confirm and checked the new PIN was typed twice the same.
/// Blocks on the YubiKey: call off the main actor.
#[uniffi::export]
pub fn change_pin(ident: String, current: String, new: String) -> Result<(), PinChangeError> {
    // Into zeroize-on-drop wrappers straight away.
    let current = SecretString::from(current);
    let new = SecretString::from(new);
    let _one = card::reader::one_at_a_time().map_err(open_error)?;
    let mut c = card::reader::open_one(Some(&ident)).map_err(open_error)?;
    let mut tx = c.transaction().map_err(|e| PinChangeError::Other {
        detail: e.to_string(),
    })?;
    card::pin::change_once(&mut tx, current, new).map_err(|e| {
        use card::pin::PinError as E;
        match e {
            E::Locked => PinChangeError::Locked,
            E::TooShort { min } => PinChangeError::TooShort { min: min as u32 },
            E::TooLong { max } => PinChangeError::TooLong { max: max as u32 },
            E::Wrong { attempts_left } => PinChangeError::Wrong { attempts_left },
            E::Card(detail) => PinChangeError::Other { detail },
        }
    })
}

fn open_error(e: card::reader::OpenError) -> PinChangeError {
    use card::reader::OpenError as E;
    match e {
        E::Busy => PinChangeError::Busy,
        E::NoCard | E::NotFound(_) | E::Scan(card::reader::ScanError::NoReaders) => {
            PinChangeError::NotFound
        }
        e => PinChangeError::Other {
            detail: e.to_string(),
        },
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum LockError {
    #[error("YubiKey busy")]
    Busy,
    #[error("YubiKey not plugged in")]
    NotFound,
    #[error("{detail}")]
    Other { detail: String },
}

/// Make the YubiKey in `reader` forget an earlier PIN entry (like unplugging it). Changes
/// nothing stored on the card. Blocks briefly: call off the main actor.
#[uniffi::export]
pub fn lock_yubikey(reader: String) -> Result<(), LockError> {
    use card::reader::LockError as E;
    card::reader::lock(&reader).map_err(|e| match e {
        E::Busy => LockError::Busy,
        E::Gone | E::Scan(card::reader::ScanError::NoReaders) => LockError::NotFound,
        e => LockError::Other {
            detail: e.to_string(),
        },
    })
}

// ---------------------------------------------------------------------------------------------
// Setting up an empty YubiKey (D8)
// ---------------------------------------------------------------------------------------------

/// A key made by Lacre, ready for an empty YubiKey (from `MacKey::for_yubikey`). Its secret keys stay in Rust: Swift holds only
/// this handle, and they are zeroized when the last handle goes.
#[derive(Debug, uniffi::Object)]
pub struct NewKey {
    key: new_key::NewKey,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NewKeyError {
    /// The email isn't an email address.
    #[error("not an email address")]
    NotAnEmail,
    #[error("{detail}")]
    Other { detail: String },
}

#[uniffi::export]
impl NewKey {
    /// The public key, armored.
    pub fn public_key(&self) -> Result<String, NewKeyError> {
        self.key
            .public_key_armored()
            .map_err(|e| NewKeyError::Other {
                detail: e.to_string(),
            })
    }
}

impl From<card::provision::NotEligible> for SetUpCheck {
    fn from(n: card::provision::NotEligible) -> Self {
        use card::provision::NotEligible as N;
        match n {
            N::NotYubiKey => SetUpCheck::NotYubiKey,
            N::OldFirmware => SetUpCheck::OldFirmware,
            N::HasKeys => SetUpCheck::HasKeys,
            N::PinLocked => SetUpCheck::PinLocked,
            N::AdminPinLocked => SetUpCheck::AdminPinLocked,
        }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SetUpError {
    /// The current Admin PIN was wrong; nothing was written. `attempts_left == 0`: now locked.
    #[error("wrong Admin PIN")]
    WrongAdminPin { attempts_left: u8 },
    /// Nothing was sent.
    #[error("Admin PIN locked")]
    AdminPinLocked,
    /// Nothing was sent.
    #[error("Admin PIN too short")]
    AdminPinTooShort { min: u32 },
    /// Nothing was sent.
    #[error("Admin PIN too long")]
    AdminPinTooLong { max: u32 },
    /// The YubiKey can't be set up (any more); nothing was written.
    #[error("can't set up this YubiKey")]
    NotPossible { reason: SetUpCheck },
    #[error("YubiKey busy")]
    Busy,
    /// Unplugged, or a different YubiKey.
    #[error("YubiKey not found")]
    NotFound,
    /// The YubiKey may now hold part of the key.
    #[error("{detail}")]
    Partial { detail: String },
    /// The keys are on the YubiKey; the Admin PIN is unchanged.
    #[error("{detail}")]
    AdminPinNotChanged { detail: String },
    /// Unlocking the PIN: the new PIN is too short. Nothing was sent.
    #[error("PIN too short")]
    NewPinTooShort { min: u32 },
    /// Unlocking the PIN: the new PIN is too long. Nothing was sent.
    #[error("PIN too long")]
    NewPinTooLong { max: u32 },
    /// Erasing to restore started but didn't finish.
    #[error("{detail}")]
    Unfinished { detail: String },
    /// Nothing was written.
    #[error("{detail}")]
    Other { detail: String },
}

fn set_up_error(e: card::provision::ProvisionError) -> SetUpError {
    use card::pin::PinError as P;
    use card::provision::ProvisionError as E;
    use card::reader::OpenError as O;
    match e {
        E::AdminPin(P::Wrong { attempts_left }) => SetUpError::WrongAdminPin { attempts_left },
        E::AdminPin(P::Locked) => SetUpError::AdminPinLocked,
        E::AdminPin(P::TooShort { min }) => SetUpError::AdminPinTooShort { min: min as u32 },
        E::AdminPin(P::TooLong { max }) => SetUpError::AdminPinTooLong { max: max as u32 },
        E::AdminPin(P::Card(detail)) | E::Card(detail) => SetUpError::Other { detail },
        E::NotEligible(n) => SetUpError::NotPossible { reason: n.into() },
        E::Open(O::Busy) => SetUpError::Busy,
        E::Open(O::NoCard | O::NotFound(_) | O::Scan(card::reader::ScanError::NoReaders)) => {
            SetUpError::NotFound
        }
        E::Open(e) => SetUpError::Other {
            detail: e.to_string(),
        },
        E::Partial(detail) => SetUpError::Partial { detail },
        E::AdminPinNotChanged(detail) => SetUpError::AdminPinNotChanged { detail },
        E::NewPin(P::TooShort { min }) => SetUpError::NewPinTooShort { min: min as u32 },
        E::NewPin(P::TooLong { max }) => SetUpError::NewPinTooLong { max: max as u32 },
        E::EraseUnfinished(detail) => SetUpError::Unfinished { detail },
        e @ (E::YourKey | E::AdminPinNeeded | E::NotThisKey | E::NewPin(_)) => SetUpError::Other {
            detail: e.to_string(),
        },
    }
}

/// Put `key` on the empty YubiKey `ident` and change its Admin PIN: one Admin PIN attempt.
/// The caller changed the user PIN before (`change_pin`) and asked the user to confirm.
/// Blocks on the YubiKey: call off the main actor.
#[uniffi::export]
pub fn set_up_yubikey(
    ident: String,
    key: Arc<NewKey>,
    admin_pin: String,
    new_admin_pin: String,
) -> Result<(), SetUpError> {
    let admin_pin = SecretString::from(admin_pin);
    let new_admin_pin = SecretString::from(new_admin_pin);
    card::provision::set_up(&ident, &key.key, admin_pin, new_admin_pin).map_err(set_up_error)
}

/// Change the Admin PIN of the YubiKey `ident`: one attempt, after reading the counter. The
/// caller has asked the user to confirm and checked the new PIN was typed twice the same.
/// Blocks on the YubiKey: call off the main actor.
#[uniffi::export]
pub fn change_admin_pin(ident: String, current: String, new: String) -> Result<(), SetUpError> {
    let current = SecretString::from(current);
    let new = SecretString::from(new);
    card::provision::change_admin_pin(&ident, current, new).map_err(set_up_error)
}

/// Unlock the locked PIN of the YubiKey `ident` with its Admin PIN, and set `new_pin` (D9):
/// one Admin PIN attempt, after reading the counter. The caller checked the new PIN was typed
/// twice the same. Blocks on the YubiKey: call off the main actor.
#[uniffi::export]
pub fn unlock_pin(ident: String, admin_pin: String, new_pin: String) -> Result<(), SetUpError> {
    let admin_pin = SecretString::from(admin_pin);
    let new_pin = SecretString::from(new_pin);
    card::provision::unlock_pin(&ident, admin_pin, new_pin).map_err(set_up_error)
}

/// Erase your own YubiKey `ident` so `key` can be put back on it (D9): only when it holds
/// exactly `key` and its Admin PIN is locked. `key` comes from the recovery phrase the user
/// just typed. The caller has asked the user to confirm. Blocks on the YubiKey: call off the
/// main actor.
#[uniffi::export]
pub fn erase_to_restore(ident: String, key: Arc<NewKey>) -> Result<(), SetUpError> {
    card::provision::erase_to_restore(&ident, &key.key).map_err(set_up_error)
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum EraseError {
    /// The Admin PIN was wrong; nothing was erased. `attempts_left == 0`: now locked, and the
    /// YubiKey can be erased without it.
    #[error("wrong Admin PIN")]
    WrongAdminPin { attempts_left: u8 },
    /// Nothing was sent: erase without the Admin PIN.
    #[error("Admin PIN locked")]
    AdminPinLocked,
    /// Nothing was sent.
    #[error("Admin PIN too short")]
    AdminPinTooShort { min: u32 },
    /// Nothing was sent.
    #[error("Admin PIN too long")]
    AdminPinTooLong { max: u32 },
    /// Only YubiKeys are erased. Nothing was sent.
    #[error("not a YubiKey")]
    NotYubiKey,
    /// It holds your key. Nothing was sent.
    #[error("this YubiKey holds your key")]
    YourKey,
    #[error("YubiKey busy")]
    Busy,
    /// Unplugged, or a different YubiKey.
    #[error("YubiKey not found")]
    NotFound,
    /// Erasing started but didn't finish.
    #[error("{detail}")]
    Unfinished { detail: String },
    /// Nothing was erased.
    #[error("{detail}")]
    Other { detail: String },
}

/// Erase the OpenPGP keys of the YubiKey `ident` for good; its PIN and Admin PIN go back to
/// 123456 and 12345678 (D8). `admin_pin`: typed once by the user, `None` only when the Admin
/// PIN is locked. `own_key`: your public key, if Lacre is set up: a YubiKey that holds it is
/// never erased (see `card::provision::holds_your_key`). The caller has asked the user to confirm.
/// Blocks on the YubiKey: call off the main actor.
#[uniffi::export]
pub fn erase_yubikey(
    ident: String,
    admin_pin: Option<String>,
    own_key: Option<String>,
) -> Result<(), EraseError> {
    use card::pin::PinError as P;
    use card::provision::ProvisionError as E;
    use card::reader::OpenError as O;
    let holds_yours = |s: &card::status::CardStatus| {
        card::provision::holds_your_key(s, own_key.as_deref().map(str::as_bytes))
    };
    card::provision::erase(&ident, admin_pin.map(SecretString::from), holds_yours).map_err(|e| {
        match e {
            E::AdminPin(P::Wrong { attempts_left }) => EraseError::WrongAdminPin { attempts_left },
            E::AdminPin(P::Locked) => EraseError::AdminPinLocked,
            E::AdminPin(P::TooShort { min }) => EraseError::AdminPinTooShort { min: min as u32 },
            E::AdminPin(P::TooLong { max }) => EraseError::AdminPinTooLong { max: max as u32 },
            E::NotEligible(_) => EraseError::NotYubiKey,
            E::YourKey => EraseError::YourKey,
            E::Open(O::Busy) => EraseError::Busy,
            E::Open(O::NoCard | O::NotFound(_) | O::Scan(card::reader::ScanError::NoReaders)) => {
                EraseError::NotFound
            }
            E::EraseUnfinished(detail) => EraseError::Unfinished { detail },
            e => EraseError::Other {
                detail: e.to_string(),
            },
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Your own key (setup)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OwnKeyInfo {
    pub fingerprint: String,
    pub name: Option<String>,
    pub email: Option<String>,
    /// Public parts only, armored: safe to store and share.
    pub armored: String,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum OwnKeyError {
    #[error("not a public key")]
    NotAKey,
    #[error("a private key")]
    PrivateKey,
    #[error("doesn't belong to this YubiKey")]
    NotThisYubiKey,
    #[error("the YubiKey has no keys")]
    NoCardKeys,
    #[error("{detail}")]
    Other { detail: String },
}

/// Check that `data` (a downloaded or dropped key file) is the public key for a YubiKey with
/// these key fingerprints, and return it. Pure computation; no network, no YubiKey.
#[uniffi::export]
pub fn match_own_key(
    data: Vec<u8>,
    card_fingerprints: Vec<String>,
) -> Result<OwnKeyInfo, OwnKeyError> {
    guarded(
        || Err(OwnKeyError::NotAKey),
        move || {
            let fps: Vec<&str> = card_fingerprints.iter().map(String::as_str).collect();
            own_key::match_own_key(&data, &fps)
                .map(|k| OwnKeyInfo {
                    fingerprint: k.fingerprint,
                    name: k.name,
                    email: k.email,
                    armored: k.armored,
                })
                .map_err(|e| {
                    use own_key::OwnKeyError as E;
                    match e {
                        E::NotAKey => OwnKeyError::NotAKey,
                        E::PrivateKey => OwnKeyError::PrivateKey,
                        E::NotThisYubiKey => OwnKeyError::NotThisYubiKey,
                        E::NoCardKeys => OwnKeyError::NoCardKeys,
                        E::Export(detail) => OwnKeyError::Other { detail },
                    }
                })
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeySource {
    YubiKeyLink,
    KeysOpenpgpOrg,
    EmailDomain,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeyLookup {
    pub url: String,
    pub source: KeySource,
}

/// Where to look for the user's key, in the fixed order (UX §2). Swift fetches each URL in turn
/// and passes the bytes to `match_own_key`.
#[uniffi::export]
pub fn key_lookup_plan(
    card_url: Option<String>,
    card_fingerprints: Vec<String>,
    email: Option<String>,
) -> Vec<KeyLookup> {
    let fps: Vec<&str> = card_fingerprints.iter().map(String::as_str).collect();
    own_key::lookup_plan(card_url.as_deref(), &fps, email.as_deref())
        .into_iter()
        .map(key_lookup)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------------------------
//
// Keys cross the boundary as armored text: `own_key` is the user's public key from setup,
// `contacts` the contacts' keys. Results refer to contacts by their index in that list.

/// Told about YubiKey moments while an operation runs (on a background thread).
#[uniffi::export(with_foreign)]
pub trait YubiKeyPrompts: Send + Sync {
    /// The YubiKey is waiting for a touch (its light blinks).
    fn touch_needed(&self);
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Signer {
    You,
    Contact { index: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SignatureResult {
    NotSigned,
    Good {
        signer: Signer,
        key_fingerprint: String,
        created: Option<SystemTime>,
    },
    /// The signature checks out with `signer`'s signing key but isn't accepted (D16).
    Rejected {
        signer: Signer,
        key_fingerprint: String,
        created: Option<SystemTime>,
        reason: SignatureProblem,
    },
    /// The message was changed after it was signed (or the signature is broken).
    Bad {
        signer: Option<Signer>,
    },
    /// Signed by someone who isn't in your contacts.
    UnknownSigner {
        issuers: Vec<String>,
        created: Option<SystemTime>,
    },
}

/// Why a signature that checks out isn't accepted (D16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SignatureProblem {
    /// Not a signature on a message or file (e.g. a certification of someone's key).
    NotOnAMessage,
    /// MD5, SHA-1 or RIPEMD-160, or an RSA key under 2048 bits.
    Weak,
    /// The key was revoked as compromised (or with no reason), or the signature was made after
    /// its owner stopped using it.
    Revoked,
    /// Made after the key expired.
    KeyExpired,
    /// The signature itself has expired.
    SignatureExpired,
    /// Dated in the future, before the key was made, or not dated.
    BadDate,
    /// More than one known key contains the key that made it.
    Ambiguous,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OpenedMessage {
    pub text: Vec<u8>,
    /// For files: the name stored inside, made safe (no folders).
    pub file_name: Option<String>,
    pub signature: SignatureResult,
    /// For `recheck_signature` (e.g. after adding the signer as a contact).
    pub signatures: Vec<Vec<u8>>,
    /// Set when the message is an email: show this instead of `text`, which then holds the
    /// signed bytes, for `recheck_signature`.
    pub email: Option<EmailContent>,
    /// Set when the message is an archive (several files, or a message with files; D18): show
    /// this instead of `text`, which holds the archive.
    pub archive: Option<ArchiveContent>,
}

/// What an archive holds: its message (`Message.txt`) and its files.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ArchiveContent {
    pub text: Option<String>,
    /// Names safe to suggest when saving (no folders, no duplicates).
    pub files: Vec<EmailAttachment>,
}

impl From<lacre_core::archive::Contents> for ArchiveContent {
    fn from(c: lacre_core::archive::Contents) -> Self {
        Self {
            text: c.text,
            files: c
                .files
                .into_iter()
                .map(|(name, data)| EmailAttachment {
                    name,
                    data,
                    decrypted: false,
                })
                .collect(),
        }
    }
}

/// An archive, if `content` is one and isn't an email.
fn archive_in(content: &[u8], email: &Option<EmailContent>) -> Option<ArchiveContent> {
    email
        .is_none()
        .then(|| lacre_core::archive::read(content).map(Into::into))
        .flatten()
}

/// An email to show (UX §3.3a). Its text is plain text: HTML was turned into text.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EmailContent {
    pub subject: Option<String>,
    pub from: Vec<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub date: Option<SystemTime>,
    pub text: String,
    pub attachments: Vec<EmailAttachment>,
    /// The subject and addresses came from inside what was encrypted or signed. Otherwise
    /// they came with the email as it arrived, and anyone could have changed them.
    pub protected_headers: bool,
    /// The attachments came with the email, outside what was encrypted or signed.
    pub outside_attachments: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EmailAddress {
    pub name: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EmailAttachment {
    /// Safe to suggest when saving (no folders).
    pub name: String,
    pub data: Vec<u8>,
    /// It came encrypted on its own next to the email's text (inline PGP, as Mailvelope sends
    /// files), and Lacre decrypted it with the text.
    #[uniffi(default = false)]
    pub decrypted: bool,
}

impl From<email::Email> for EmailContent {
    fn from(e: email::Email) -> Self {
        let list = |l: Vec<email::Mailbox>| {
            l.into_iter()
                .map(|m| EmailAddress {
                    name: m.name,
                    email: m.email,
                })
                .collect()
        };
        EmailContent {
            subject: e.subject,
            from: list(e.from),
            to: list(e.to),
            cc: list(e.cc),
            date: e
                .date
                .and_then(|t| u64::try_from(t).ok())
                .map(|t| UNIX_EPOCH + Duration::from_secs(t)),
            protected_headers: e.protected_headers,
            outside_attachments: e.outside_attachments,
            // Copied out for Swift; the core's copies are zeroized when `e` drops.
            text: e.text.to_string(),
            attachments: e
                .attachments
                .into_iter()
                .map(|a| EmailAttachment {
                    name: a.name,
                    data: a.data.to_vec(),
                    decrypted: false,
                })
                .collect(),
        }
    }
}

/// Who an encrypted message is for, checked before asking for the PIN.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Incoming {
    ForYou,
    /// For each recipient, the contact it belongs to, if known.
    NotForYou {
        recipients: Vec<Option<u32>>,
    },
    NotEncrypted,
    Damaged,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum OperationError {
    #[error("wrong PIN")]
    WrongPin { attempts_left: u8 },
    /// Nothing was sent.
    #[error("PIN locked")]
    PinLocked,
    /// Nothing was sent.
    #[error("PIN too short")]
    PinTooShort { min: u32 },
    /// Nothing was sent.
    #[error("PIN too long")]
    PinTooLong { max: u32 },
    #[error("YubiKey busy")]
    Busy,
    /// Unplugged, or a different YubiKey.
    #[error("YubiKey not found")]
    NotFound,
    /// The YubiKey's key isn't part of your key.
    #[error("YubiKey key mismatch")]
    KeyMismatch,
    #[error("not touched in time")]
    TouchTimeout,
    /// The YubiKey wants the PIN before every signature, and this needs several. Nothing was sent.
    #[error("PIN needed before every signature")]
    PinEverySignature,
    /// The message is damaged, changed or unsupported.
    #[error("{detail}")]
    Damaged { detail: String },
    #[error("{detail}")]
    Other { detail: String },
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MessageError {
    #[error("{detail}")]
    Damaged { detail: String },
}

/// Is this encrypted message for the YubiKey? No PIN, no YubiKey: uses your public key.
#[uniffi::export]
pub fn check_recipients(
    input: Vec<u8>,
    own_key: String,
    card_decryption_fingerprint: String,
    contacts: Vec<String>,
) -> Incoming {
    guarded(
        || Incoming::Damaged,
        move || {
            let Ok(own) = keys::load_cert(own_key.as_bytes()) else {
                return Incoming::ForYou; // The operation itself will report the problem.
            };
            // The YubiKey's decryption key if known; otherwise any of your encryption keys (a backup
            // YubiKey may hold a different subkey of your key).
            let card = hex::decode(&card_decryption_fingerprint)
                .ok()
                .and_then(|fp| keys::component_by_fingerprint(&own, &fp));
            let candidates: Vec<_> = match card {
                Some(k) => vec![k],
                None => keys::encryption_components(&own),
            };
            let input = email::message_to_decrypt(&input);
            let mut result = Err(message::PrepareError::NotEncrypted);
            for ours in &candidates {
                result = message::prepare_decryption(&input[..], ours).map(|_| ());
                if result.is_ok() {
                    break;
                }
            }
            if candidates.is_empty() {
                return Incoming::ForYou; // The operation itself will report the problem.
            }
            match result {
                Ok(()) => Incoming::ForYou,
                Err(message::PrepareError::NotForUs(ids)) => {
                    let (certs, index) = parse_keys(&contacts);
                    Incoming::NotForYou {
                        recipients: contacts::owners_of(&ids, &certs)
                            .into_iter()
                            .map(|o| o.map(|i| index[i]))
                            .collect(),
                    }
                }
                Err(message::PrepareError::NotEncrypted) => Incoming::NotEncrypted,
                Err(message::PrepareError::Parse(_)) => Incoming::Damaged,
            }
        },
    )
}

/// Decrypt on the YubiKey `ident`: one PIN attempt, then the YubiKey is locked again.
/// Blocks (PIN, touch): call off the main actor.
#[uniffi::export]
pub fn decrypt_message(
    ident: String,
    pin: String,
    input: Vec<u8>,
    own_key: String,
    contacts: Vec<String>,
    prompts: Arc<dyn YubiKeyPrompts>,
) -> Result<OpenedMessage, OperationError> {
    guarded(
        || Err(damaged()),
        move || {
            let pin = SecretString::from(pin);
            let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
            let (signers, index) = signers(&own, &contacts);
            let touch = move || prompts.touch_needed();
            let req = card::ops::Request {
                ident: &ident,
                pin,
                touch: &touch,
            };
            let message = email::message_to_decrypt(&input);
            let files = inline_files(&input);
            let (out, decrypted) = card::ops::decrypt_email(req, &message, &files, &own, &signers)
                .map_err(op_error)?;
            let mut opened = opened_message(out, &input, &signers, &index);
            with_decrypted_files(&mut opened, decrypted);
            Ok(opened)
        },
    )
}

/// The files next to an inline-PGP email's text, to decrypt with it (`with_decrypted_files`).
fn inline_files(input: &[u8]) -> Vec<Vec<u8>> {
    email::inline_attachments(input)
        .into_iter()
        .map(|a| a.data.to_vec())
        .collect()
}

/// An inline-PGP email's files, in place of the encrypted ones (`decrypted`, in the same
/// order as the email's attachments): named as stored in them, else without `.pgp`, `.gpg` or
/// `.asc`. Files that weren't encrypted to you stay as they came.
fn with_decrypted_files(opened: &mut OpenedMessage, decrypted: Vec<Option<message::Decrypted>>) {
    let Some(email) = opened.email.as_mut().filter(|e| e.outside_attachments) else {
        return;
    };
    if email.attachments.len() != decrypted.len() {
        return;
    }
    for (file, out) in email.attachments.iter_mut().zip(decrypted) {
        let Some(out) = out else { continue };
        file.name = out.file_name.clone().unwrap_or_else(|| {
            let lower = file.name.to_lowercase();
            [".pgp", ".gpg", ".asc"]
                .iter()
                .find(|ext| lower.ends_with(*ext) && lower.len() > ext.len())
                .map(|ext| file.name[..file.name.len() - ext.len()].to_string())
                .unwrap_or_else(|| file.name.clone())
        });
        // Copied out for Swift; the core's copy is zeroized when `out` drops.
        file.data = out.plaintext.to_vec();
        file.decrypted = true;
    }
}

/// What Swift shows for a decrypted message: an email's text, or an inner signature.
/// `email` with its inner headers used as far as `signature` allows (`Email::settle_headers`).
fn settled(mut email: email::Email, signature: &message::SignatureCheck) -> email::Email {
    email.settle_headers(matches!(signature, message::SignatureCheck::Good { .. }));
    email
}

fn opened_message(
    out: message::Decrypted,
    input: &[u8],
    signers: &[SignedPublicKey],
    index: &[Signer],
) -> OpenedMessage {
    let mut opened = OpenedMessage {
        // Copied out for Swift; the core's copy is zeroized when `out` drops.
        text: out.plaintext.to_vec(),
        file_name: out.file_name,
        signature: signature_result(out.signature.clone(), index),
        signatures: out.signatures,
        email: email::decrypted(input, &out.plaintext).map(|e| settled(e, &out.signature).into()),
        archive: None,
    };
    opened.archive = archive_in(&opened.text, &opened.email);
    // An email signed on its own, then encrypted as a whole: show only what was signed.
    if out.signature == message::SignatureCheck::NotSigned
        && let Some((email, inner)) = email::check_inner_signature(input, &out.plaintext, signers)
    {
        opened.email = Some(settled(email, &inner.signature).into());
        opened.signature = signature_result(inner.signature, index);
        opened.text = inner.signed;
        opened.signatures = inner.signatures;
        opened.archive = None;
    }
    opened
}

/// With `encrypt`: encrypt `text` to `recipients` and you (just you if there are none),
/// signed on the YubiKey `ident`. Without: sign it as readable text. One PIN attempt, then the
/// YubiKey is locked again. Blocks (PIN, touch): call off the main actor.
#[uniffi::export]
pub fn write_message(
    ident: String,
    pin: String,
    text: String,
    own_key: String,
    recipients: Vec<String>,
    encrypt: bool,
    prompts: Arc<dyn YubiKeyPrompts>,
) -> Result<String, OperationError> {
    let pin = SecretString::from(pin);
    let text = zeroize::Zeroizing::new(text);
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let mut to = Vec::with_capacity(recipients.len());
    for r in &recipients {
        to.push(keys::load_cert(r.as_bytes()).map_err(other)?);
    }
    let touch = move || prompts.touch_needed();
    let req = card::ops::Request {
        ident: &ident,
        pin,
        touch: &touch,
    };
    card::ops::encrypt_and_sign(req, &text, &own, &to, encrypt).map_err(op_error)
}

/// A change to your own key (My Key).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum MyKeyEdit {
    Renew {
        expires_at: SystemTime,
    },
    /// "Name <email>".
    AddEmail {
        user_id: String,
    },
    StopUsingEmail {
        email: String,
    },
}

/// Make your public key from the keys on the YubiKey `ident`, for `user_id` ("Name <email>"),
/// valid until `expires_at`: for setup, when your key can't be found (D12). One PIN attempt.
/// Returns the key, armored. Blocks (PIN, touch): call off the main actor.
#[uniffi::export]
pub fn make_my_key(
    ident: String,
    pin: String,
    user_id: String,
    expires_at: SystemTime,
    prompts: Arc<dyn YubiKeyPrompts>,
) -> Result<String, OperationError> {
    let pin = SecretString::from(pin);
    let expires_at = expires_at
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(u64::from(u32::MAX)) as u32)
        .map_err(other)?;
    let touch = move || prompts.touch_needed();
    let req = card::ops::Request {
        ident: &ident,
        pin,
        touch: &touch,
    };
    let made = card::ops::make_own_key(req, &user_id, expires_at).map_err(op_error)?;
    made.to_armored_string(pgp::composed::ArmorOptions::default())
        .map_err(other)
}

/// Change your key, signing on the YubiKey `ident` (its signing key must be your main key).
/// One PIN attempt. Returns your updated public key, armored.
#[uniffi::export]
pub fn edit_my_key(
    ident: String,
    pin: String,
    own_key: String,
    edit: MyKeyEdit,
    prompts: Arc<dyn YubiKeyPrompts>,
) -> Result<String, OperationError> {
    let pin = SecretString::from(pin);
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let edit = key_edit(edit)?;
    let touch = move || prompts.touch_needed();
    let req = card::ops::Request {
        ident: &ident,
        pin,
        touch: &touch,
    };
    let updated = card::ops::edit_own_key(req, &own, &edit).map_err(op_error)?;
    updated
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .map_err(other)
}

fn key_edit(edit: MyKeyEdit) -> Result<card::ops::KeyEdit, OperationError> {
    Ok(match edit {
        MyKeyEdit::Renew { expires_at } => card::ops::KeyEdit::Renew(unix(expires_at)?),
        MyKeyEdit::AddEmail { user_id } => card::ops::KeyEdit::AddUserId(user_id),
        MyKeyEdit::StopUsingEmail { email } => card::ops::KeyEdit::RevokeUserId(email),
    })
}

fn unix(time: SystemTime) -> Result<u32, OperationError> {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(u64::from(u32::MAX)) as u32)
        .map_err(other)
}

// ---------------------------------------------------------------------------------------------
// A key on this Mac (D10)
// ---------------------------------------------------------------------------------------------

/// A key kept on this Mac, made from its recovery secret (24-word phrase). Swift keeps the
/// secret locked by the Secure Enclave and makes one of these per operation, after Touch ID;
/// the secret is zeroized when the last handle goes.
#[derive(Debug, uniffi::Object)]
pub struct MacKey {
    recovery: lacre_core::mac_key::Recovery,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PhraseError {
    #[error("wrong number of words")]
    WordCount { count: u32 },
    /// `position` counts from 1.
    #[error("unknown word")]
    UnknownWord { position: u32, word: String },
    /// Real words that don't fit together: one is wrong or out of place.
    #[error("mistyped")]
    Mistyped,
}

/// A key on this Mac from its stored secret (32 bytes); `None` if it isn't one.
#[uniffi::export]
pub fn mac_key_from_secret(secret: Vec<u8>) -> Option<Arc<MacKey>> {
    let secret = zeroize::Zeroizing::new(secret);
    lacre_core::mac_key::Recovery::from_secret(&secret)
        .map(|recovery| Arc::new(MacKey { recovery }))
}

#[uniffi::export]
impl MacKey {
    /// A new key, created now.
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        Arc::new(MacKey {
            recovery: lacre_core::mac_key::Recovery::generate(),
        })
    }

    /// The key from its recovery phrase, as typed or pasted.
    #[uniffi::constructor]
    pub fn from_phrase(phrase: String) -> Result<Arc<Self>, PhraseError> {
        use lacre_core::mac_key::PhraseError as E;
        let phrase = zeroize::Zeroizing::new(phrase);
        lacre_core::mac_key::Recovery::from_phrase(&phrase)
            .map(|recovery| Arc::new(MacKey { recovery }))
            .map_err(|e| match e {
                E::WordCount { count } => PhraseError::WordCount {
                    count: count as u32,
                },
                E::UnknownWord { position, word } => PhraseError::UnknownWord {
                    position: position as u32,
                    word,
                },
                E::Mistyped => PhraseError::Mistyped,
            })
    }

    /// The secret, for Swift to lock with the Secure Enclave.
    pub fn secret(&self) -> Vec<u8> {
        self.recovery.secret().to_vec()
    }

    /// The 24-word recovery phrase, separated by spaces.
    pub fn phrase(&self) -> String {
        self.recovery.phrase().to_string()
    }

    /// Fingerprints of the main key and the encryption subkey (to match your public key).
    pub fn fingerprints(&self) -> Vec<String> {
        self.recovery
            .fingerprints()
            .map(|f| f.to_vec())
            .unwrap_or_default()
    }

    /// A new public key for `user_id` ("Name <email>"), valid until `expires_at`, armored.
    pub fn make_public_key(
        &self,
        user_id: String,
        expires_at: SystemTime,
    ) -> Result<String, NewKeyError> {
        if detect::split_user_id(user_id.trim()).1.is_none() {
            return Err(NewKeyError::NotAnEmail);
        }
        let expires_at = unix(expires_at).map_err(|e| NewKeyError::Other {
            detail: e.to_string(),
        })?;
        self.recovery
            .new_key(&user_id, expires_at)
            .and_then(|k| k.public_key_armored())
            .map_err(|e| NewKeyError::Other {
                detail: e.to_string(),
            })
    }

    /// The key with your public key, to put on an empty YubiKey (first setup, Put on a YubiKey, a spare).
    pub fn for_yubikey(&self, own_key: String) -> Result<Arc<NewKey>, OperationError> {
        let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
        let key = self.recovery.with_public_key(&own).map_err(op_error)?;
        Ok(Arc::new(NewKey { key }))
    }

    /// Decrypt a message to you and check its signature.
    pub fn decrypt(
        &self,
        input: Vec<u8>,
        own_key: String,
        contacts: Vec<String>,
    ) -> Result<OpenedMessage, OperationError> {
        guarded(
            || Err(damaged()),
            move || {
                let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
                let (signers, index) = signers(&own, &contacts);
                let message = email::message_to_decrypt(&input);
                let files = inline_files(&input);
                let (out, decrypted) = self
                    .recovery
                    .decrypt_email(&message, &files, &own, &signers)
                    .map_err(op_error)?;
                let mut opened = opened_message(out, &input, &signers, &index);
                with_decrypted_files(&mut opened, decrypted);
                Ok(opened)
            },
        )
    }

    /// With `encrypt`: encrypt `text` to `recipients` and you, signed. Without: sign it as
    /// readable text.
    pub fn write(
        &self,
        text: String,
        own_key: String,
        recipients: Vec<String>,
        encrypt: bool,
    ) -> Result<String, OperationError> {
        let text = zeroize::Zeroizing::new(text);
        let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
        let to = load_all(&recipients)?;
        self.recovery
            .write(&text, &own, &to, encrypt)
            .map_err(op_error)
    }

    /// A file. With `encrypt`: a signed `.gpg` for `recipients` and you. Without: a `.sig`.
    pub fn sign_file(
        &self,
        data: Vec<u8>,
        file_name: String,
        own_key: String,
        recipients: Vec<String>,
        encrypt: bool,
    ) -> Result<Vec<u8>, OperationError> {
        let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
        let to = load_all(&recipients)?;
        self.recovery
            .sign_file(&data, &file_name, &own, &to, encrypt)
            .map_err(op_error)
    }

    /// An email from Apple Mail: see `sign_email`.
    pub fn sign_email(
        &self,
        email: Vec<u8>,
        own_key: String,
        recipients: Vec<String>,
        encrypt: bool,
    ) -> Result<Vec<u8>, OperationError> {
        let email = zeroize::Zeroizing::new(email);
        let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
        let to = load_all(&recipients)?;
        self.recovery
            .sign_email(&email, &own, encrypt.then_some(&to[..]))
            .map_err(op_error)
    }

    /// An archive from `make_archive`: see `sign_archive`.
    pub fn sign_archive(
        &self,
        archive: Vec<u8>,
        own_key: String,
        recipients: Vec<String>,
        encrypt: bool,
    ) -> Result<Vec<u8>, OperationError> {
        let archive = zeroize::Zeroizing::new(archive);
        let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
        let to = load_all(&recipients)?;
        self.recovery
            .sign_archive(&archive, &own, &to, encrypt)
            .map_err(op_error)
    }

    /// Change your key. Returns your updated public key, armored.
    pub fn edit_key(&self, own_key: String, edit: MyKeyEdit) -> Result<String, OperationError> {
        let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
        let updated = self
            .recovery
            .edit(&own, &key_edit(edit)?)
            .map_err(op_error)?;
        updated
            .to_armored_string(pgp::composed::ArmorOptions::default())
            .map_err(other)
    }
}

/// Your key as you share it (Copy, Save as File): without retired emails, like keys.openpgp.org.
/// Unchanged if it can't be read.
#[uniffi::export]
pub fn shareable_public_key(armored: String) -> String {
    keys::load_cert(armored.as_bytes())
        .ok()
        .and_then(|c| {
            keys::without_retired(&c)
                .to_armored_string(pgp::composed::ArmorOptions::default())
                .ok()
        })
        .unwrap_or(armored)
}

/// Whether the YubiKey's signing key is your main key (so Lacre can renew your key).
#[uniffi::export]
pub fn can_renew_on_yubikey(own_key: String, card_signing_fingerprint: String) -> bool {
    keys::load_cert(own_key.as_bytes())
        .map(|c| {
            keys::fp_hex(&pgp::types::KeyDetails::fingerprint(&c.primary_key))
                .eq_ignore_ascii_case(&card_signing_fingerprint)
        })
        .unwrap_or(false)
}

/// A file with the YubiKey `ident`. With `encrypt`: a signed `.gpg` for `recipients` and you.
/// Without: a detached `.sig`. One PIN attempt. Blocks: call off the main actor.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_file(
    ident: String,
    pin: String,
    data: Vec<u8>,
    file_name: String,
    own_key: String,
    recipients: Vec<String>,
    encrypt: bool,
    prompts: Arc<dyn YubiKeyPrompts>,
) -> Result<Vec<u8>, OperationError> {
    let pin = SecretString::from(pin);
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let to = load_all(&recipients)?;
    let touch = move || prompts.touch_needed();
    let req = card::ops::Request {
        ident: &ident,
        pin,
        touch: &touch,
    };
    card::ops::sign_file(req, &data, &file_name, &own, &to, encrypt).map_err(op_error)
}

/// A file to put in an archive (`make_archive`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ArchiveFile {
    pub name: String,
    pub data: Vec<u8>,
}

/// Several files, or a message with files, as one tar archive (UX §4, D18): `text` as
/// `Message.txt` and the files, names made safe and unique. Sign and encrypt it with
/// `sign_archive` (or `MacKey::sign_archive`), or encrypt it with `encrypt_file`, named
/// `ARCHIVE_NAME`.
#[uniffi::export]
pub fn make_archive(
    text: Option<String>,
    files: Vec<ArchiveFile>,
) -> Result<Vec<u8>, OperationError> {
    let text = text.map(zeroize::Zeroizing::new);
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|f| (f.name.as_str(), f.data.as_slice()))
        .collect();
    let archive =
        lacre_core::archive::make(text.as_deref().map(String::as_str), &files).map_err(other)?;
    Ok(archive.to_vec())
}

/// The name of an archive inside its OpenPGP message, and the start of the name suggested for it.
#[uniffi::export]
pub fn archive_name() -> String {
    lacre_core::archive::ARCHIVE_NAME.into()
}

/// An archive from `make_archive`, signed with the YubiKey `ident` and, with `encrypt`,
/// encrypted to `recipients` and you: one `.tar.gpg`. One PIN attempt. Blocks: call off the
/// main actor.
#[uniffi::export]
pub fn sign_archive(
    ident: String,
    pin: String,
    archive: Vec<u8>,
    own_key: String,
    recipients: Vec<String>,
    encrypt: bool,
    prompts: Arc<dyn YubiKeyPrompts>,
) -> Result<Vec<u8>, OperationError> {
    let pin = SecretString::from(pin);
    let archive = zeroize::Zeroizing::new(archive);
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let to = load_all(&recipients)?;
    let touch = move || prompts.touch_needed();
    let req = card::ops::Request {
        ident: &ident,
        pin,
        touch: &touch,
    };
    card::ops::sign_archive(req, &archive, &own, &to, encrypt).map_err(op_error)
}

/// Encrypt a file to `recipients` and you, not signed: a binary `.gpg`. No YubiKey.
#[uniffi::export]
pub fn encrypt_file(
    data: Vec<u8>,
    file_name: String,
    own_key: String,
    recipients: Vec<String>,
) -> Result<Vec<u8>, OperationError> {
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let mut to: Vec<SignedPublicKey> = load_all(&recipients)?;
    to.push(own);
    let refs: Vec<&SignedPublicKey> = to.iter().collect();
    message::encrypt_file(&data, &file_name, &refs, None).map_err(other)
}

/// Check a file against its detached signature. No YubiKey.
#[uniffi::export]
pub fn check_file_signature(
    data: Vec<u8>,
    signature: Vec<u8>,
    own_key: String,
    contacts: Vec<String>,
) -> SignatureResult {
    guarded(
        || SignatureResult::Bad { signer: None },
        move || {
            let Ok(own) = keys::load_cert(own_key.as_bytes()) else {
                return SignatureResult::Bad { signer: None };
            };
            let (signers, index) = signers(&own, &contacts);
            signature_result(
                message::check_file_signature(&data, &signature, &signers),
                &index,
            )
        },
    )
}

fn load_all(armored: &[String]) -> Result<Vec<SignedPublicKey>, OperationError> {
    armored
        .iter()
        .map(|a| keys::load_cert(a.as_bytes()).map_err(other))
        .collect()
}

/// Encrypt `text` to `recipients` and you, without signing (Compose "Encrypt"). No YubiKey.
#[uniffi::export]
pub fn encrypt_message(
    text: String,
    own_key: String,
    recipients: Vec<String>,
) -> Result<String, OperationError> {
    let text = zeroize::Zeroizing::new(text);
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let mut to = Vec::with_capacity(recipients.len());
    for r in &recipients {
        to.push(keys::load_cert(r.as_bytes()).map_err(other)?);
    }
    message::encrypt_text(&text, &own, &to).map_err(other)
}

/// An email from Apple Mail encrypted to `recipients` and you, not signed (Mail's lock without
/// its seal). No YubiKey.
#[uniffi::export]
pub fn encrypt_email(
    email: Vec<u8>,
    own_key: String,
    recipients: Vec<String>,
) -> Result<Vec<u8>, OperationError> {
    let email = zeroize::Zeroizing::new(email);
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let to = load_all(&recipients)?;
    let mut refs: Vec<&SignedPublicKey> = to.iter().collect();
    refs.push(&own);
    lacre_core::outgoing::encrypted(&email, &refs, None).map_err(other)
}

/// An email from Apple Mail signed on the YubiKey `ident` and, with `encrypt`, encrypted to
/// `recipients` and you. One PIN attempt. Blocks: call off the main actor.
#[uniffi::export]
pub fn sign_email(
    ident: String,
    pin: String,
    email: Vec<u8>,
    own_key: String,
    recipients: Vec<String>,
    encrypt: bool,
    prompts: Arc<dyn YubiKeyPrompts>,
) -> Result<Vec<u8>, OperationError> {
    let pin = SecretString::from(pin);
    let email = zeroize::Zeroizing::new(email);
    let own = keys::load_cert(own_key.as_bytes()).map_err(other)?;
    let to = load_all(&recipients)?;
    let touch = move || prompts.touch_needed();
    let req = card::ops::Request {
        ident: &ident,
        pin,
        touch: &touch,
    };
    card::ops::sign_email(req, &email, &own, encrypt.then_some(&to[..])).map_err(op_error)
}

/// Check a signed message that isn't encrypted. No YubiKey needed.
#[uniffi::export]
pub fn check_signed_message(
    input: Vec<u8>,
    own_key: String,
    contacts: Vec<String>,
) -> Result<OpenedMessage, MessageError> {
    guarded(
        || {
            Err(MessageError::Damaged {
                detail: CRASHED.into(),
            })
        },
        move || {
            let own = keys::load_cert(own_key.as_bytes()).map_err(|e| MessageError::Damaged {
                detail: e.to_string(),
            })?;
            let (signers, index) = signers(&own, &contacts);
            if let Some(checked) = email::check_signed(&input, &signers) {
                let (email, checked) = checked.map_err(|e| MessageError::Damaged {
                    detail: format!("{e:#}"),
                })?;
                return Ok(OpenedMessage {
                    email: Some(settled(email, &checked.signature).into()),
                    text: checked.signed,
                    file_name: None,
                    signature: signature_result(checked.signature, &index),
                    signatures: checked.signatures,
                    archive: None,
                });
            }
            let checked =
                message::read_signed(&input, &signers).map_err(|e| MessageError::Damaged {
                    detail: format!("{e:#}"),
                })?;
            let email = email::is_mime_entity(&checked.text)
                .then(|| settled(email::read(None, &checked.text), &checked.signature).into());
            Ok(OpenedMessage {
                archive: archive_in(&checked.text, &email),
                email,
                text: checked.text,
                file_name: None,
                signature: signature_result(checked.signature, &index),
                signatures: checked.signatures,
            })
        },
    )
}

/// Check a message's signature again with the current contacts. No YubiKey needed.
#[uniffi::export]
pub fn recheck_signature(
    text: Vec<u8>,
    signatures: Vec<Vec<u8>>,
    own_key: String,
    contacts: Vec<String>,
) -> SignatureResult {
    guarded(
        || SignatureResult::Bad { signer: None },
        move || {
            let Ok(own) = keys::load_cert(own_key.as_bytes()) else {
                return SignatureResult::Bad { signer: None };
            };
            let (signers, index) = signers(&own, &contacts);
            signature_result(
                message::recheck_signatures(&text, &signatures, &signers),
                &index,
            )
        },
    )
}

/// Parse armored keys, skipping any that fail; returns the keys and each one's original index.
fn parse_keys(armored: &[String]) -> (Vec<SignedPublicKey>, Vec<u32>) {
    let mut certs = Vec::new();
    let mut index = Vec::new();
    for (i, a) in armored.iter().enumerate() {
        if let Ok(c) = keys::load_cert(a.as_bytes()) {
            certs.push(c);
            index.push(i as u32);
        }
    }
    (certs, index)
}

/// You first, then your contacts; `index[n]` says who `signers[n]` is.
fn signers(own: &SignedPublicKey, contacts: &[String]) -> (Vec<SignedPublicKey>, Vec<Signer>) {
    let (certs, idx) = parse_keys(contacts);
    let mut all = vec![own.clone()];
    all.extend(certs);
    let mut who = vec![Signer::You];
    who.extend(idx.into_iter().map(|index| Signer::Contact { index }));
    (all, who)
}

fn signature_result(check: message::SignatureCheck, who: &[Signer]) -> SignatureResult {
    use message::SignatureCheck as C;
    let time = |t: Option<u32>| t.map(|t| UNIX_EPOCH + Duration::from_secs(u64::from(t)));
    match check {
        C::NotSigned => SignatureResult::NotSigned,
        C::Good {
            signer,
            key_fingerprint,
            created,
        } => SignatureResult::Good {
            signer: who[signer].clone(),
            key_fingerprint,
            created: time(created),
        },
        C::Rejected {
            signer,
            key_fingerprint,
            created,
            reason,
        } => SignatureResult::Rejected {
            signer: who[signer].clone(),
            key_fingerprint,
            created: time(created),
            reason: {
                use keys::Rejection as R;
                match reason {
                    R::NotOnAMessage => SignatureProblem::NotOnAMessage,
                    R::Weak => SignatureProblem::Weak,
                    R::Revoked => SignatureProblem::Revoked,
                    R::KeyExpired => SignatureProblem::KeyExpired,
                    R::SignatureExpired => SignatureProblem::SignatureExpired,
                    R::BadDate => SignatureProblem::BadDate,
                    R::Ambiguous => SignatureProblem::Ambiguous,
                }
            },
        },
        C::Bad { signer } => SignatureResult::Bad {
            signer: signer.map(|s| who[s].clone()),
        },
        C::UnknownSigner { issuers, created } => SignatureResult::UnknownSigner {
            issuers,
            created: time(created),
        },
    }
}

fn op_error(e: card::ops::OpError) -> OperationError {
    use card::ops::OpError as E;
    use card::pin::PinError as P;
    match e {
        E::Pin(P::Wrong { attempts_left }) => OperationError::WrongPin { attempts_left },
        E::Pin(P::Locked) => OperationError::PinLocked,
        E::Pin(P::TooShort { min }) => OperationError::PinTooShort { min: min as u32 },
        E::Pin(P::TooLong { max }) => OperationError::PinTooLong { max: max as u32 },
        E::Pin(P::Card(detail)) => OperationError::Other { detail },
        E::Open(card::reader::OpenError::Busy) => OperationError::Busy,
        E::Open(
            card::reader::OpenError::NoCard
            | card::reader::OpenError::NotFound(_)
            | card::reader::OpenError::Scan(card::reader::ScanError::NoReaders),
        ) => OperationError::NotFound,
        E::Open(e) => other(e),
        E::KeyMismatch => OperationError::KeyMismatch,
        E::TouchTimeout => OperationError::TouchTimeout,
        E::PinEverySignature => OperationError::PinEverySignature,
        E::Message(detail) => OperationError::Damaged { detail },
        E::Card(detail) => OperationError::Other { detail },
    }
}

fn other(e: impl std::fmt::Display) -> OperationError {
    OperationError::Other {
        detail: e.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// Other people's keys
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactKey {
    pub fingerprint: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub user_ids: Vec<String>,
    pub created: SystemTime,
    pub key_id: String,
    /// The primary key's algorithm, then each subkey's.
    pub algorithms: Vec<String>,
    /// What signs, e.g. "EdDSA (Ed25519)" or "RSA 4096".
    pub signing_algorithm: Option<String>,
    /// What encrypts, e.g. "ECDH (Curve25519)" or "RSA 4096".
    pub encryption_algorithm: Option<String>,
    /// The owner retired (revoked) this key.
    pub retired: bool,
    /// It has an encryption key that isn't revoked (it may have expired: see below).
    pub can_encrypt: bool,
    /// Until when it can be encrypted to; `None`: no expiry.
    pub encryption_expires: Option<SystemTime>,
    /// Public parts only, armored.
    pub armored: String,
}

// Serialized across the FFI boundary, so the in-memory size difference doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum KeyUpdate {
    Unchanged,
    Updated { key: ContactKey },
    NotTheSameKey,
}

/// Compare a dropped or refreshed key with the stored one (`current`, armored): the merged key
/// if it brings anything new. Pure computation.
#[uniffi::export]
pub fn update_key(current: String, incoming: Vec<u8>) -> KeyUpdate {
    guarded(
        || KeyUpdate::NotTheSameKey,
        move || match contacts::update(&current, &incoming) {
            contacts::KeyUpdate::Unchanged => KeyUpdate::Unchanged,
            contacts::KeyUpdate::Updated(k) => KeyUpdate::Updated { key: (*k).into() },
            contacts::KeyUpdate::NotTheSameKey => KeyUpdate::NotTheSameKey,
        },
    )
}

impl From<contacts::PublicKeyDetails> for ContactKey {
    fn from(k: contacts::PublicKeyDetails) -> Self {
        ContactKey {
            fingerprint: k.fingerprint,
            name: k.name,
            email: k.email,
            user_ids: k.user_ids,
            created: UNIX_EPOCH + Duration::from_secs(u64::from(k.created)),
            key_id: k.key_id,
            algorithms: k.algorithms,
            signing_algorithm: k.signing_algorithm,
            encryption_algorithm: k.encryption_algorithm,
            retired: k.retired,
            can_encrypt: k.can_encrypt,
            encryption_expires: k
                .encryption_expires
                .map(|t| UNIX_EPOCH + Duration::from_secs(u64::from(t))),
            armored: k.armored,
        }
    }
}

/// Every usable public key in a file or download.
#[uniffi::export]
pub fn public_keys(data: Vec<u8>) -> Vec<ContactKey> {
    guarded(Vec::new, move || {
        contacts::public_keys(&data)
            .into_iter()
            .map(Into::into)
            .collect()
    })
}

/// The keys in `data` that belong to `email`.
#[uniffi::export]
pub fn keys_for_email(data: Vec<u8>, email: String) -> Vec<ContactKey> {
    guarded(Vec::new, move || {
        contacts::keys_for_email(&data, &email)
            .into_iter()
            .map(Into::into)
            .collect()
    })
}

/// Where to look for someone's key by email: keys.openpgp.org, then their domain (WKD).
#[uniffi::export]
pub fn key_lookup_by_email(email: String) -> Vec<KeyLookup> {
    contacts::lookup_by_email(&email)
        .into_iter()
        .map(key_lookup)
        .collect()
}

/// Where to look for a key by fingerprint or key ID (an unknown signer).
#[uniffi::export]
pub fn key_lookup_by_fingerprint(fingerprint: String) -> Vec<KeyLookup> {
    contacts::lookup_by_fingerprint(&fingerprint)
        .into_iter()
        .map(key_lookup)
        .collect()
}

fn key_lookup(l: own_key::Lookup) -> KeyLookup {
    KeyLookup {
        url: l.url,
        source: match l.source {
            own_key::LookupSource::CardUrl => KeySource::YubiKeyLink,
            own_key::LookupSource::KeysOpenpgpOrg => KeySource::KeysOpenpgpOrg,
            own_key::LookupSource::Wkd => KeySource::EmailDomain,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An inline-PGP email's files after decrypting: the decrypted ones replace the encrypted
    /// ones, named without `.pgp`; the others stay as they came.
    #[test]
    fn decrypted_files_replace_the_encrypted_ones() {
        let file = |name: &str, data: &[u8]| EmailAttachment {
            name: name.into(),
            data: data.to_vec(),
            decrypted: false,
        };
        let mut opened = OpenedMessage {
            text: b"see the files".to_vec(),
            file_name: None,
            signature: SignatureResult::NotSigned,
            signatures: vec![],
            email: Some(EmailContent {
                subject: None,
                from: vec![],
                to: vec![],
                cc: vec![],
                date: None,
                text: "see the files".into(),
                attachments: vec![
                    file("Report.PDF.pgp", b"encrypted"),
                    file("photo.jpg", b"jpeg"),
                ],
                protected_headers: false,
                outside_attachments: true,
            }),
            archive: None,
        };
        let out = message::Decrypted {
            plaintext: zeroize::Zeroizing::new(b"%PDF".to_vec()),
            file_name: None,
            signature: message::SignatureCheck::NotSigned,
            signatures: vec![],
        };
        with_decrypted_files(&mut opened, vec![Some(out), None]);
        let files = opened.email.unwrap().attachments;
        assert_eq!(
            files[0],
            EmailAttachment {
                name: "Report.PDF".into(),
                data: b"%PDF".to_vec(),
                decrypted: true
            }
        );
        assert_eq!(files[1], file("photo.jpg", b"jpeg"));
    }

    #[test]
    fn detect_maps_through() {
        assert_eq!(detect(b"hello".to_vec()), DetectedInput::PlainText);
        assert_eq!(detect(vec![]), DetectedInput::Unrecognized);
    }

    fn in_two_years() -> SystemTime {
        SystemTime::now() + Duration::from_secs(2 * 365 * 86_400)
    }

    #[test]
    fn a_new_key_needs_an_email() {
        let key = MacKey::generate();
        assert!(matches!(
            key.make_public_key("Ana Silva".into(), in_two_years()),
            Err(NewKeyError::NotAnEmail)
        ));
        let public = key
            .make_public_key("Ana <ana@example.org>".into(), in_two_years())
            .unwrap();
        assert!(public.contains("PUBLIC KEY"));
        // The same key, ready for a YubiKey.
        let for_yubikey = key.for_yubikey(public.clone()).unwrap();
        assert_eq!(for_yubikey.public_key().unwrap(), public);
    }

    #[test]
    fn an_archive_opens_with_its_text_and_files() {
        let key = MacKey::generate();
        let own = key
            .make_public_key("Ana <ana@example.org>".into(), in_two_years())
            .unwrap();
        let archive = make_archive(
            Some("Hi Joana,\nthe report is attached.".into()),
            vec![
                ArchiveFile {
                    name: "Report.pdf".into(),
                    data: b"%PDF-1.7".to_vec(),
                },
                ArchiveFile {
                    name: "photo.jpg".into(),
                    data: vec![0xff, 0xd8],
                },
            ],
        )
        .unwrap();
        let expected = ArchiveContent {
            text: Some("Hi Joana,\nthe report is attached.\n".into()),
            files: vec![
                EmailAttachment {
                    name: "Report.pdf".into(),
                    data: b"%PDF-1.7".to_vec(),
                    decrypted: false,
                },
                EmailAttachment {
                    name: "photo.jpg".into(),
                    data: vec![0xff, 0xd8],
                    decrypted: false,
                },
            ],
        };

        // Signed and encrypted: decrypted, then shown as its text and files.
        let sealed = key
            .sign_archive(archive.clone(), own.clone(), vec![], true)
            .unwrap();
        assert!(matches!(
            detect(sealed.clone()),
            DetectedInput::Encrypted { .. }
        ));
        let opened = key.decrypt(sealed, own.clone(), vec![]).unwrap();
        assert!(matches!(
            opened.signature,
            SignatureResult::Good {
                signer: Signer::You,
                ..
            }
        ));
        assert_eq!(opened.archive, Some(expected.clone()));

        // Signed only: anyone can open it.
        let signed = key
            .sign_archive(archive.clone(), own.clone(), vec![], false)
            .unwrap();
        let opened = check_signed_message(signed, own.clone(), vec![]).unwrap();
        assert!(matches!(
            opened.signature,
            SignatureResult::Good {
                signer: Signer::You,
                ..
            }
        ));
        assert_eq!(opened.archive, Some(expected.clone()));

        // Encrypted, not signed (Encrypt).
        let plain = encrypt_file(archive, archive_name(), own.clone(), vec![]).unwrap();
        let opened = key.decrypt(plain, own, vec![]).unwrap();
        assert_eq!(opened.signature, SignatureResult::NotSigned);
        assert_eq!(opened.archive, Some(expected));
    }

    #[test]
    fn grouping() {
        assert_eq!(
            grouped_fingerprint("08E3887DEE4EE816B69B349521D120C04DEB4FA9".into()),
            "08E3 887D EE4E E816 B69B  3495 21D1 20C0 4DEB 4FA9"
        );
    }

    macro_rules! fixture {
        ($path:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../testdata/gnupg/",
                $path
            ))
        };
    }

    use pgp::types::KeyDetails;

    fn armored(bytes: &[u8]) -> String {
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// The encryption subkey's fingerprint, as the YubiKey's decryption slot would report it.
    fn decryption_fp(public: &[u8]) -> String {
        let cert = keys::load_cert(public).unwrap();
        cert.public_subkeys
            .iter()
            .find(|s| KeyDetails::algorithm(&s.key).can_encrypt())
            .map(|s| keys::fp_hex(&s.key.fingerprint()))
            .unwrap()
    }

    #[test]
    fn recipients_are_checked_before_the_pin() {
        let cv = armored(fixture!("cv25519/public.asc"));
        let rsa = armored(fixture!("rsa/public.asc"));
        let msg = fixture!("cv25519/encrypted.asc").to_vec();

        assert_eq!(
            check_recipients(
                msg.clone(),
                cv.clone(),
                decryption_fp(cv.as_bytes()),
                vec![]
            ),
            Incoming::ForYou
        );
        // Set up with the RSA key: not for us; the message's recipient is contact 1.
        assert_eq!(
            check_recipients(
                msg,
                rsa.clone(),
                decryption_fp(rsa.as_bytes()),
                vec!["garbage".into(), cv.clone()]
            ),
            Incoming::NotForYou {
                recipients: vec![Some(1)]
            }
        );
        assert_eq!(
            check_recipients(
                b"hello".to_vec(),
                rsa.clone(),
                decryption_fp(rsa.as_bytes()),
                vec![]
            ),
            Incoming::Damaged
        );
        // Which YubiKey will decrypt isn't known yet: any of your encryption keys counts.
        let msg = fixture!("cv25519/encrypted.asc").to_vec();
        assert_eq!(
            check_recipients(msg.clone(), cv.clone(), String::new(), vec![]),
            Incoming::ForYou
        );
        assert!(matches!(
            check_recipients(msg, rsa, String::new(), vec![]),
            Incoming::NotForYou { .. }
        ));
    }

    #[test]
    fn emails() {
        let email = |name: &str| {
            std::fs::read(format!(
                "{}/../testdata/email/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
        };
        let cv = armored(fixture!("cv25519/public.asc"));
        let rsa = armored(fixture!("rsa/public.asc"));

        // An encrypted email: for you, checked inside the email.
        for name in ["encrypted.eml", "encrypted-html.eml", "inline.eml"] {
            assert_eq!(
                check_recipients(
                    email(name),
                    cv.clone(),
                    decryption_fp(cv.as_bytes()),
                    vec![]
                ),
                Incoming::ForYou,
                "{name}"
            );
        }

        // A signed email from contact 0.
        let opened =
            check_signed_message(email("signed.eml"), cv.clone(), vec![rsa.clone()]).unwrap();
        assert!(matches!(
            opened.signature,
            SignatureResult::Good {
                signer: Signer::Contact { index: 0 },
                ..
            }
        ));
        let content = opened.email.expect("an email");
        assert_eq!(content.subject.as_deref(), Some("Minutes"));
        assert_eq!(content.attachments[0].name, "minutes.bin");
        assert_eq!(
            recheck_signature(opened.text, opened.signatures, cv, vec![rsa]),
            opened.signature
        );
    }

    #[test]
    fn signers_are_you_or_a_contact() {
        let cv = armored(fixture!("cv25519/public.asc"));
        let rsa = armored(fixture!("rsa/public.asc"));
        let signed = fixture!("cv25519/clearsigned.asc").to_vec();

        let you = check_signed_message(signed.clone(), cv.clone(), vec![rsa.clone()]).unwrap();
        assert!(matches!(
            you.signature,
            SignatureResult::Good {
                signer: Signer::You,
                created: Some(_),
                ..
            }
        ));
        // A key that fails to parse doesn't shift the contact indices.
        let contact =
            check_signed_message(signed.clone(), rsa.clone(), vec!["junk".into(), cv]).unwrap();
        assert!(matches!(
            contact.signature,
            SignatureResult::Good {
                signer: Signer::Contact { index: 1 },
                ..
            }
        ));
        let unknown = check_signed_message(signed, rsa, vec![]).unwrap();
        assert!(matches!(
            unknown.signature,
            SignatureResult::UnknownSigner { .. }
        ));
    }

    #[test]
    fn contact_keys() {
        let keys = public_keys(fixture!("rsa/public.asc").to_vec());
        assert_eq!(keys.len(), 1);
        assert!(keys[0].can_encrypt);
        assert_eq!(key_lookup_by_email("a@example.org".into()).len(), 3);
    }

    #[test]
    fn own_key_errors_map_through() {
        assert!(matches!(
            match_own_key(b"hello".to_vec(), vec!["AA".into()]),
            Err(OwnKeyError::NotAKey)
        ));
        let plan = key_lookup_plan(None, vec!["ab".into()], None);
        assert_eq!(plan[0].source, KeySource::KeysOpenpgpOrg);
    }

    #[test]
    fn a_crash_while_reading_input_gives_the_fallback() {
        assert_eq!(guarded(|| 1, || 2), 2);
        assert_eq!(guarded(|| 1, || panic!("a bug in a parser")), 1);
        // Deep recursion that would overflow the usual 512 KB of a background thread.
        fn depth(n: u32) -> u32 {
            let pad = std::hint::black_box([0u8; 512]);
            if n == 0 {
                u32::from(pad[0])
            } else {
                1 + depth(n - 1)
            }
        }
        assert_eq!(guarded(|| 0, || depth(20_000)), 20_000);
    }
}
