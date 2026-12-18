//! Finding OpenPGP cards via PC/SC, with explicit "card busy" detection.
//!
//! `card_backend_pcsc::PcscBackend::cards()` silently skips readers whose `connect` fails,
//! which makes a card held exclusively by GnuPG's scdaemon indistinguishable from "no card"
//! (DECISIONS.md D4). We therefore enumerate readers with `pcsc` directly, connect in shared mode
//! ourselves, and only then hand the connected card to `PcscBackend::from_pcsc_card`.

use std::ffi::CString;

use card_backend_pcsc::PcscBackend;
use openpgp_card::{Card, state::Open};

/// What we found in one PC/SC reader.
pub enum ReaderSlot {
    /// An OpenPGP card, ready to use.
    Card {
        reader: String,
        card: Box<Card<Open>>,
    },
    /// The reader has no card in it (or the card isn't powered).
    Empty { reader: String },
    /// Another process holds exclusive access to the card.
    Busy { reader: String },
    /// A card is present but has no usable OpenPGP application.
    NotOpenPgp { reader: String, detail: String },
    /// Something else went wrong talking to this reader.
    Failed { reader: String, detail: String },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScanError {
    #[error("the smart card service isn't available")]
    NoService,
    #[error("no smart card readers (no YubiKey plugged in)")]
    NoReaders,
    #[error("smart card service error: {0}")]
    Other(String),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenError {
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error("no YubiKey with OpenPGP found")]
    NoCard,
    #[error("the YubiKey is busy (held by another app)")]
    Busy,
    #[error("no YubiKey with ident {0}")]
    NotFound(String),
    #[error("several YubiKeys connected: {0:?}")]
    Several(Vec<String>),
    #[error("card error: {0}")]
    Card(String),
}

/// Enumerate all PC/SC readers and classify each one. Read-only (SELECT only).
pub fn scan() -> Result<Vec<ReaderSlot>, ScanError> {
    let ctx = match pcsc::Context::establish(pcsc::Scope::User) {
        Ok(ctx) => ctx,
        Err(pcsc::Error::NoService) | Err(pcsc::Error::ServiceStopped) => {
            return Err(ScanError::NoService);
        }
        Err(e) => return Err(ScanError::Other(e.to_string())),
    };

    let readers: Vec<CString> = match ctx.list_readers_owned() {
        Ok(r) if r.is_empty() => return Err(ScanError::NoReaders),
        Ok(r) => r,
        Err(pcsc::Error::NoReadersAvailable) => return Err(ScanError::NoReaders),
        Err(e) => return Err(ScanError::Other(e.to_string())),
    };

    let mut slots = Vec::with_capacity(readers.len());

    for reader_c in readers {
        let reader = reader_c.to_string_lossy().into_owned();
        let mode = pcsc::ShareMode::Shared;

        let pcsc_card = match ctx.connect(&reader_c, mode, pcsc::Protocols::ANY) {
            Ok(c) => c,
            Err(pcsc::Error::NoSmartcard)
            | Err(pcsc::Error::RemovedCard)
            | Err(pcsc::Error::UnpoweredCard) => {
                slots.push(ReaderSlot::Empty { reader });
                continue;
            }
            Err(pcsc::Error::SharingViolation) => {
                slots.push(ReaderSlot::Busy { reader });
                continue;
            }
            Err(e) => {
                slots.push(ReaderSlot::Failed {
                    reader,
                    detail: e.to_string(),
                });
                continue;
            }
        };

        let backend = match PcscBackend::from_pcsc_card(&reader_c, mode, pcsc_card) {
            Ok(b) => b,
            Err(e) => {
                slots.push(classify_failure(reader, e.to_string()));
                continue;
            }
        };

        // `Card::new` SELECTs the OpenPGP application (read-only).
        match Card::<Open>::new(backend) {
            Ok(card) => slots.push(ReaderSlot::Card {
                reader,
                card: Box::new(card),
            }),
            Err(e) => slots.push(classify_failure_openpgp(reader, e.to_string())),
        }
    }

    Ok(slots)
}

/// The card backend only gives us strings for some failures; this is a best-effort match.
pub fn is_busy_message(detail: &str) -> bool {
    detail.contains("SharingViolation") || detail.contains("other connections outstanding")
}

fn classify_failure(reader: String, detail: String) -> ReaderSlot {
    if is_busy_message(&detail) {
        ReaderSlot::Busy { reader }
    } else {
        ReaderSlot::Failed { reader, detail }
    }
}

fn classify_failure_openpgp(reader: String, detail: String) -> ReaderSlot {
    if is_busy_message(&detail) {
        ReaderSlot::Busy { reader }
    } else {
        ReaderSlot::NotOpenPgp { reader, detail }
    }
}

/// Held for the whole of an operation that may send a PIN, so two can never overlap: a second
/// one (a double click) gets [`OpenError::Busy`] at once and sends nothing (D5).
pub struct OneAtATime(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

pub fn one_at_a_time() -> Result<OneAtATime, OpenError> {
    static IN_USE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    match IN_USE.try_lock() {
        Ok(guard) => Ok(OneAtATime(guard)),
        Err(std::sync::TryLockError::Poisoned(p)) => Ok(OneAtATime(p.into_inner())),
        Err(std::sync::TryLockError::WouldBlock) => Err(OpenError::Busy),
    }
}

/// Pick exactly one OpenPGP card: the one matching `ident` if given, else the only one present.
pub fn open_one(ident: Option<&str>) -> Result<Card<Open>, OpenError> {
    open_one_in_reader(ident).map(|(_, card)| card)
}

/// Like [`open_one`], and also returns the reader's name (needed for [`lock`]).
pub fn open_one_in_reader(ident: Option<&str>) -> Result<(String, Card<Open>), OpenError> {
    let slots = scan()?;
    let mut busy = false;
    let mut cards = Vec::new();

    for slot in slots {
        match slot {
            ReaderSlot::Card { reader, mut card } => {
                let id = card_ident(&mut card).unwrap_or_default();
                cards.push((id, (reader, card)));
            }
            ReaderSlot::Busy { .. } => busy = true,
            _ => {}
        }
    }

    if let Some(want) = ident {
        let want = want.to_ascii_uppercase();
        if let Some(pos) = cards.iter().position(|(id, _)| *id == want) {
            let (reader, card) = cards.swap_remove(pos).1;
            return Ok((reader, *card));
        }
        return Err(if busy {
            OpenError::Busy
        } else {
            OpenError::NotFound(want)
        });
    }

    match cards.len() {
        1 => {
            let (reader, card) = cards.pop().expect("len is 1").1;
            Ok((reader, *card))
        }
        0 if busy => Err(OpenError::Busy),
        0 => Err(OpenError::NoCard),
        _ => Err(OpenError::Several(
            cards.into_iter().map(|(id, _)| id).collect(),
        )),
    }
}

/// The card's application identifier, e.g. `0006:12345678`.
pub fn card_ident(card: &mut Card<Open>) -> Result<String, openpgp_card::Error> {
    let tx = card.transaction()?;
    Ok(tx.application_identifier()?.ident())
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LockError {
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error("the YubiKey is busy (held by another app)")]
    Busy,
    #[error("the YubiKey isn't plugged in")]
    Gone,
    #[error("smart card service error: {0}")]
    Other(String),
}

/// Lock the YubiKey again: forget that the PIN was entered.
///
/// After a successful VERIFY the card stays unlocked until it is reset, even after we
/// disconnect, so any other app could then decrypt or sign without the PIN (DECISIONS D5).
/// This asks PC/SC to *reset* the card as we disconnect (`SCARD_RESET_CARD`), which has the same
/// effect as unplugging and plugging it back in. It sends no command to the card and changes
/// nothing stored on it. (This is not the OpenPGP "factory reset", which we never call.)
pub fn lock(reader: &str) -> Result<(), LockError> {
    let ctx = pcsc::Context::establish(pcsc::Scope::User).map_err(|e| match e {
        pcsc::Error::NoService | pcsc::Error::ServiceStopped => ScanError::NoService.into(),
        e => LockError::Other(e.to_string()),
    })?;
    let reader_c = CString::new(reader).map_err(|e| LockError::Other(e.to_string()))?;
    let card = ctx
        .connect(&reader_c, pcsc::ShareMode::Shared, pcsc::Protocols::ANY)
        .map_err(|e| match e {
            pcsc::Error::SharingViolation => LockError::Busy,
            pcsc::Error::NoSmartcard
            | pcsc::Error::RemovedCard
            | pcsc::Error::UnknownReader
            | pcsc::Error::ReaderUnavailable => LockError::Gone,
            e => LockError::Other(e.to_string()),
        })?;
    card.disconnect(pcsc::Disposition::ResetCard)
        .map_err(|(_, e)| LockError::Other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_operations_never_overlap() {
        let first = one_at_a_time().unwrap();
        assert!(matches!(one_at_a_time(), Err(OpenError::Busy)));
        drop(first);
        assert!(one_at_a_time().is_ok());
    }
}
