//! The YubiKey's OpenPGP application, over PC/SC.

pub mod ops;
pub mod pin;
pub mod provision;
pub mod reader;
pub mod status;

pub use openpgp_card::ocard::KeyType;
pub use openpgp_card::{Card, state};
pub use openpgp_card_rpgp::CardSlot;

/// One reader's state, summarised for the UI. Read-only to produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReaderSummary {
    Ready {
        reader: String,
        status: Box<status::CardStatus>,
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

/// Scan all readers and read each OpenPGP card's status (SELECT + GET DATA only; no PIN).
pub fn summaries() -> Result<Vec<ReaderSummary>, reader::ScanError> {
    Ok(reader::scan()?
        .into_iter()
        .map(|slot| match slot {
            reader::ReaderSlot::Card { reader, mut card } => match status::read_status(&mut card) {
                Ok(s) => ReaderSummary::Ready {
                    reader,
                    status: Box::new(s),
                },
                Err(e) if reader::is_busy_message(&e.to_string()) => ReaderSummary::Busy { reader },
                Err(e) => ReaderSummary::Failed {
                    reader,
                    detail: e.to_string(),
                },
            },
            reader::ReaderSlot::Busy { reader } => ReaderSummary::Busy { reader },
            reader::ReaderSlot::Empty { reader } => ReaderSummary::Empty { reader },
            reader::ReaderSlot::NotOpenPgp { reader, .. } => ReaderSummary::NotOpenPgp { reader },
            reader::ReaderSlot::Failed { reader, detail } => {
                ReaderSummary::Failed { reader, detail }
            }
        })
        .collect())
}
