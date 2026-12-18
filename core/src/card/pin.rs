//! The single place where a user PIN is sent to the card.
//!
//! Safety rules (docs/DEVELOPMENT.md, DECISIONS.md D5):
//! - The PIN always comes from a human, one attempt per user action. This module never loops or
//!   retries; callers must not either.
//! - The retry counter is read fresh before every attempt; with 0 left, nothing is sent.
//! - Obviously invalid input is rejected locally, so it can't cost an attempt.
//! - Only the high-level, KDF-aware `Card<Transaction>::verify_user_pin` /
//!   `verify_user_signing_pin` / `change_user_pin` are used. The low-level calls are banned in
//!   clippy.toml.
//! - The Admin PIN (YubiKey setup, D8) follows the same rules through
//!   [`AdminPinCard`]; its card calls live in `card::provision`.

use openpgp_card::{Card, state::Transaction};
use secrecy::{ExposeSecret, SecretString};

/// OpenPGP card spec: PW1 is at least 6 characters.
pub const PIN_MIN_LEN: usize = 6;
/// OpenPGP card spec: PW3 (the Admin PIN) is at least 8 characters.
pub const ADMIN_PIN_MIN_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// PW1 in mode 82: decryption (and other non-signing operations).
    Decrypt,
    /// PW1 in mode 81: signing.
    Sign,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PinError {
    /// The PIN is blocked; nothing was sent.
    #[error("the PIN is locked")]
    Locked,
    /// Rejected locally; nothing was sent.
    #[error("PIN is shorter than {min} characters")]
    TooShort { min: usize },
    /// Rejected locally; nothing was sent.
    #[error("PIN is longer than {max} bytes")]
    TooLong { max: usize },
    /// The card rejected the PIN. `attempts_left == 0` means it is now locked.
    #[error("wrong PIN ({attempts_left} attempts left)")]
    Wrong { attempts_left: u8 },
    #[error("card error: {0}")]
    Card(String),
}

/// Fresh PIN state, as read from the card before an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinCounters {
    pub attempts_left: u8,
    /// Maximum PIN length in bytes; 0 if unknown.
    pub max_len: usize,
}

/// The few PIN operations the rules in this module need.
///
/// Implemented by the real card (`Card<Transaction>`) and by a fake in tests, so the rules
/// (counter first, never at 0, local checks, exactly one attempt) are tested without a YubiKey.
pub trait PinCard {
    /// Read the counters from the card, bypassing any cache.
    fn pin_counters(&mut self) -> Result<PinCounters, PinError>;
    /// Send exactly one VERIFY.
    fn send_verify(&mut self, purpose: Purpose, pin: SecretString) -> Result<(), String>;
    /// Send exactly one CHANGE REFERENCE DATA for the user PIN.
    fn send_change(&mut self, old: SecretString, new: SecretString) -> Result<(), String>;
}

impl PinCard for Card<Transaction<'_>> {
    fn pin_counters(&mut self) -> Result<PinCounters, PinError> {
        self.invalidate_cache().map_err(card_err)?;
        let status = self.pw_status_bytes().map_err(card_err)?;
        Ok(PinCounters {
            attempts_left: status.err_count_pw1(),
            max_len: usize::from(status.pw1_max_len()),
        })
    }

    fn send_verify(&mut self, purpose: Purpose, pin: SecretString) -> Result<(), String> {
        // High-level, KDF-aware calls only (D5).
        match purpose {
            Purpose::Decrypt => self.verify_user_pin(pin),
            Purpose::Sign => self.verify_user_signing_pin(pin),
        }
        .map_err(|e| e.to_string())
    }

    fn send_change(&mut self, old: SecretString, new: SecretString) -> Result<(), String> {
        // High-level, KDF-aware; the only card-changing call Lacre makes (clippy.toml).
        self.change_user_pin(old, new).map_err(|e| e.to_string())
    }
}

/// The Admin PIN operations of the YubiKey setup (D8). Implemented for the real
/// card in `card::provision` only, and by fakes in tests.
pub trait AdminPinCard {
    /// Read the Admin PIN's counters from the card, bypassing any cache.
    fn admin_pin_counters(&mut self) -> Result<PinCounters, PinError>;
    /// Send exactly one VERIFY for the Admin PIN.
    fn send_verify_admin(&mut self, pin: SecretString) -> Result<(), String>;
    /// Send exactly one CHANGE REFERENCE DATA for the Admin PIN.
    fn send_change_admin(&mut self, old: SecretString, new: SecretString) -> Result<(), String>;
}

/// Present the Admin PIN to the card exactly once (same rules as [`verify_once`]).
pub fn verify_admin_once(card: &mut impl AdminPinCard, pin: SecretString) -> Result<(), PinError> {
    let before = ready(card.admin_pin_counters()?, &[&pin], ADMIN_PIN_MIN_LEN)?;
    let result = card.send_verify_admin(pin);
    reported(card.admin_pin_counters(), before, result)
}

/// Change the Admin PIN with exactly one attempt (same rules as [`change_once`]).
pub fn change_admin_once(
    card: &mut impl AdminPinCard,
    current: SecretString,
    new: SecretString,
) -> Result<(), PinError> {
    let before = ready(
        card.admin_pin_counters()?,
        &[&current, &new],
        ADMIN_PIN_MIN_LEN,
    )?;
    let result = card.send_change_admin(current, new);
    reported(card.admin_pin_counters(), before, result)
}

/// Attempts left for the user PIN, read fresh from the card (GET DATA, harmless).
pub fn attempts_left(card: &mut impl PinCard) -> Result<u8, PinError> {
    Ok(card.pin_counters()?.attempts_left)
}

/// Present `pin` to the card exactly once.
pub fn verify_once(
    card: &mut impl PinCard,
    purpose: Purpose,
    pin: SecretString,
) -> Result<(), PinError> {
    let before = ready_for_attempt(card, &[&pin])?;
    let result = card.send_verify(purpose, pin);
    after_attempt(card, before, result)
}

/// Change the user PIN with exactly one attempt. The current PIN counts as a PIN attempt: a
/// wrong one uses up an attempt, just like VERIFY.
///
/// Callers must have asked the user to confirm (UX §6) and checked that the new PIN was typed
/// twice the same.
pub fn change_once(
    card: &mut impl PinCard,
    current: SecretString,
    new: SecretString,
) -> Result<(), PinError> {
    let before = ready_for_attempt(card, &[&current, &new])?;
    let result = card.send_change(current, new);
    after_attempt(card, before, result)
}

/// Read the counter fresh, refuse at 0, and run the local checks. Nothing is sent to the card
/// unless this returns `Ok`.
fn ready_for_attempt(card: &mut impl PinCard, pins: &[&SecretString]) -> Result<u8, PinError> {
    ready(card.pin_counters()?, pins, PIN_MIN_LEN)
}

/// Refuse at 0 and run the local checks on fresh `counters`.
fn ready(counters: PinCounters, pins: &[&SecretString], min: usize) -> Result<u8, PinError> {
    if counters.attempts_left == 0 {
        return Err(PinError::Locked);
    }
    for pin in pins {
        check_length_min(pin.expose_secret(), min, counters.max_len)?;
    }
    Ok(counters.attempts_left)
}

/// Report the outcome of the one attempt. Never tries again.
fn after_attempt(
    card: &mut impl PinCard,
    before: u8,
    result: Result<(), String>,
) -> Result<(), PinError> {
    if result.is_ok() {
        return Ok(());
    }
    reported(card.pin_counters(), before, result)
}

/// The one attempt's outcome, given the counters read after it.
fn reported(
    after: Result<PinCounters, PinError>,
    before: u8,
    result: Result<(), String>,
) -> Result<(), PinError> {
    let Err(detail) = result else { return Ok(()) };
    match after {
        Ok(c) if c.attempts_left < before => Err(PinError::Wrong {
            attempts_left: c.attempts_left,
        }),
        _ => Err(PinError::Card(detail)),
    }
}

/// Local checks that must pass before a PIN may be sent (so typos like an empty field never
/// cost an attempt). `max_len` is in bytes, as reported by the card; 0 means unknown.
pub fn check_length(pin: &str, max_len: usize) -> Result<(), PinError> {
    check_length_min(pin, PIN_MIN_LEN, max_len)
}

/// [`check_length`] with another minimum (the Admin PIN's is 8).
pub fn check_length_min(pin: &str, min: usize, max_len: usize) -> Result<(), PinError> {
    if pin.chars().count() < min {
        return Err(PinError::TooShort { min });
    }
    if max_len > 0 && pin.len() > max_len {
        return Err(PinError::TooLong { max: max_len });
    }
    Ok(())
}

fn card_err(e: openpgp_card::Error) -> PinError {
    PinError::Card(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_checks_happen_before_sending() {
        assert_eq!(check_length("", 127), Err(PinError::TooShort { min: 6 }));
        assert_eq!(
            check_length("12345", 127),
            Err(PinError::TooShort { min: 6 })
        );
        assert_eq!(check_length("123456", 127), Ok(()));
        assert_eq!(
            check_length("1234567", 6),
            Err(PinError::TooLong { max: 6 })
        );
        assert_eq!(check_length("123456", 0), Ok(()));
        // Six characters, more bytes: counts characters for the minimum.
        assert_eq!(check_length("ççççç1", 127), Ok(()));
    }

    /// A pretend card that behaves like the OpenPGP card's PW1 counter.
    struct FakeCard {
        pin: String,
        attempts_left: u8,
        sends: usize,
    }

    impl FakeCard {
        fn new(pin: &str, attempts_left: u8) -> Self {
            FakeCard {
                pin: pin.into(),
                attempts_left,
                sends: 0,
            }
        }

        fn check(&mut self, pin: &SecretString) -> Result<(), String> {
            self.sends += 1;
            if self.attempts_left == 0 {
                return Err("blocked".into());
            }
            if pin.expose_secret() == self.pin {
                self.attempts_left = 3;
                Ok(())
            } else {
                self.attempts_left -= 1;
                Err("security status not satisfied".into())
            }
        }
    }

    impl PinCard for FakeCard {
        fn pin_counters(&mut self) -> Result<PinCounters, PinError> {
            Ok(PinCounters {
                attempts_left: self.attempts_left,
                max_len: 127,
            })
        }

        fn send_verify(&mut self, _: Purpose, pin: SecretString) -> Result<(), String> {
            self.check(&pin)
        }

        fn send_change(&mut self, old: SecretString, new: SecretString) -> Result<(), String> {
            self.check(&old)?;
            self.pin = new.expose_secret().to_string();
            Ok(())
        }
    }

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    #[test]
    fn verify_sends_once_and_reports_the_new_counter() {
        let mut card = FakeCard::new("123456", 3);
        assert_eq!(
            verify_once(&mut card, Purpose::Decrypt, secret("654321")),
            Err(PinError::Wrong { attempts_left: 2 })
        );
        assert_eq!(card.sends, 1);
        assert_eq!(
            verify_once(&mut card, Purpose::Sign, secret("123456")),
            Ok(())
        );
        assert_eq!(card.sends, 2);
    }

    #[test]
    fn nothing_is_sent_when_locked_or_too_short() {
        let mut card = FakeCard::new("123456", 0);
        assert_eq!(
            verify_once(&mut card, Purpose::Decrypt, secret("123456")),
            Err(PinError::Locked)
        );
        assert_eq!(
            change_once(&mut card, secret("123456"), secret("abcdef")),
            Err(PinError::Locked)
        );
        let mut card = FakeCard::new("123456", 3);
        assert_eq!(
            verify_once(&mut card, Purpose::Decrypt, secret("123")),
            Err(PinError::TooShort { min: 6 })
        );
        assert_eq!(card.sends, 0);
    }

    #[test]
    fn last_wrong_attempt_reports_zero() {
        let mut card = FakeCard::new("123456", 1);
        assert_eq!(
            verify_once(&mut card, Purpose::Decrypt, secret("000000")),
            Err(PinError::Wrong { attempts_left: 0 })
        );
        assert_eq!(
            verify_once(&mut card, Purpose::Decrypt, secret("123456")),
            Err(PinError::Locked)
        );
        assert_eq!(card.sends, 1);
    }

    /// A pretend card with an Admin PIN counter.
    struct FakeAdmin {
        pin: String,
        attempts_left: u8,
        sends: usize,
    }

    impl AdminPinCard for FakeAdmin {
        fn admin_pin_counters(&mut self) -> Result<PinCounters, PinError> {
            Ok(PinCounters {
                attempts_left: self.attempts_left,
                max_len: 127,
            })
        }

        fn send_verify_admin(&mut self, pin: SecretString) -> Result<(), String> {
            self.sends += 1;
            if pin.expose_secret() == self.pin {
                self.attempts_left = 3;
                Ok(())
            } else {
                self.attempts_left -= 1;
                Err("security status not satisfied".into())
            }
        }

        fn send_change_admin(
            &mut self,
            old: SecretString,
            new: SecretString,
        ) -> Result<(), String> {
            self.send_verify_admin(old)?;
            self.pin = new.expose_secret().to_string();
            Ok(())
        }
    }

    #[test]
    fn admin_pin_follows_the_same_rules() {
        let mut card = FakeAdmin {
            pin: "12345678".into(),
            attempts_left: 3,
            sends: 0,
        };
        // Admin PINs have at least 8 characters: checked before sending.
        assert_eq!(
            verify_admin_once(&mut card, secret("123456")),
            Err(PinError::TooShort { min: 8 })
        );
        assert_eq!(card.sends, 0);
        assert_eq!(
            verify_admin_once(&mut card, secret("87654321")),
            Err(PinError::Wrong { attempts_left: 2 })
        );
        assert_eq!(verify_admin_once(&mut card, secret("12345678")), Ok(()));
        assert_eq!(
            change_admin_once(&mut card, secret("12345678"), secret("short")),
            Err(PinError::TooShort { min: 8 })
        );
        assert_eq!(
            change_admin_once(&mut card, secret("12345678"), secret("a new admin pin")),
            Ok(())
        );
        assert_eq!(card.pin, "a new admin pin");
        assert_eq!(card.sends, 3);
        card.attempts_left = 0;
        assert_eq!(
            verify_admin_once(&mut card, secret("a new admin pin")),
            Err(PinError::Locked)
        );
        assert_eq!(card.sends, 3);
    }

    #[test]
    fn change_checks_both_pins_before_sending() {
        let mut card = FakeCard::new("123456", 3);
        assert_eq!(
            change_once(&mut card, secret("123456"), secret("12")),
            Err(PinError::TooShort { min: 6 })
        );
        assert_eq!(card.sends, 0);
        assert_eq!(
            change_once(&mut card, secret("999999"), secret("abcdef")),
            Err(PinError::Wrong { attempts_left: 2 })
        );
        assert_eq!(card.pin, "123456");
        assert_eq!(
            change_once(&mut card, secret("123456"), secret("abcdef")),
            Ok(())
        );
        assert_eq!(card.pin, "abcdef");
        assert_eq!(card.sends, 2);
    }
}
