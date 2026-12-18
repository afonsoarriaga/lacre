//! Terminal front end for the spike: wording, PIN prompt and status printing.
//! All card logic lives in `lacre_core::card`.

use lacre_core::{
    card::{
        Card,
        pin::{self, PinError, Purpose},
        reader::{self, OpenError},
        state::{Open, Transaction},
        status::{CardStatus, SlotStatus, Touch},
    },
    keys::group_hex,
};
use secrecy::SecretString;
use zeroize::Zeroizing;

/// The friendly explanation shown whenever the card is held by another app.
pub const BUSY_HELP: &str = "\
Your YubiKey is busy: another app has exclusive access to it.
This is usually GnuPG (scdaemon), for example when Thunderbird uses your YubiKey.

To continue, do one of these, then try again:
  • Quit Thunderbird (or the other app using your YubiKey)
  • Or run:  gpgconf --kill scdaemon
  • Or, to let GnuPG share the YubiKey from now on, add this line to
    ~/.gnupg/scdaemon.conf:   pcsc-shared";

pub fn open_one(ident: Option<&str>) -> anyhow::Result<Card<Open>> {
    reader::open_one(ident).map_err(|e| match e {
        OpenError::Busy => anyhow::anyhow!("{BUSY_HELP}"),
        OpenError::NoCard | OpenError::Scan(reader::ScanError::NoReaders) => {
            anyhow::anyhow!("No YubiKey found. Plug in your YubiKey and try again.")
        }
        OpenError::NotFound(id) => {
            anyhow::anyhow!("No YubiKey with ID {id} found. Run `list` to see connected keys.")
        }
        OpenError::Several(ids) => anyhow::anyhow!(
            "More than one YubiKey is connected. Choose one with --card:\n  {}",
            ids.join("\n  ")
        ),
        other => anyhow::anyhow!("{other}"),
    })
}

/// Ask the human for the PIN at the terminal and present it once. Never retries.
pub fn pin_prompt(tx: &mut Card<Transaction<'_>>, purpose: Purpose) -> anyhow::Result<()> {
    let left = pin::attempts_left(tx)?;
    if left == 0 {
        anyhow::bail!(
            "Your YubiKey's PIN is locked after too many wrong attempts.\n\
             You can unlock it with your reset code or admin PIN using YubiKey Manager.\n\
             Nothing was sent to your YubiKey."
        );
    }

    eprintln!();
    eprintln!(
        "Enter your YubiKey PIN to {}.",
        match purpose {
            Purpose::Decrypt => "decrypt",
            Purpose::Sign => "sign",
        }
    );
    if left < 3 {
        eprintln!(
            "⚠️  Careful: {left} {} left before your YubiKey locks the PIN.",
            plural(left)
        );
    }

    // rpassword reads from /dev/tty with echo off. Wrap immediately so the buffer is zeroized.
    let typed = Zeroizing::new(rpassword::prompt_password("PIN: ")?);
    let pin = SecretString::from(typed.as_str());

    pin::verify_once(tx, purpose, pin).map_err(|e| match e {
        PinError::Locked => anyhow::anyhow!("Your YubiKey's PIN is locked. Nothing was sent."),
        PinError::TooShort { min } => anyhow::anyhow!(
            "YubiKey PINs have at least {min} characters. Nothing was sent to your YubiKey."
        ),
        PinError::TooLong { max } => anyhow::anyhow!(
            "That PIN is too long (your YubiKey allows up to {max}). Nothing was sent."
        ),
        PinError::Wrong { attempts_left: 0 } => anyhow::anyhow!(
            "That PIN wasn't right, and your YubiKey's PIN is now locked.\n\
             You can unlock it with your reset code or admin PIN using YubiKey Manager."
        ),
        PinError::Wrong { attempts_left: n } => {
            anyhow::anyhow!("That PIN wasn't right. {n} {} left.", plural(n))
        }
        PinError::Card(d) => anyhow::anyhow!("The YubiKey didn't accept the PIN ({d})."),
    })
}

fn plural(n: u8) -> &'static str {
    if n == 1 { "attempt" } else { "attempts" }
}

pub fn print_status(s: &CardStatus) {
    println!("Card {}", s.ident);
    println!(
        "  Manufacturer:      {} (0x{:04X})",
        s.manufacturer, s.manufacturer_id
    );
    println!("  Serial:            {:08X}", s.serial);
    println!(
        "  OpenPGP version:   {}.{}",
        s.spec_version.0, s.spec_version.1
    );
    if let Some(fw) = &s.firmware {
        println!("  Firmware:          {fw}");
    }
    println!(
        "  Cardholder:        {}",
        s.cardholder_name.as_deref().unwrap_or("(not set)")
    );
    println!(
        "  Public key URL:    {}",
        s.url.as_deref().unwrap_or("(not set)")
    );
    println!(
        "  Login data:        {}",
        s.login.as_deref().unwrap_or("(not set)")
    );
    for (label, slot) in [
        ("Signing", &s.signing),
        ("Decryption", &s.decryption),
        ("Authentication", &s.authentication),
    ] {
        print_slot(label, slot);
    }
    match s.signatures_made {
        Some(n) => println!("  Signatures made:   {n}"),
        None => println!("  Signatures made:   (unreadable)"),
    }
    println!(
        "  PIN retries left:  user PIN {}, reset code {}, admin PIN {}",
        s.pin_attempts_left, s.reset_code_attempts_left, s.admin_pin_attempts_left
    );
    println!(
        "  Signing PIN:       {}",
        if s.signing_pin_valid_once {
            "valid for one signature (asks for the PIN on every signature)"
        } else {
            "stays valid for several signatures"
        }
    );
    println!("  User PIN max len:  {}", s.pin_max_len);
    println!(
        "  KDF (PIN hashing): {}",
        match s.kdf_enabled {
            Some(true) => "ON",
            Some(false) => "off",
            None => "not supported / off",
        }
    );
}

fn print_slot(label: &str, slot: &SlotStatus) {
    println!("  {label} key:");
    match &slot.key {
        Some(k) => {
            println!("    Fingerprint:     {}", group_hex(&k.fingerprint));
            println!("    Algorithm:       {}", k.algorithm);
            if let Some(t) = k.created {
                println!("    Created:         {} UTC", utc_date(t));
            }
        }
        None => println!("    (empty slot)"),
    }
    let touch = match slot.touch {
        Touch::NotSupported => "(not supported)".to_string(),
        Touch::Off => "Off".into(),
        Touch::EveryUse => "On (every use)".into(),
        Touch::Cached => "Cached".into(),
        Touch::Unknown(b) => format!("Unknown (0x{b:02X})"),
    };
    println!("    Touch policy:    {touch}");
}

/// Convert a Unix timestamp to "YYYY-MM-DD HH:MM" (UTC) without pulling in a date crate.
pub fn utc_date(secs: u32) -> String {
    let secs = i64::from(secs);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(utc_date(0), "1970-01-01 00:00");
        assert_eq!(utc_date(1_700_000_000), "2023-11-14 22:13");
        assert_eq!(utc_date(951_782_400), "2000-02-29 00:00");
    }
}
