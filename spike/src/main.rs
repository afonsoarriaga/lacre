//! Lacre development tool.
//!
//! Exercises the crate stack (rPGP + openpgp-card + card-backend-pcsc + openpgp-card-rpgp) against a
//! real OpenPGP card from the terminal. Dev-only; never shipped.
//!
//! Safety: this program never performs admin or destructive card operations (enforced by
//! clippy.toml), never retries a PIN, and reads PINs only from the terminal.

mod term;

use std::{
    io::{Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use anyhow::Context;
use clap::{Parser, Subcommand};
use lacre_core::{
    card::{
        CardSlot, KeyType,
        pin::Purpose,
        reader::{self, ReaderSlot},
        status,
    },
    keys::{self, group_hex},
    message as ops,
};
use zeroize::Zeroizing;

use crate::term::BUSY_HELP;

#[derive(Parser)]
#[command(name = "lacre-spike", about = "Development tool: OpenPGP card + rPGP")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List connected OpenPGP cards (read-only).
    List,
    /// Show card status: keys, algorithms, touch policy, PIN retry counters (read-only).
    Status {
        /// Card ident (e.g. 0006:12345678); needed only if several cards are connected.
        #[arg(long)]
        card: Option<String>,
    },
    /// Encrypt stdin to a public key (software only; doesn't touch the card).
    Encrypt {
        /// Recipient public key file (.asc or binary).
        #[arg(long)]
        to: PathBuf,
        /// Only encrypt to the subkey with this fingerprint (hex, spaces allowed).
        #[arg(long)]
        subkey: Option<String>,
    },
    /// Decrypt stdin using the card. Asks for the PIN once.
    Decrypt {
        #[arg(long)]
        card: Option<String>,
        /// Your public key. Recommended: used to check the card matches, and to check signatures.
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Don't ask for the PIN: only shows whether the YubiKey is still unlocked from an
        /// earlier PIN entry. Costs no PIN attempt (the card just answers "PIN needed").
        #[arg(long)]
        no_pin: bool,
    },
    /// Lock the YubiKey again (forget an earlier PIN entry), like unplugging it. Changes nothing
    /// stored on the card.
    Lock,
    /// Make a detached signature over stdin using the card, then verify it. Asks for the PIN once.
    Sign {
        #[arg(long)]
        card: Option<String>,
        /// Your public key (required: used to match the card and verify the result).
        #[arg(long)]
        pubkey: PathBuf,
    },
    /// Interop only (D10): a throwaway key on "this Mac" from a fresh recovery secret: writes
    /// public.asc, secret.bin (the recovery secret) and data.sig (a signature over "data").
    MacKeyForInterop {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        dir: PathBuf,
    },
    /// Interop only (D10): decrypt stdin with the key in `dir` (from mac-key-for-interop).
    MacKeyDecrypt {
        #[arg(long)]
        dir: PathBuf,
    },
    /// Interop only (D18): an archive of `files` with `text`, signed with the key in `dir`
    /// (from mac-key-for-interop) and encrypted to `to` and that key, to stdout (`.tar.gpg`).
    MacKeyArchive {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        to: PathBuf,
        #[arg(long)]
        text: String,
        files: Vec<PathBuf>,
    },
    /// Check a detached signature over stdin (software only).
    Verify {
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        sig: PathBuf,
    },
}

fn main() -> ExitCode {
    // Deliberately no logger: openpgp-card can log APDUs (PIN, session keys) at debug/trace.
    // Those levels are also compiled out via the `log` max_level features in Cargo.toml.
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("\n{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn touch_hint() {
    eprintln!("👆 Touch your YubiKey now (its light is blinking).");
}

fn run(cmd: Cmd) -> anyhow::Result<()> {
    match cmd {
        Cmd::List => list(),
        Cmd::Status { card } => {
            let mut c = term::open_one(card.as_deref())?;
            term::print_status(&status::read_status(&mut c)?);
            Ok(())
        }
        Cmd::Encrypt { to, subkey } => {
            let cert = keys::load_cert(&std::fs::read(&to).context("Couldn't read --to file")?)?;
            let only = subkey.map(|s| parse_hex_fp(&s)).transpose()?;
            let data = read_stdin()?;
            let armored = ops::encrypt(&cert, &data, only.as_deref())?;
            std::io::stdout().write_all(armored.as_bytes())?;
            Ok(())
        }
        Cmd::Decrypt {
            card,
            pubkey,
            no_pin,
        } => decrypt(card.as_deref(), pubkey, no_pin),
        Cmd::Lock => lock(),
        Cmd::Sign { card, pubkey } => sign(card.as_deref(), &pubkey),
        Cmd::MacKeyForInterop { user_id, dir } => {
            let in_two_years = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs() as u32
                + 2 * 365 * 86_400;
            let recovery = lacre_core::mac_key::Recovery::generate();
            let key = recovery.new_key(&user_id, in_two_years)?;
            std::fs::write(dir.join("public.asc"), key.public_key_armored()?)?;
            std::fs::write(dir.join("secret.bin"), &recovery.secret()[..])?;
            let sig = recovery
                .sign_file(b"data", "data", key.public_key(), &[], false)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            std::fs::write(dir.join("data.sig"), sig)?;
            Ok(())
        }
        Cmd::MacKeyDecrypt { dir } => {
            let secret = zeroize::Zeroizing::new(std::fs::read(dir.join("secret.bin"))?);
            let recovery = lacre_core::mac_key::Recovery::from_secret(&secret)
                .ok_or_else(|| anyhow::anyhow!("not a recovery secret"))?;
            let own = keys::load_cert(&std::fs::read(dir.join("public.asc"))?)?;
            let out = recovery
                .decrypt(&read_stdin()?, &own, &[])
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            std::io::Write::write_all(&mut std::io::stdout(), &out.plaintext)?;
            Ok(())
        }
        Cmd::MacKeyArchive {
            dir,
            to,
            text,
            files,
        } => {
            let secret = zeroize::Zeroizing::new(std::fs::read(dir.join("secret.bin"))?);
            let recovery = lacre_core::mac_key::Recovery::from_secret(&secret)
                .ok_or_else(|| anyhow::anyhow!("not a recovery secret"))?;
            let own = keys::load_cert(&std::fs::read(dir.join("public.asc"))?)?;
            let recipient = keys::load_cert(&std::fs::read(&to)?)?;
            let mut contents = Vec::new();
            for f in &files {
                let name = f
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                contents.push((name, std::fs::read(f)?));
            }
            let named: Vec<(&str, &[u8])> = contents
                .iter()
                .map(|(n, d)| (n.as_str(), d.as_slice()))
                .collect();
            let archive = lacre_core::archive::make(Some(&text), &named)?;
            let out = recovery
                .sign_archive(&archive, &own, &[recipient], true)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            std::io::Write::write_all(&mut std::io::stdout(), &out)?;
            Ok(())
        }
        Cmd::Verify { pubkey, sig } => {
            let cert = keys::load_cert(&std::fs::read(&pubkey)?)?;
            let sig = ops::parse_signature(&std::fs::read(&sig)?)?;
            let data = read_stdin()?;
            let fp = ops::verify_detached(&cert, &sig, &data)?;
            eprintln!("✅ Good signature, made by key {}", group_hex(&fp));
            Ok(())
        }
    }
}

fn list() -> anyhow::Result<()> {
    let slots = reader::scan()?;
    let mut any_busy = false;
    for slot in slots {
        match slot {
            ReaderSlot::Card { reader, mut card } => {
                let mut tx = card.transaction()?;
                let ident = tx.application_identifier()?.ident();
                let name = tx.cardholder_name().unwrap_or_default();
                println!(
                    "✅ {ident}  {}  [{reader}]",
                    name.replace("<<", " ").replace('<', " ")
                );
            }
            ReaderSlot::Busy { reader } => {
                any_busy = true;
                println!("⏳ busy  [{reader}]");
            }
            ReaderSlot::Empty { reader } => println!("   (no card)  [{reader}]"),
            ReaderSlot::NotOpenPgp { reader, detail } => {
                println!("   (no OpenPGP application: {detail})  [{reader}]")
            }
            ReaderSlot::Failed { reader, detail } => {
                if reader::is_busy_message(&detail) {
                    any_busy = true;
                    println!("⏳ busy  [{reader}]");
                } else {
                    println!("   (error: {detail})  [{}]", reader);
                }
            }
        }
    }
    if any_busy {
        eprintln!("\n{BUSY_HELP}");
    }
    Ok(())
}

fn lock() -> anyhow::Result<()> {
    // Close our own connections first, then reset each OpenPGP card's reader.
    let readers: Vec<String> = reader::scan()?
        .into_iter()
        .filter_map(|slot| match slot {
            ReaderSlot::Card { reader, .. } => Some(reader),
            _ => None,
        })
        .collect();
    if readers.is_empty() {
        anyhow::bail!("No YubiKey found.");
    }
    for r in readers {
        reader::lock(&r).with_context(|| format!("Couldn't lock the YubiKey in {r}"))?;
        eprintln!("🔒 Locked the YubiKey in {r}. It will ask for the PIN again.");
    }
    Ok(())
}

fn decrypt(card: Option<&str>, pubkey: Option<PathBuf>, no_pin: bool) -> anyhow::Result<()> {
    let cert = pubkey
        .map(|p| {
            std::fs::read(&p)
                .map_err(anyhow::Error::from)
                .and_then(|b| keys::load_cert(&b))
        })
        .transpose()?;
    let input = read_stdin()?;

    let mut c = term::open_one(card)?;
    let mut tx = c.transaction()?;

    let card_fp = tx
        .fingerprint(KeyType::Decryption)?
        .context("Your YubiKey has no decryption key")?;

    let pubkey = match &cert {
        Some(cert) => {
            keys::component_by_fingerprint(cert, card_fp.as_bytes()).with_context(|| {
                format!(
                    "This public key doesn't belong to your YubiKey (card decryption key: {})",
                    group_hex(&hex::encode_upper(card_fp.as_bytes()))
                )
            })?
        }
        None => {
            // Derive the public key from the card (read-only). The ECDH KDF parameters are
            // guessed by openpgp-card-rpgp to match the card fingerprint; --pubkey is preferred.
            let cs = CardSlot::init_from_card(&mut tx, KeyType::Decryption, &touch_hint)?;
            cs.public_key().clone()
        }
    };

    // Find out whether the message is for us *before* asking for the PIN.
    let prepared = ops::prepare_decryption(&input[..], &pubkey)?;

    if !no_pin {
        term::pin_prompt(&mut tx, Purpose::Decrypt)?;
    }

    let cs = CardSlot::with_public_key(&mut tx, KeyType::Decryption, pubkey, &touch_hint)?;
    let out = match ops::finish_decryption(prepared, &cs, cert.as_slice()) {
        Ok(out) => out,
        Err(e) if no_pin => {
            eprintln!("\n🔒 The YubiKey is locked: it wants the PIN. (No PIN was sent.)");
            eprintln!("   Card said: {e:#}");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    drop(cs);
    if no_pin {
        eprintln!("\n🔓 The YubiKey was still unlocked: it decrypted without a PIN.");
    }

    eprintln!("\n✅ Decrypted.");
    match &out.signature {
        ops::SignatureCheck::NotSigned => eprintln!("   (The message wasn't signed.)"),
        ops::SignatureCheck::Good {
            key_fingerprint, ..
        } => {
            eprintln!("   ✅ Signed by key {}", group_hex(key_fingerprint))
        }
        ops::SignatureCheck::Rejected { reason, .. } => {
            eprintln!("   ❌ The signature checks out but isn't accepted: {reason:?}")
        }
        ops::SignatureCheck::Bad { .. } => {
            eprintln!("   ❌ The signature doesn't match: the message may have been changed.")
        }
        ops::SignatureCheck::UnknownSigner { issuers, .. } => {
            eprintln!(
                "   ⚠️  Signed by a key other than --pubkey: {}",
                issuers.join(", ")
            )
        }
    }
    eprintln!("----- message -----");
    std::io::stdout().write_all(&out.plaintext)?;
    std::io::stdout().flush()?;
    eprintln!("\n-------------------");
    Ok(())
}

fn sign(card: Option<&str>, pubkey: &PathBuf) -> anyhow::Result<()> {
    let cert = keys::load_cert(&std::fs::read(pubkey).context("Couldn't read --pubkey file")?)?;
    let data = read_stdin()?;

    let mut c = term::open_one(card)?;
    let mut tx = c.transaction()?;

    let card_fp = tx
        .fingerprint(KeyType::Signing)?
        .context("Your YubiKey has no signing key")?;
    let pk = keys::component_by_fingerprint(&cert, card_fp.as_bytes()).with_context(|| {
        format!(
            "This public key doesn't belong to your YubiKey (card signing key: {})",
            group_hex(&hex::encode_upper(card_fp.as_bytes()))
        )
    })?;

    term::pin_prompt(&mut tx, Purpose::Sign)?;

    let cs = CardSlot::with_public_key(&mut tx, KeyType::Signing, pk, &touch_hint)?;
    let sig = ops::sign_detached(&cs, &data)?;
    drop(cs);

    std::io::stdout().write_all(ops::armor_signature(&sig)?.as_bytes())?;

    let fp = ops::verify_detached(&cert, &sig, &data)
        .context("The YubiKey made a signature, but it doesn't verify against your public key")?;
    eprintln!(
        "\n✅ Signed, and the signature verifies (key {}).",
        group_hex(&fp)
    );
    Ok(())
}

fn read_stdin() -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin().read_to_end(&mut buf)?;
    Ok(buf)
}

fn parse_hex_fp(s: &str) -> anyhow::Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(clean).context("--subkey must be a hex fingerprint")
}
