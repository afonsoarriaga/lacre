# Lacre

OpenPGP for your Mac. Works with YubiKey and Apple Mail.

Lacre is a Mac app for OpenPGP. Drop or paste an encrypted message and Lacre opens it and tells
you who signed it. Write a message, add files if you like, and Lacre encrypts and signs it for
the people you choose. Your private key stays on your YubiKey, or on your Mac, locked by its
Secure Enclave.

- **Read:** messages, files and whole emails (PGP/MIME and inline PGP), with a plain answer
  about who signed them.
- **Write:** text and files, encrypted to your contacts and to you, and signed by you. Several
  files go out as one encrypted archive that GnuPG's `gpgtar` can open too.
- **Apple Mail:** click Decrypt in an encrypted email and read it right in Mail; signed emails
  are checked as they open, with who signed and whether you verified them. Turn on Mail's lock
  and seal, and Lacre encrypts and signs what you send (PGP/MIME, as Mailvelope and other
  OpenPGP apps read it).
- **Contacts:** found by email on keys.openpgp.org and on email providers' key directories
  (WKD). A contact is either "Verified by you" or "Not verified yet".
- **Your key:** made by Lacre with a 24-word recovery phrase, or the one already on your
  YubiKey. Publish it, renew it, or add an email, from the app.
- **No other software needed:** one sandboxed app, with no settings to get wrong.

Lacre hasn't been independently audited, but its source code is available at
[github.com/afonsoarriaga/lacre](https://github.com/afonsoarriaga/lacre). Feel free to audit it
yourself or throw your agents at it, and please report anything you find (see
[Security](#security)).

## Download

Lacre needs macOS 26 (Tahoe) or later. Get it from [lacre.cc](https://lacre.cc) or from
[Releases](https://github.com/afonsoarriaga/lacre/releases) on GitHub. Each release is notarised
by Apple, and its page lists the disk image's SHA-256 checksum.

Your key can live on the Mac itself, locked by its Secure Enclave, or on a YubiKey 5. To use
Lacre in Apple Mail, choose **Mail ▸ Settings ▸ Extensions** and tick Lacre.

## Build it yourself

You need the latest [Xcode](https://apps.apple.com/app/xcode/id497799835) (Lacre is built
with Xcode 27) and [rustup](https://rustup.rs). Nothing else: the right Rust version is
installed for you on the first build.

1. Install Xcode, open it once to finish its setup, then install rustup:
   ```sh
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```
2. Get the code and build the app:
   ```sh
   git clone https://github.com/afonsoarriaga/lacre.git
   cd lacre
   scripts/build.sh release
   ```
3. Open it, or drag it to your Applications folder:
   ```sh
   open build/DerivedData/Build/Products/Release/Lacre.app
   ```

The first build takes a few minutes. Your build isn't notarised, which doesn't matter for an app
you built on your own Mac.

To run all the automated tests: `scripts/test.sh`. They use made-up keys and never touch a
YubiKey.

## How it works

A Rust core does all the OpenPGP work, with [rPGP](https://github.com/rpgp/rpgp) for messages
and keys and [openpgp-card](https://codeberg.org/openpgp-card/openpgp-card) to talk to the
YubiKey. The SwiftUI app calls it through [UniFFI](https://github.com/mozilla/uniffi-rs). No
cryptography is written here.

Lacre only goes online to find and refresh keys (keys.openpgp.org and the contact's email
provider), to publish yours when you ask, and, once a day, to see at lacre.cc whether there's a
newer version. The key services can see which keys you look up; lacre.cc is told nothing.
There's no analytics or tracking.

More detail for developers is in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Screens and wording
are described in [docs/UX.md](docs/UX.md), and technical decisions in
[docs/DECISIONS.md](docs/DECISIONS.md).

## Security

Please report security problems privately, through this repository's **Security** tab
("Report a vulnerability"), not in a public issue. See [SECURITY.md](SECURITY.md).

## Licence

Lacre is free software: you can redistribute it and/or modify it under the terms of the
[GNU General Public License](LICENSE), version 3. It comes with no warranty. The licences of the libraries it includes are listed in About Lacre.

The name Lacre and its icon aren't covered by the licence: see [TRADEMARKS.md](TRADEMARKS.md).
