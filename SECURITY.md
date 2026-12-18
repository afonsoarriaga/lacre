# Security

Lacre handles private keys, PINs and decrypted messages, so security reports are very welcome.

## Reporting a problem

Report it privately: open this repository's **Security** tab and choose **Report a
vulnerability**. Please don't open a public issue. Include what you found, how to reproduce it,
and which version of Lacre you used (Lacre ▸ About Lacre).

You'll get an answer as soon as possible. Once a fix is released, the report can be published
with credit to you, if you like.

## What's in scope

- The app and its Rust core, in this repository.
- How Lacre stores your key on the Mac, talks to the YubiKey, and handles PINs.
- The release builds published here.

Bugs in the libraries Lacre uses (rPGP, openpgp-card and others) are best reported to their
projects too.

## Supported versions

Only the latest release gets security fixes.
