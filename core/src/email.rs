//! Emails carrying OpenPGP: PGP/MIME (RFC 3156: `multipart/encrypted` and `multipart/signed`),
//! inline PGP (an armored block as the email's text, as Mailvelope sends from Gmail), and the
//! email inside a decrypted PGP/MIME message, with its protected headers (the real subject).
//!
//! MIME parsing is mail-parser's (D17). Email is only ever turned into plain text: HTML is
//! converted to text, never shown.

use std::borrow::Cow;

use mail_parser::{MessageParser, MessagePart, MessageRef, PartKind};
use pgp::composed::SignedPublicKey;
use zeroize::Zeroizing;

use crate::detect::{ArmorKind, find_armor};
use crate::message::{SignatureCheck, check_file_signature, read_signed};

/// The OpenPGP content of an email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pgp {
    /// `multipart/encrypted`: the encrypted part, an OpenPGP message (armored or binary).
    Encrypted(Vec<u8>),
    /// `multipart/signed`: the signed part exactly as signed (CRLF line endings), and the
    /// signature.
    Signed { signed: Vec<u8>, signature: Vec<u8> },
    /// An ordinary email whose text holds an encrypted or signed armored block.
    Inline(String),
}

/// The OpenPGP content of `input`, if `input` is an email that has some.
pub fn pgp(input: &[u8]) -> Option<Pgp> {
    if !looks_like_email(input) {
        return None;
    }
    let msg = MessageParser::new().parse(input)?;
    let root = msg.root().root_part();
    if let Some(signed) = signed_parts(root) {
        return Some(signed);
    }
    if is_multipart(root, "encrypted", "application/pgp-encrypted") {
        let part = root
            .children()
            .find(|p| p.is_content_type("application", "octet-stream"))?;
        return Some(Pgp::Encrypted(part.decoded().into_owned()));
    }
    // Inline: the armored block in the text version, else in the HTML one turned into text.
    let text = msg.root().text_body().chain(msg.root().html_body());
    text.filter_map(|p| match p.kind() {
        PartKind::Text => p.text().map(|t| t.into_owned()),
        PartKind::Html => p.text().map(|h| mail_parser::html_to_text(&h)),
        _ => None,
    })
    .find(|t| {
        matches!(
            find_armor(t),
            Some((ArmorKind::Message | ArmorKind::SignedMessage, _))
        )
    })
    .map(Pgp::Inline)
}

/// The OpenPGP message to decrypt in `input`: an email's encrypted part, the armored block of
/// an inline-PGP email, or `input` itself.
pub fn message_to_decrypt(input: &[u8]) -> Cow<'_, [u8]> {
    match pgp(input) {
        Some(Pgp::Encrypted(payload)) => Cow::Owned(payload),
        Some(Pgp::Inline(text)) => match find_armor(&text) {
            Some((_, block)) => Cow::Owned(block.as_bytes().to_vec()),
            None => Cow::Borrowed(input),
        },
        _ => Cow::Borrowed(input),
    }
}

/// The attachments of an inline-PGP email, in the order `decrypted` shows them: they came
/// next to the encrypted text, each encrypted on its own (as Mailvelope sends them), if at all.
/// Empty for any other input.
pub fn inline_attachments(input: &[u8]) -> Vec<Attachment> {
    if !matches!(pgp(input), Some(Pgp::Inline(_))) {
        return Vec::new();
    }
    MessageParser::new()
        .parse(input)
        .map(|outer| attachments(outer.root(), Vec::new()))
        .unwrap_or_default()
}

/// The email to show after decrypting `input` to `plaintext`: `input` was an email, or the
/// plaintext is one (Gmail's `encrypted.asc` dropped on its own). `None` for other messages.
pub fn decrypted(input: &[u8], plaintext: &[u8]) -> Option<Email> {
    let outer = pgp(input).is_some().then_some(input);
    (outer.is_some() || is_mime_entity(plaintext)).then(|| read(outer, plaintext))
}

/// A signed email inside a decrypted one (signed, then encrypted as a whole), checked
/// against `signers`. The email shown is the signed part only: anything else in the
/// decrypted email isn't covered by the signature (D17). `input` is what was decrypted.
pub fn check_inner_signature(
    input: &[u8],
    plaintext: &[u8],
    signers: &[SignedPublicKey],
) -> Option<(Email, Checked)> {
    match pgp(plaintext)? {
        Pgp::Signed { signed, signature } => {
            let outer = pgp(input).is_some().then_some(input);
            let email = read(outer, &signed);
            Some((
                email,
                Checked {
                    signature: check_file_signature(&signed, &signature, signers),
                    signed,
                    signatures: vec![signature],
                },
            ))
        }
        _ => None,
    }
}

/// A signature check on an email.
pub struct Checked {
    pub signature: SignatureCheck,
    /// The exact bytes that were signed, for checking again later.
    pub signed: Vec<u8>,
    /// The signatures, for checking again later (`message::recheck_signatures`).
    pub signatures: Vec<Vec<u8>>,
}

/// Check a signed email that isn't encrypted (PGP/MIME, or inline). `None` if `input` isn't
/// a signed email. The email shown is what was signed (D17): for PGP/MIME the signed part
/// only, never other parts next to it; for inline PGP the signed text, with the email's
/// attachments marked as outside the signature.
pub fn check_signed(
    input: &[u8],
    signers: &[SignedPublicKey],
) -> Option<anyhow::Result<(Email, Checked)>> {
    match pgp(input)? {
        Pgp::Signed { signed, signature } => {
            let email = read(Some(input), &signed);
            let checked = Checked {
                signature: check_file_signature(&signed, &signature, signers),
                signed,
                signatures: vec![signature],
            };
            Some(Ok((email, checked)))
        }
        Pgp::Inline(text) => Some(read_signed(text.as_bytes(), signers).map(|m| {
            let email = read(Some(input), &m.text);
            let checked = Checked {
                signature: m.signature,
                signed: m.text,
                signatures: m.signatures,
            };
            (email, checked)
        })),
        Pgp::Encrypted(_) => None,
    }
}

/// The signed part (canonical, CRLF) and signature of a `multipart/signed` part.
fn signed_parts(part: MessagePart<'_>) -> Option<Pgp> {
    if !is_multipart(part, "signed", "application/pgp-signature") {
        return None;
    }
    let mut children = part.children();
    let signed = children.next()?;
    let signature = children.next()?;
    signature
        .is_content_type("application", "pgp-signature")
        .then(|| Pgp::Signed {
            signed: crlf(signed.raw()),
            signature: signature.decoded().into_owned(),
        })
}

fn is_multipart(part: MessagePart<'_>, subtype: &str, protocol: &str) -> bool {
    part.is_content_type("multipart", subtype)
        && part
            .content_type()
            .and_then(|c| c.attribute("protocol"))
            .is_some_and(|p| p.eq_ignore_ascii_case(protocol))
}

/// Line endings as CRLF, as RFC 3156 signatures are made over (files saved on a Mac or Linux
/// often have bare LF).
fn crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 32);
    let mut prev = 0u8;
    for &b in data {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

/// A header block first, with at least one field that only emails have. Plain text, armored
/// blocks and files don't start like this.
pub fn looks_like_email(input: &[u8]) -> bool {
    const FIELDS: [&str; 10] = [
        "from",
        "to",
        "subject",
        "date",
        "content-type",
        "mime-version",
        "message-id",
        "received",
        "return-path",
        "delivered-to",
    ];
    let head = &input[..input.len().min(64 * 1024)];
    let mut known = false;
    for (i, line) in head.split(|&b| b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            return known && i > 0;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            if i == 0 {
                return false;
            }
            continue; // A folded header line.
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return false;
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|b| b.is_ascii_graphic()) {
            return false;
        }
        known |= FIELDS
            .iter()
            .any(|f| f.as_bytes().eq_ignore_ascii_case(name));
    }
    false
}

/// Whether decrypted content is an email (the inside of a PGP/MIME message) rather than text:
/// a header block with a Content-Type.
pub fn is_mime_entity(content: &[u8]) -> bool {
    looks_like_email(content)
        && MessageParser::new()
            .parse_headers(content)
            .is_some_and(|m| m.content_type().is_some())
}

/// An email to show: its headers, its text, its attachments.
#[derive(Debug, Default)]
pub struct Email {
    pub subject: Option<String>,
    pub from: Vec<Mailbox>,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    /// Unix seconds.
    pub date: Option<i64>,
    pub text: Zeroizing<String>,
    pub attachments: Vec<Attachment>,
    /// The sender (and recipients) came from inside what was signed ("protected headers"),
    /// under a good signature. Otherwise they came from the email as it arrived, which anyone
    /// can change. Set by `settle_headers`.
    pub protected_headers: bool,
    /// The headers inside the content, not used yet: whether they may replace the outer ones
    /// depends on the signature (`settle_headers`).
    pub inner: Option<Box<Headers>>,
    /// The attachments came with the email, outside what was encrypted or signed (inline PGP).
    pub outside_attachments: bool,
}

/// Headers found inside what was encrypted or signed.
#[derive(Debug, Default)]
pub struct Headers {
    pub subject: Option<String>,
    pub from: Vec<Mailbox>,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    pub date: Option<i64>,
}

impl Email {
    /// Use the headers inside the content (protected headers), now that the signature is known.
    /// Encryption doesn't say who wrote an email: anyone with your public key can put any From
    /// inside. So the sender, recipients and date inside replace the outer ones only under a
    /// good signature; the subject inside is used either way (it's what was encrypted).
    pub fn settle_headers(&mut self, good_signature: bool) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        if let Some(subject) = inner.subject {
            self.subject = Some(subject);
        }
        if good_signature && !inner.from.is_empty() {
            self.from = inner.from;
            if !inner.to.is_empty() {
                self.to = inner.to;
            }
            if !inner.cc.is_empty() {
                self.cc = inner.cc;
            }
            if inner.date.is_some() {
                self.date = inner.date;
            }
            self.protected_headers = true;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub name: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug)]
pub struct Attachment {
    /// Safe to suggest when saving: no folders.
    pub name: String,
    pub data: Zeroizing<Vec<u8>>,
}

/// The email to show. `outer` is the email as it arrived (its headers: From, To, Date,
/// Subject); `content` is what was decrypted or signed: an email (MIME) or plain text. Headers
/// inside the content (protected headers) are kept aside in `inner`, for `settle_headers` once
/// the signature is known.
pub fn read(outer: Option<&[u8]>, content: &[u8]) -> Email {
    let mut email = Email::default();
    // Only an inline-PGP email's attachments go with its text; PGP/MIME parts are read from
    // the content alone.
    let outer_is_inline = outer.is_some_and(|o| matches!(pgp(o), Some(Pgp::Inline(_))));
    let outer = outer.and_then(|o| MessageParser::new().parse(o));
    if let Some(outer) = &outer {
        set_headers(&mut email, outer.root());
    }
    if !is_mime_entity(content) {
        // Inline PGP: the text was encrypted on its own; the email's attachments (each
        // encrypted on its own, if at all) are offered as they are.
        email.text = Zeroizing::new(String::from_utf8_lossy(content).into_owned());
        if let Some(outer) = &outer
            && outer_is_inline
        {
            email.attachments = attachments(outer.root(), Vec::new());
            email.outside_attachments = !email.attachments.is_empty();
        }
        return email;
    }
    let Some(msg) = MessageParser::new().parse(content) else {
        return email;
    };
    let root = msg.root();
    let mut inner = Email::default();
    set_headers(&mut inner, root);
    if outer.is_none() {
        // The content is the whole email (no outer one): its headers are all there is to show,
        // signed or not (`settle_headers` says whether a signature covers them).
        set_headers(&mut email, root);
    }
    if inner.subject.is_some() || !inner.from.is_empty() {
        email.inner = Some(Box::new(Headers {
            subject: inner.subject,
            from: inner.from,
            to: inner.to,
            cc: inner.cc,
            date: inner.date,
        }));
    }

    // The text: text versions first, HTML turned into text when there's no text version.
    let mut text = Zeroizing::new(String::new());
    let mut media = Vec::new();
    for part in root.text_body() {
        if is_protected_headers_display(part) {
            continue;
        }
        let piece = match part.kind() {
            PartKind::Text => part.text().map(|t| Zeroizing::new(t.into_owned())),
            PartKind::Html => part
                .text()
                .map(|h| Zeroizing::new(mail_parser::html_to_text(&h))),
            _ => {
                media.push(part);
                None
            }
        };
        if let Some(piece) = piece {
            if !text.is_empty() {
                text.push_str("\n\n");
            }
            text.push_str(piece.trim_end());
        }
    }
    email.text = Zeroizing::new(text.replace("\r\n", "\n"));
    email.attachments = attachments(root, media);
    email
}

/// The attachments of `msg`, and `media`: pictures that were meant to appear in the text.
fn attachments<'m>(msg: MessageRef<'m>, media: Vec<MessagePart<'m>>) -> Vec<Attachment> {
    let mut out = Vec::new();
    for part in msg.attachments().chain(media) {
        // Not the parts that make up PGP/MIME. A file sent as application/pgp-encrypted (an
        // encrypted file next to an inline-PGP text) has a name, and is kept.
        if part.is_content_type("application", "pgp-signature")
            || (part.is_content_type("application", "pgp-encrypted")
                && part.attachment_name().is_none())
            || is_protected_headers_display(part)
        {
            continue;
        }
        let name = part
            .attachment_name()
            .and_then(crate::message::safe_file_name)
            .unwrap_or_else(|| match part.kind() {
                PartKind::Message(_) => "Attached email.eml".to_string(),
                _ => format!("Attachment {}", out.len() + 1),
            });
        let data = match part.kind() {
            PartKind::Message(m) => Zeroizing::new(m.raw().to_vec()),
            _ => Zeroizing::new(part.decoded().into_owned()),
        };
        out.push(Attachment { name, data });
    }
    out
}

/// Thunderbird and others add a part that repeats the protected headers ("Subject: …") for
/// mail programs that don't know them. Lacre shows the headers already.
fn is_protected_headers_display(part: MessagePart<'_>) -> bool {
    part.content_type()
        .is_some_and(|c| c.has_attribute("protected-headers"))
}

fn set_headers(email: &mut Email, msg: MessageRef<'_>) {
    let line = crate::detect::plain_line;
    if let Some(s) = msg.subject() {
        email.subject = Some(line(s));
    }
    let list = |l: Option<mail_parser::AddressList<'_>>| -> Option<Vec<Mailbox>> {
        let l = l?;
        let all: Vec<Mailbox> = l
            .mailboxes()
            .map(|m| Mailbox {
                name: m.name().map(line).filter(|n| !n.is_empty()),
                email: m.address().map(line),
            })
            .collect();
        (!all.is_empty()).then_some(all)
    };
    if let Some(from) = list(msg.from()) {
        email.from = from;
    }
    if let Some(to) = list(msg.to()) {
        email.to = to;
    }
    if let Some(cc) = list(msg.cc()) {
        email.cc = cc;
    }
    if let Some(date) = msg.date() {
        email.date = Some(date.to_timestamp());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($path:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../testdata/email/",
                $path
            ))
            .as_slice()
        };
    }

    #[test]
    fn recognises_emails() {
        assert!(looks_like_email(fixture!("encrypted.eml")));
        assert!(looks_like_email(b"Subject: Hi\n\nHello"));
        assert!(!looks_like_email(b"Hello there\n\nHow are you?"));
        assert!(!looks_like_email(b"Note: buy milk\n\nok"));
        assert!(!looks_like_email(b"-----BEGIN PGP MESSAGE-----\n\nabc"));
        assert!(!looks_like_email(
            b"Subject: no blank line after the headers"
        ));
        assert!(!looks_like_email(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn pgp_mime_encrypted() {
        let Some(Pgp::Encrypted(payload)) = pgp(fixture!("encrypted.eml")) else {
            panic!("expected an encrypted email");
        };
        assert!(payload.starts_with(b"-----BEGIN PGP MESSAGE-----"));
        // Base64-encoded encrypted part: the same OpenPGP message, decoded.
        let Some(Pgp::Encrypted(payload)) = pgp(fixture!("encrypted-html.eml")) else {
            panic!("expected an encrypted email");
        };
        assert!(payload.starts_with(b"-----BEGIN PGP MESSAGE-----"));
    }

    #[test]
    fn pgp_mime_signed_part_is_canonical() {
        let Some(Pgp::Signed { signed, signature }) = pgp(fixture!("signed.eml")) else {
            panic!("expected a signed email");
        };
        assert!(signed.starts_with(b"Content-Type: multipart/mixed"));
        assert!(signed.ends_with(b"--signed-mixed--"));
        assert!(signature.starts_with(b"-----BEGIN PGP SIGNATURE-----"));
        // Saved with bare LF: the same signed bytes after canonicalisation.
        let Some(Pgp::Signed { signed: lf, .. }) = pgp(fixture!("signed-textmode-lf.eml")) else {
            panic!("expected a signed email");
        };
        assert_eq!(lf, signed);
    }

    #[test]
    fn inline_pgp() {
        let Some(Pgp::Inline(text)) = pgp(fixture!("inline.eml")) else {
            panic!("expected inline PGP");
        };
        assert!(text.contains("-----BEGIN PGP MESSAGE-----"));
        assert!(!text.contains("=3D"), "quoted-printable is decoded");
        assert_eq!(pgp(b"Subject: Hi\n\nJust text."), None);
    }

    #[test]
    fn signed_email_contents() {
        let input = fixture!("signed.eml");
        let email = read(None, input);
        assert_eq!(email.subject.as_deref(), Some("Minutes"));
        assert_eq!(
            email.from,
            vec![Mailbox {
                name: Some("Lacre Test rsa".into()),
                email: Some("rsa@test.invalid".into())
            }]
        );
        assert_eq!(email.to[0].email.as_deref(), Some("cv25519@test.invalid"));
        assert_eq!(email.date, Some(1_794_303_000));
        assert_eq!(
            email.text.as_str(),
            "The minutes are attached. Please check the numbers."
        );
        // The signature isn't an attachment.
        assert_eq!(email.attachments.len(), 1);
        assert_eq!(email.attachments[0].name, "minutes.bin");
        assert_eq!(
            email.attachments[0].data.as_slice(),
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
        );
    }

    #[test]
    fn plain_text_content_keeps_the_outer_headers() {
        let email = read(
            Some(fixture!("inline.eml")),
            b"Hi! Inline from Mailvelope.\n",
        );
        assert_eq!(email.subject.as_deref(), Some("Inline test"));
        assert_eq!(email.text.as_str(), "Hi! Inline from Mailvelope.\n");
        assert!(email.attachments.is_empty());
    }
}

/// End to end with the GnuPG-made emails: software test keys only (no YubiKey).
#[cfg(test)]
mod gnupg_emails {
    use pgp::composed::{Deserializable, SignedSecretKey};
    use pgp::types::KeyDetails;

    use super::*;
    use crate::detect::{Detected, detect};
    use crate::keys::{fp_hex, load_cert};
    use crate::message::{finish_decryption, prepare_decryption, recheck_signatures};

    macro_rules! fixture {
        ($path:literal) => {
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/", $path)).as_slice()
        };
    }

    /// You (cv25519, the recipient) and Ana (rsa, the sender), in that order.
    fn signers() -> Vec<SignedPublicKey> {
        vec![
            load_cert(fixture!("gnupg/cv25519/public.asc")).unwrap(),
            load_cert(fixture!("gnupg/rsa/public.asc")).unwrap(),
        ]
    }

    /// Decrypt as the YubiKey would, with the test key's encryption subkey.
    fn decrypt(input: &[u8]) -> (Zeroizing<Vec<u8>>, SignatureCheck) {
        let (tsk, _) =
            SignedSecretKey::from_reader_single(fixture!("gnupg/cv25519/secret-TEST-ONLY.asc"))
                .unwrap();
        let message = message_to_decrypt(input);
        let mut last = None;
        for sub in &tsk.secret_subkeys {
            if let Ok(prepared) = prepare_decryption(&message[..], &sub.key) {
                let out = finish_decryption(prepared, &sub.key, &signers()).unwrap();
                return (out.plaintext, out.signature);
            }
            last = Some(sub.key.fingerprint());
        }
        panic!("not for the test key ({last:?})");
    }

    fn signed_by_ana(check: &SignatureCheck) -> bool {
        let ana = load_cert(fixture!("gnupg/rsa/public.asc")).unwrap();
        matches!(check, SignatureCheck::Good { signer: 1, key_fingerprint, .. }
            if ana.public_subkeys.iter().any(|k| fp_hex(&k.key.fingerprint()) == *key_fingerprint))
    }

    /// The file name GnuPG stores in a message comes back (Lacre's own messages store none:
    /// rPGP's message builder always leaves it empty, so names come from the file's name).
    #[test]
    fn file_name_stored_by_gnupg() {
        let (tsk, _) =
            SignedSecretKey::from_reader_single(fixture!("gnupg/cv25519/secret-TEST-ONLY.asc"))
                .unwrap();
        let input = fixture!("gnupg/cv25519/encrypted.asc");
        let sub = tsk
            .secret_subkeys
            .iter()
            .find(|s| prepare_decryption(input, &s.key).is_ok())
            .unwrap();
        let prepared = prepare_decryption(input, &sub.key).unwrap();
        let out = finish_decryption(prepared, &sub.key, &signers()).unwrap();
        assert_eq!(out.file_name.as_deref(), Some("plain.txt"));
    }

    #[test]
    fn encrypted_email_with_protected_subject() {
        let input = fixture!("email/encrypted.eml");
        assert!(matches!(
            detect(input),
            Detected::Encrypted { armored: true, .. }
        ));
        let (plaintext, signature) = decrypt(input);
        assert!(signed_by_ana(&signature));
        let mut email = decrypted(input, &plaintext).expect("an email");
        email.settle_headers(signed_by_ana(&signature));
        assert_eq!(email.subject.as_deref(), Some("Lunch on Friday"));
        assert_eq!(email.from[0].email.as_deref(), Some("rsa@test.invalid"));
        assert_eq!(email.date, Some(1_794_303_000));
        assert_eq!(
            email.text.as_str(),
            "Olá!\n\nShall we meet at the café at 12:30? The agenda is attached.\n\nAna"
        );
        assert_eq!(email.attachments.len(), 1);
        assert_eq!(email.attachments[0].name, "agenda.txt");
        assert_eq!(
            email.attachments[0].data.as_slice(),
            b"1. Soup\n2. Coffee\n"
        );
    }

    #[test]
    fn encrypted_part_on_its_own() {
        // Gmail offers the encrypted part as "encrypted.asc": the email inside still shows.
        let input = fixture!("email/encrypted-attachment.asc");
        let (plaintext, _) = decrypt(input);
        let email = decrypted(input, &plaintext).expect("an email");
        assert_eq!(email.subject.as_deref(), Some("Lunch on Friday"));
        assert_eq!(email.date, None);
        assert!(email.text.starts_with("Olá!"));
    }

    #[test]
    fn html_only_email_becomes_text() {
        let input = fixture!("email/encrypted-html.eml");
        let (plaintext, signature) = decrypt(input);
        assert_eq!(signature, SignatureCheck::NotSigned);
        let email = decrypted(input, &plaintext).expect("an email");
        assert_eq!(email.subject.as_deref(), Some("Status report"));
        assert!(email.text.contains("Status"), "{}", *email.text);
        assert!(
            email.text.contains("All systems normal."),
            "{}",
            *email.text
        );
        for hidden in ["alert", "color", "tracker", "<"] {
            assert!(!email.text.contains(hidden), "{hidden} in {}", *email.text);
        }
    }

    #[test]
    fn inline_pgp_email() {
        let input = fixture!("email/inline.eml");
        assert!(matches!(detect(input), Detected::Encrypted { .. }));
        let (plaintext, signature) = decrypt(input);
        assert!(signed_by_ana(&signature));
        let email = decrypted(input, &plaintext).expect("an email");
        assert_eq!(email.subject.as_deref(), Some("Inline test"));
        assert_eq!(email.text.as_str(), "Hi! Inline from Mailvelope.\n");
    }

    #[test]
    fn signed_emails() {
        let signers = signers();
        for name in ["signed.eml", "signed-textmode-lf.eml"] {
            let input = match name {
                "signed.eml" => fixture!("email/signed.eml"),
                _ => fixture!("email/signed-textmode-lf.eml"),
            };
            assert!(matches!(detect(input), Detected::Signed { .. }), "{name}");
            let (email, checked) = check_signed(input, &signers).unwrap().unwrap();
            assert!(
                signed_by_ana(&checked.signature),
                "{name}: {:?}",
                checked.signature
            );
            assert_eq!(email.attachments[0].name, "minutes.bin");
            // Checking again later (after adding a contact) gives the same answer.
            let again = recheck_signatures(&checked.signed, &checked.signatures, &signers);
            assert_eq!(again, checked.signature, "{name}");
        }
        // The subject came from outside the signed part.
        let (email, _) = check_signed(fixture!("email/signed.eml"), &signers)
            .unwrap()
            .unwrap();
        assert!(!email.protected_headers);
        assert!(!email.outside_attachments);
        let (_, changed) = check_signed(fixture!("email/signed-changed.eml"), &signers)
            .unwrap()
            .unwrap();
        assert_eq!(changed.signature, SignatureCheck::Bad { signer: Some(1) });
    }

    /// Only what was signed is shown: not a part added next to the signed one, nor (shown
    /// as such) a changed subject (D17).
    #[test]
    fn parts_added_to_a_signed_email_are_not_shown() {
        let signers = signers();
        let original = std::str::from_utf8(fixture!("email/signed.eml")).unwrap();
        let wrapped = original
            .replace("Subject: Minutes", "Subject: Please pay invoice 42")
            .replace(
                "--sig-outer--",
                "--sig-outer\nContent-Type: text/plain\n\nPay to IBAN XX00 0000.\n--sig-outer\n\
                 Content-Type: application/octet-stream\nContent-Disposition: attachment; \
                 filename=\"invoice.pdf\"\n\nAAAA\n--sig-outer--",
            );
        let (email, checked) = check_signed(wrapped.as_bytes(), &signers).unwrap().unwrap();
        assert!(signed_by_ana(&checked.signature));
        assert_eq!(
            email.text.as_str(),
            "The minutes are attached. Please check the numbers."
        );
        let names: Vec<&str> = email.attachments.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["minutes.bin"]);
        assert_eq!(email.subject.as_deref(), Some("Please pay invoice 42"));
        assert!(!email.protected_headers, "the subject isn't signed");
    }

    #[test]
    fn attachments_next_to_inline_signed_text_are_marked() {
        let signers = signers();
        let clearsigned = std::str::from_utf8(fixture!("gnupg/rsa/clearsigned.asc")).unwrap();
        let email = format!(
            "From: Ana <rsa@test.invalid>\nSubject: Notes\nMIME-Version: 1.0\n\
             Content-Type: multipart/mixed; boundary=\"b\"\n\n--b\nContent-Type: text/plain\n\n\
             {clearsigned}\n--b\nContent-Type: application/octet-stream\n\
             Content-Disposition: attachment; filename=\"extra.bin\"\n\nAAAA\n--b--\n"
        );
        let (email, checked) = check_signed(email.as_bytes(), &signers).unwrap().unwrap();
        assert!(signed_by_ana(&checked.signature));
        assert_eq!(email.attachments.len(), 1);
        assert!(email.outside_attachments);
        assert!(!email.protected_headers);
    }

    #[test]
    fn names_and_subjects_are_plain_lines() {
        let email = read(
            None,
            "From: \"Ana\u{202E}nimda\" <a@b.org>\nSubject: Hi\u{2067} there\nContent-Type: text/plain\n\nx"
                .as_bytes(),
        );
        assert_eq!(email.from[0].name.as_deref(), Some("Ananimda"));
        assert_eq!(email.subject.as_deref(), Some("Hi there"));
        assert_eq!(
            crate::detect::plain_line("al\u{00AD}ice\u{E0041}\u{3164} bank\u{2028}x"),
            "alice bank x"
        );
    }

    /// Anyone with your public key can encrypt an email with any From inside: the sender
    /// inside is shown only under a good signature (security review, 2026-12).
    #[test]
    fn inner_sender_needs_a_good_signature() {
        let outer = b"From: x@attacker.example\nTo: ana@example.org\nSubject: ...\n\nbody";
        let content = b"From: CEO <ceo@company.example>\nTo: ana@example.org\n\
                        Subject: Urgent wire\nContent-Type: text/plain\n\nPay now.";
        let mut unsigned = read(Some(outer), content);
        unsigned.settle_headers(false);
        assert_eq!(
            unsigned.from[0].email.as_deref(),
            Some("x@attacker.example")
        );
        assert_eq!(unsigned.subject.as_deref(), Some("Urgent wire"));
        assert!(!unsigned.protected_headers);
        let mut signed = read(Some(outer), content);
        signed.settle_headers(true);
        assert_eq!(signed.from[0].email.as_deref(), Some("ceo@company.example"));
        assert!(signed.protected_headers);
    }
}
