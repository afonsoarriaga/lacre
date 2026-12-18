//! Emails sent from Apple Mail through Lacre (D27): the email Mail is about to send, signed
//! (PGP/MIME `multipart/signed`, RFC 3156) and/or encrypted (`multipart/encrypted`). Only the
//! content is signed or encrypted: the subject and addresses stay readable, as most OpenPGP
//! emails have them (no protected headers).

use anyhow::Result;
use pgp::{composed::SignedPublicKey, crypto::hash::HashAlgorithm, types::SigningKey};
use rand::RngCore;

use crate::message;

/// `email` signed with `key`: its content in a `multipart/signed` with a detached signature.
pub fn signed(email: &[u8], key: &impl SigningKey) -> Result<Vec<u8>> {
    let parts = Split::new(email);
    let signature = message::sign_detached(key, &parts.content)?;
    let micalg = micalg(signature.signature.hash_alg());
    let armored = crlf(message::armor_signature(&signature)?.as_bytes());
    let b = boundary();
    let mut out = parts.outside(&format!(
        "multipart/signed; micalg={micalg}; protocol=\"application/pgp-signature\"; boundary=\"{b}\""
    ));
    out.extend_from_slice(
        format!("This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n--{b}\r\n")
            .as_bytes(),
    );
    // The line break before a boundary belongs to the boundary: the signed part is exactly
    // `content`.
    out.extend_from_slice(&parts.content);
    out.extend_from_slice(
        format!(
            "\r\n--{b}\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\
             Content-Description: OpenPGP digital signature\r\n\
             Content-Disposition: attachment; filename=\"signature.asc\"\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(&armored);
    out.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    Ok(out)
}

/// `email` encrypted to `recipients` (the caller includes the user) and, with `signer`, signed
/// inside the encryption: its content in a `multipart/encrypted`.
pub fn encrypted(
    email: &[u8],
    recipients: &[&SignedPublicKey],
    signer: Option<&dyn SigningKey>,
) -> Result<Vec<u8>> {
    let parts = Split::new(email);
    let armored = crlf(message::encrypt_and_sign(&parts.content, recipients, signer)?.as_bytes());
    let b = boundary();
    let mut out = parts.outside(&format!(
        "multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{b}\""
    ));
    out.extend_from_slice(
        format!(
            "This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n--{b}\r\n\
             Content-Type: application/pgp-encrypted\r\n\
             Content-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n--{b}\r\n\
             Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
             Content-Description: OpenPGP encrypted message\r\n\
             Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n"
        )
        .as_bytes(),
    );
    out.extend_from_slice(&armored);
    out.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    Ok(out)
}

/// An email in two: the headers that stay outside (From, To, Subject, …) and its content (the
/// Content headers and the body), which is what gets signed or encrypted. CRLF line endings,
/// as RFC 3156 signs them.
struct Split {
    outside: Vec<Vec<u8>>,
    content: Vec<u8>,
}

impl Split {
    fn new(email: &[u8]) -> Self {
        let email = crlf(email);
        let (head, body) = match email.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(i) => (&email[..i], &email[i + 4..]),
            None => (&email[..], &[][..]),
        };
        // Header fields, folded lines kept with theirs.
        let mut fields: Vec<Vec<u8>> = Vec::new();
        for line in head.split(|&c| c == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            match (line.first(), fields.last_mut()) {
                (Some(b' ' | b'\t'), Some(last)) => {
                    last.extend_from_slice(b"\r\n");
                    last.extend_from_slice(line);
                }
                (Some(_), _) => fields.push(line.to_vec()),
                (None, _) => {}
            }
        }
        let name = |f: &[u8]| {
            let end = f.iter().position(|&c| c == b':').unwrap_or(f.len());
            f[..end].trim_ascii().to_ascii_lowercase()
        };
        let mut outside = Vec::new();
        let mut content = Vec::new();
        for field in fields {
            let n = name(&field);
            if n.starts_with(b"content-") {
                content.extend_from_slice(&field);
                content.extend_from_slice(b"\r\n");
            } else if n != b"mime-version" {
                outside.push(field);
            }
        }
        content.extend_from_slice(b"\r\n");
        content.extend_from_slice(body);
        Split { outside, content }
    }

    /// The outside headers, then MIME-Version and `content_type`, then the blank line.
    fn outside(&self, content_type: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for field in &self.outside {
            out.extend_from_slice(field);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(
            format!("MIME-Version: 1.0\r\nContent-Type: {content_type}\r\n\r\n").as_bytes(),
        );
        out
    }
}

/// CRLF line endings, whatever `data` had.
fn crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 40);
    let mut previous = 0u8;
    for &c in data {
        if c == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(c);
        previous = c;
    }
    out
}

fn boundary() -> String {
    let mut bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("lacre-{}", hex::encode(bytes))
}

/// RFC 3156's name for the signature's hash.
fn micalg(hash: Option<HashAlgorithm>) -> &'static str {
    match hash {
        Some(HashAlgorithm::Sha1) => "pgp-sha1",
        Some(HashAlgorithm::Sha224) => "pgp-sha224",
        Some(HashAlgorithm::Sha384) => "pgp-sha384",
        Some(HashAlgorithm::Sha512) => "pgp-sha512",
        Some(HashAlgorithm::Sha3_256) => "pgp-sha3-256",
        Some(HashAlgorithm::Sha3_512) => "pgp-sha3-512",
        _ => "pgp-sha256",
    }
}
