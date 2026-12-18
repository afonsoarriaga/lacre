#!/bin/bash
# Regenerates testdata/email/: emails (.eml) as PGP/MIME and inline-PGP mail programs send them,
# made by GnuPG with the THROWAWAY test keys in testdata/gnupg/ (rsa = the sender, cv25519 = the
# recipient). Never touches the user's keyring or any smart card (scdaemon is disabled).
# The output is committed; tests read it with include_bytes!, so they never need gpg.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
KEYS=$ROOT/testdata/gnupg
OUT=$ROOT/testdata/email
T=$(mktemp -d /tmp/lacre-email.XXXXXX)
export GNUPGHOME=$T/home; mkdir -m 700 "$GNUPGHOME"
echo "disable-scdaemon" > "$GNUPGHOME/gpg-agent.conf"
trap 'gpgconf --homedir "$GNUPGHOME" --kill gpg-agent; rm -rf "$T"' EXIT
export TZ=UTC
g() { gpg --batch --quiet --yes --trust-model always --pinentry-mode loopback --passphrase "" "$@"; }
crlf() { perl -pe 's/\r?\n/\r\n/'; }

g --import "$KEYS/rsa/secret-TEST-ONLY.asc" "$KEYS/cv25519/secret-TEST-ONLY.asc" 2>/dev/null
ANA=$(cat "$KEYS/rsa/fingerprint.txt")
ME=$(cat "$KEYS/cv25519/fingerprint.txt")
FROM="Lacre Test rsa <rsa@test.invalid>"
TO="Lacre Test cv25519 <cv25519@test.invalid>"
DATE="Tue, 10 Nov 2026 09:30:00 +0000"

rm -rf "$OUT"; mkdir -p "$OUT"

# The inner email of encrypted.eml, as Thunderbird writes it: protected headers (the real
# subject), a "legacy display" part for mail programs that don't know them, text and HTML
# versions, and an attachment.
cat > "$T/inner.txt" <<'EOF'
Content-Type: multipart/mixed; boundary="inner-mixed"; protected-headers="v1"
Subject: Lunch on Friday
From: Lacre Test rsa <rsa@test.invalid>
To: Lacre Test cv25519 <cv25519@test.invalid>

--inner-mixed
Content-Type: text/rfc822-headers; protected-headers="v1"
Content-Disposition: inline

Subject: Lunch on Friday

--inner-mixed
Content-Type: multipart/alternative; boundary="inner-alt"

--inner-alt
Content-Type: text/plain; charset=UTF-8
Content-Transfer-Encoding: quoted-printable

Ol=C3=A1!

Shall we meet at the caf=C3=A9 at 12:30? The agenda is attached.

Ana

--inner-alt
Content-Type: text/html; charset=UTF-8

<html><body><p>Ol&aacute;!</p><p>Shall we meet at the <b>caf&eacute;</b> at 12:30?</p></body></html>

--inner-alt--

--inner-mixed
Content-Type: text/plain; charset=UTF-8; name="agenda.txt"
Content-Disposition: attachment; filename="agenda.txt"
Content-Transfer-Encoding: base64

MS4gU291cAoyLiBDb2ZmZWUK

--inner-mixed--
EOF
crlf < "$T/inner.txt" > "$T/inner.eml"
g --armor --sign --encrypt -u "$ANA" -r "$ME" -o "$T/inner.asc" "$T/inner.eml"
cp "$T/inner.asc" "$OUT/encrypted-attachment.asc"  # What Gmail offers as "encrypted.asc".

pgp_mime() { # subject, armored file, transfer encoding of the encrypted part
  printf 'From: %s\nTo: %s\nDate: %s\nSubject: %s\nMessage-ID: <%s@test.invalid>\nMIME-Version: 1.0\n' \
    "$FROM" "$TO" "$DATE" "$1" "$RANDOM"
  printf 'Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="outer"\n\n'
  printf 'This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\n'
  printf -- '--outer\nContent-Type: application/pgp-encrypted\nContent-Description: PGP/MIME version identification\n\nVersion: 1\n\n'
  printf -- '--outer\nContent-Type: application/octet-stream; name="encrypted.asc"\n'
  printf 'Content-Description: OpenPGP encrypted message\nContent-Disposition: inline; filename="encrypted.asc"\n'
  if [ "$3" = base64 ]; then
    printf 'Content-Transfer-Encoding: base64\n\n'; base64 -b 76 < "$2"
  else
    printf '\n'; cat "$2"
  fi
  printf '\n--outer--\n'
}
pgp_mime "..." "$T/inner.asc" 7bit | crlf > "$OUT/encrypted.eml"

# An HTML-only email, not signed, without protected headers; the encrypted part in base64
# (as some mail programs send it).
cat > "$T/html.txt" <<'EOF'
Content-Type: text/html; charset=UTF-8
Content-Transfer-Encoding: quoted-printable

<html><head><style>p{color:red}</style><script>alert(1)</script></head><body><h1>Status=
</h1><p>All systems <i>normal</i>.</p><img src=3D"https://tracker.test.invalid/p.gif"></body></html>
EOF
crlf < "$T/html.txt" > "$T/html.eml"
g --armor --encrypt -r "$ME" -o "$T/html.asc" "$T/html.eml"
pgp_mime "Status report" "$T/html.asc" base64 | crlf > "$OUT/encrypted-html.eml"

# Signed, not encrypted (multipart/signed): the signature covers the first part exactly, with
# CRLF line endings (RFC 3156).
signed_part() {
  cat <<'EOF'
Content-Type: multipart/mixed; boundary="signed-mixed"

--signed-mixed
Content-Type: text/plain; charset=UTF-8
Content-Transfer-Encoding: quoted-printable

The minutes are attached. Please check the numbers.

--signed-mixed
Content-Type: application/octet-stream; name="minutes.bin"
Content-Disposition: attachment; filename="minutes.bin"
Content-Transfer-Encoding: base64

AAECAwQFBgcICQ==
--signed-mixed--
EOF
}
pgp_signed() { # subject, signed part file, signature file
  printf 'From: %s\nTo: %s\nDate: %s\nSubject: %s\nMIME-Version: 1.0\n' "$FROM" "$TO" "$DATE" "$1"
  printf 'Content-Type: multipart/signed; micalg=pgp-sha256; protocol="application/pgp-signature"; boundary="sig-outer"\n\n'
  printf 'This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\n--sig-outer\n'
  cat "$2"
  printf '\n--sig-outer\nContent-Type: application/pgp-signature; name="signature.asc"\n'
  printf 'Content-Description: OpenPGP digital signature\nContent-Disposition: attachment; filename="signature.asc"\n\n'
  cat "$3"
  printf '\n--sig-outer--\n'
}
signed_part | crlf | perl -0pe 's/\r\n\z//' > "$T/signed-part.eml"
g --armor --detach-sign -u "$ANA" -o "$T/signed.asc" "$T/signed-part.eml"
pgp_signed "Minutes" "$T/signed-part.eml" "$T/signed.asc" | crlf > "$OUT/signed.eml"
# The same body changed after signing.
perl -pe 's/check the numbers/ignore the numbers/' "$OUT/signed.eml" > "$OUT/signed-changed.eml"
# A text-mode signature (as Mutt makes), in a file saved with Unix line endings.
g --armor --textmode --detach-sign -u "$ANA" -o "$T/signed-text.asc" "$T/signed-part.eml"
pgp_signed "Minutes" "$T/signed-part.eml" "$T/signed-text.asc" | tr -d '\r' > "$OUT/signed-textmode-lf.eml"

# Inline PGP, as Mailvelope sends from Gmail: the armored message is the email's text, in a
# text and an HTML version, quoted-printable.
printf 'Hi! Inline from Mailvelope.\n' > "$T/inline.txt"
g --armor --sign --encrypt -u "$ANA" -r "$ME" -o "$T/inline.asc" "$T/inline.txt"
{
  printf 'From: %s\nTo: %s\nDate: %s\nSubject: Inline test\nMIME-Version: 1.0\n' "$FROM" "$TO" "$DATE"
  printf 'Content-Type: multipart/alternative; boundary="alt"\n\n--alt\n'
  printf 'Content-Type: text/plain; charset="UTF-8"\nContent-Transfer-Encoding: quoted-printable\n\n'
  perl -pe 's/=/=3D/g' "$T/inline.asc"
  printf '\n--alt\nContent-Type: text/html; charset="UTF-8"\n\n<div><pre>'
  cat "$T/inline.asc"
  printf '</pre></div>\n--alt--\n'
} | crlf > "$OUT/inline.eml"

cat > "$OUT/README.md" <<README
# Email test vectors

Generated by \`scripts/make-email-fixtures.sh\` with $(gpg --version | head -1) on $(date -u +%Y-%m-%d),
with the test-only keys in \`../gnupg/\`: \`rsa\` sends, \`cv25519\` receives.

- \`encrypted.eml\`: PGP/MIME, signed and encrypted. Inside: protected headers (real subject
  "Lunch on Friday", outer subject "..."), a legacy display part, text + HTML, and \`agenda.txt\`.
- \`encrypted-attachment.asc\`: its encrypted part on its own (Gmail's \`encrypted.asc\`).
- \`encrypted-html.eml\`: PGP/MIME, encrypted only, HTML-only body, encrypted part in base64.
- \`signed.eml\`: PGP/MIME signed (multipart/signed) with an attachment \`minutes.bin\`.
- \`signed-changed.eml\`: the same, changed after signing.
- \`signed-textmode-lf.eml\`: a text-mode signature, saved with Unix line endings.
- \`inline.eml\`: inline PGP (Mailvelope from Gmail), signed and encrypted, quoted-printable.
README
echo "Wrote $OUT"
