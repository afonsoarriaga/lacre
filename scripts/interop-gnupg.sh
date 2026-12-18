#!/bin/bash
# Software-only interop check between lacre-spike and GnuPG, using throwaway keys in a
# temporary GNUPGHOME. Never touches the user's keyring or any smart card.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cargo build -q -p lacre-spike --manifest-path "$ROOT/Cargo.toml"
S=$ROOT/target/debug/lacre-spike
T=$(mktemp -d /tmp/lacre-gpg.XXXXXX)
export GNUPGHOME=$T/home; mkdir -m 700 "$GNUPGHOME"
echo "disable-scdaemon" > "$GNUPGHOME/gpg-agent.conf"
trap 'gpgconf --homedir "$GNUPGHOME" --kill gpg-agent; rm -rf "$T"' EXIT
cd "$T"
g() { gpg --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }
run() { # primary sign-sub enc-sub name
  local uid="Interop $4 <$4@example.org>"
  g --quick-gen-key "$uid" "$1" cert never
  local FPR; FPR=$(gpg --batch --list-keys --with-colons "$uid" | awk -F: '/^fpr/{print $10; exit}')
  g --quick-add-key "$FPR" "$2" sign never
  g --quick-add-key "$FPR" "$3" encr never
  gpg --batch --armor --export "$FPR" > "$4.asc"
  echo "== $4: rPGP encrypt -> GnuPG decrypt"
  echo "hello from rPGP ($4)" | $S encrypt --to "$4.asc" > to-gpg.asc
  g -d to-gpg.asc
  echo "== $4: GnuPG sign -> spike verify (good, then tampered)"
  echo "data" > d.txt; g --yes --local-user "$FPR" --armor --detach-sign -o d.txt.asc d.txt
  $S verify --pubkey "$4.asc" --sig d.txt.asc < d.txt
  echo "data!" | $S verify --pubkey "$4.asc" --sig d.txt.asc || echo "(expected failure above)"
}
run ed25519 ed25519 cv25519 curve25519
run rsa3072 rsa3072 rsa3072 rsa
echo "== A key from a recovery phrase (D10, D11): GnuPG encrypts to it and checks its signature"
mkdir mk && $S mac-key-for-interop --user-id "Interop Mac <mac@example.org>" --dir mk
g --import mk/public.asc
MFPR=$(gpg --batch --with-colons --show-keys mk/public.asc | awk -F: '/^fpr/{print $10; exit}')
echo "data" | tr -d '\n' > mk/data
g --verify mk/data.sig mk/data
echo "hello from GnuPG (mac)" | g --trust-model always -e -a -r "$MFPR" > mk/msg.asc
$S mac-key-decrypt --dir mk < mk/msg.asc | grep -q "hello from GnuPG (mac)" && echo "mac key OK"
echo "== An archive (D18): a message and two files from Lacre, opened with gpgtar"
printf 'pdf bytes' > mk/Report.pdf; printf 'jpg bytes' > mk/photo.jpg
$S mac-key-archive --dir mk --to curve25519.asc --text "Hi, two files." mk/Report.pdf mk/photo.jpg > mk/Message.tar.gpg
mkdir mk/out && g --trust-model always --status-fd 1 -d mk/Message.tar.gpg 2>/dev/null | grep -q "GOODSIG" && echo "archive signature OK"
gpgtar --gpg-args "--batch --trust-model always" --decrypt --directory mk/out mk/Message.tar.gpg 2>/dev/null
ls mk/out/*/ 2>/dev/null || ls mk/out
cmp mk/Report.pdf "$(find mk/out -name Report.pdf)" && cmp mk/photo.jpg "$(find mk/out -name photo.jpg)" \
  && grep -q "Hi, two files." "$(find mk/out -name Message.txt)" && echo "archive OK"
echo "ALL INTEROP CHECKS RAN"
