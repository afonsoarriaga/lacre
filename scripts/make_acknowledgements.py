"""Writes apple/Lacre/Credits.html: the licences of every crate linked into the app, shown in
Lacre's About window (macOS shows a bundle's Credits.html there). Run by make-acknowledgements.sh.

Reads `cargo metadata` on stdin and the list of compiled-in crates (argument 2). Licence files come from each crate's own folder; identical texts
are printed once, with the crates that share them.
"""
import html, json, os, re, sys

m = json.load(sys.stdin)
pk = {p["id"]: p for p in m["packages"]}
# The crates compiled into the app ("name version" per line, from cargo tree).
linked = {tuple(line.split()) for line in open(sys.argv[2]) if line.strip()}
ws = set(m["workspace_members"])
seen = {i for i, p in pk.items() if (p["name"], p["version"]) in linked and i not in ws}
assert len(seen) + 2 == len(linked), "crate list mismatch"

crates = sorted((pk[i] for i in seen - ws), key=lambda p: (p["name"], p["version"]))


# Crates without a licence file in their package: texts kept in scripts/licenses/.
EXTRA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "licenses")
EXTRA_FOR = {
    "bitfields": ["bitfields.txt"], "bitfields-impl": ["bitfields.txt"],
    "card-backend": ["openpgp-card.txt", "Apache-2.0.txt"],
    "card-backend-pcsc": ["openpgp-card.txt", "Apache-2.0.txt"],
    "openpgp-card": ["openpgp-card.txt", "Apache-2.0.txt"],
    "openpgp-card-rpgp": ["openpgp-card-rpgp.txt", "Apache-2.0.txt"],
    "crc24": ["crc24.txt"], "bitcoin_hashes": ["bitcoin_hashes.txt"], "cx448": ["cx448.txt"], "hex-slice": ["hex-slice.txt"],
    "pcsc": ["pcsc.txt"], "pcsc-sys": ["pcsc.txt"],
}


def offers_apache(p):
    """Dual-licensed crates (e.g. "MIT OR Apache-2.0"): we take Apache-2.0, whose one text covers
    them all, instead of each crate's own MIT copyright notice (D3)."""
    alternatives = (p.get("license") or "").replace("/", " OR ").split(" OR ")
    return any(a.strip(" ()") == "Apache-2.0" for a in alternatives)


def licence_files(p):
    if offers_apache(p):
        return [open(os.path.join(EXTRA, "Apache-2.0.txt"), encoding="utf-8").read().strip()]
    if p["name"] in EXTRA_FOR or p["name"].startswith("uniffi"):
        names = EXTRA_FOR.get(p["name"], ["uniffi.txt"])
        return [open(os.path.join(EXTRA, n), encoding="utf-8").read().strip() for n in names]
    folder = os.path.dirname(p["manifest_path"])
    names = sorted(os.listdir(folder))
    picked = [n for n in names if n.upper().startswith(("LICENSE", "LICENCE", "COPYING", "UNLICENSE", "NOTICE"))]
    if p.get("license_file"):
        picked.append(os.path.relpath(os.path.join(folder, p["license_file"]), folder))
    texts = []
    for n in dict.fromkeys(picked):
        path = os.path.join(folder, n)
        if os.path.isfile(path):
            texts.append(open(path, encoding="utf-8", errors="replace").read().strip())
    return texts


def reflow(text):
    """Licence texts are hard-wrapped at ~80 columns, which breaks badly in the narrow About
    window. Join each paragraph's lines, keeping breaks before list items and copyright lines."""
    paragraphs = []
    for para in re.split(r"\n\s*\n", text):
        joined = ""
        for line in (line.strip() for line in para.strip().splitlines()):
            if not joined:
                joined = html.escape(line)
            elif re.match(r"^([-*•]|\(?[0-9a-zA-Z]{1,3}[.)])\s|^(Copyright|©)", line):
                joined += "<br>" + html.escape(line)
            else:
                joined += " " + html.escape(line)
        if joined:
            paragraphs.append(f"<p>{joined}</p>")
    return "\n".join(paragraphs)


groups = {}  # normalised text -> (text, [crate labels], licence name)
missing = []
for p in crates:
    label = f"{p['name']} {p['version']}"
    texts = licence_files(p)
    if not texts:
        missing.append(f"{label} ({p.get('license') or 'licence unknown'})")
    for t in texts:
        key = " ".join(t.split())
        name = "Apache-2.0" if offers_apache(p) else (p.get("license") or "Licence")
        groups.setdefault(key, (t, [], name))[1].append(label)
assert not missing, f"no licence text for: {missing}; add one to scripts/licenses/"

# No tables or preformatted text: the About window is only about 280 points wide.
out = [
    "<html><head><meta charset='utf-8'><style>",
    "body{font:11px -apple-system,sans-serif}h3{font-size:12px;margin:16px 0 4px}",
    "p{margin:0 0 6px}.libs{color:gray}",
    "</style></head><body>",
    "<p>Lacre decrypts and checks OpenPGP messages, files and emails, also in Apple Mail, and signs and encrypts the ones you write. Your private key stays on your YubiKey or other security key, or on this Mac, locked by its Secure Enclave. To find keys, Lacre asks keys.openpgp.org and your contacts' email providers, which can see which keys you look up. Lacre hasn't been independently audited.</p>",
    "<p>Lacre is free software: you can redistribute it and/or modify it under the terms of the "
    "GNU General Public License, version 3 "
    "(https://www.gnu.org/licenses/gpl-3.0.html). It comes with no warranty. "
    "Source code: https://github.com/afonsoarriaga/lacre</p>",
    "<p>It is built with the open-source libraries below, each used under its licence. Where a "
    "library offers a choice that includes Apache-2.0, Lacre uses it under Apache-2.0. UniFFI "
    "(MPL-2.0) is used unmodified; its source is at https://github.com/mozilla/uniffi-rs. "
    "Lacre also includes the Rust standard library, copyright The Rust Project Developers, "
    "under Apache-2.0.</p>",
]
# The most-used licence first.
for text, labels, name in sorted(groups.values(), key=lambda g: -len(g[1])):
    out.append(f"<h3>{html.escape(name)}</h3>")
    out.append(f"<p class='libs'>{html.escape(', '.join(labels))}</p>")
    out.append(reflow(text))
out.append("</body></html>")

dest = sys.argv[1]
with open(dest, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
print(f"Wrote {dest}: {len(crates)} crates, {len(groups)} distinct licence texts, {len(missing)} without a file.")
