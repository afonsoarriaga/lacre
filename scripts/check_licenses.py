"""Licence allow-list check for crates linked into non-dev builds. See check-licenses.sh."""
import json, sys
m = json.load(sys.stdin)
pk = {p["id"]: p for p in m["packages"]}
# Start from the crates linked into the app. The spike and the bindgen tool are dev-only.
LINKED_ROOTS = {"lacre-core", "lacre-ffi"}
ws = {i for i in m["workspace_members"] if pk[i]["name"] in LINKED_ROOTS}
assert len(ws) == len(LINKED_ROOTS), "workspace crate names changed; update LINKED_ROOTS"
nodes = {n["id"]: n for n in m["resolve"]["nodes"]}
# Walk normal (non-dev, non-build) dependencies.
seen, todo = set(), list(ws)
while todo:
    i = todo.pop()
    if i in seen: continue
    seen.add(i)
    for d in nodes[i]["deps"]:
        if any(k["kind"] is None for k in d["dep_kinds"]):
            todo.append(d["pkg"])
ok_atoms = {"MIT","Apache-2.0","BSD-2-Clause","BSD-3-Clause","ISC","Zlib","Unicode-3.0","Unicode-DFS-2016","CC0-1.0","0BSD","Unlicense","bzip2-1.0.6","Apache-2.0 WITH LLVM-exception"}
mpl_ok = {"uniffi","uniffi_core","uniffi_macros","uniffi_meta","uniffi_bindgen","uniffi_build","uniffi_checksum_derive","uniffi_udl","uniffi_pipeline","uniffi_internal_macros"}
bad = []
rows = []
for i in sorted(seen - ws, key=lambda i: pk[i]["name"]):
    p = pk[i]; lic = (p.get("license") or "UNKNOWN").replace("/", " OR ")
    rows.append(f"{p['name']:32} {p['version']:12} {lic}")
    alts = [a.strip(" ()") for a in lic.split(" OR ")]
    def atom_ok(a):
        parts = [x.strip(" ()") for x in a.split(" AND ")]
        return all(x in ok_atoms or (x == "MPL-2.0" and p["name"] in mpl_ok) for x in parts)
    if not any(atom_ok(a) for a in alts):
        bad.append(rows[-1])
print("\n".join(rows))
print(f"\n{len(rows)} linked crates checked.")
if bad:
    print("\nNOT ALLOWED (review before linking):\n" + "\n".join(bad)); sys.exit(1)
print("All licences are on the allow-list.")
