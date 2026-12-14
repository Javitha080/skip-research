"""Baseband map verification.

1. Inventories Firmware/Mav20-8.10.01.Release.bbfw (ZIP of Qualcomm MBN parts).
2. Parses BuildManifest.plist baseband fields for every identity.
3. Programmatically compares the device-reported BasebandMasterKeyHash against
   BbActivationManifestKeyHash.
4. Tests whether the 48-byte value decomposes into any standard digest over
   several candidate inputs (bbfw bytes, bbfw Info.plist, BuildManifest
   BasebandFirmware dict, Misc-HashTableBody).

Writes analysis/maps/_baseband_verify.json (raw results) for traceability.
"""
import hashlib
import io
import json
import os
import plistlib
import zipfile

IPSW = r"C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore"
BBFW = os.path.join(IPSW, "Firmware", "Mav20-8.10.01.Release.bbfw")
BMAN = os.path.join(IPSW, "BuildManifest.plist")
LOCKDOWN = r"analysis\device_lockdown.json"
OUTDIR = r"analysis\maps"

os.makedirs(OUTDIR, exist_ok=True)
report = {}

# ---------------------------------------------------------------- 1. bbfw
print("=" * 78)
print("BBFW INVENTORY")
zf = zipfile.ZipFile(BBFW)
bbfw_size = os.path.getsize(BBFW)
report["bbfw_size"] = bbfw_size
entries = []
for zi in zf.infolist():
    entries.append({
        "name": zi.filename,
        "compressed_size": zi.compress_size,
        "uncompressed_size": zi.file_size,
        "crc32": "%08x" % (zi.CRC & 0xFFFFFFFF),
        "compress_type": zi.compress_type,
    })
    print("  %-28s %10d -> %10d  crc=%08x type=%d"
          % (zi.filename, zi.compress_size, zi.file_size,
             zi.CRC & 0xFFFFFFFF, zi.compress_type))
report["bbfw_entries"] = entries

info_plist_bytes = zf.read("Info.plist")
options_plist_bytes = zf.read("Options.plist")
info_plist = plistlib.loads(info_plist_bytes)
try:
    options_plist = plistlib.loads(options_plist_bytes)
except Exception as e:
    options_plist = {"__unparseable__": str(e),
                     "__size__": len(options_plist_bytes)}
print("\nInfo.plist:")
print(json.dumps(info_plist, indent=2, default=str))
print("Options.plist (raw %d bytes):" % len(options_plist_bytes))
print(json.dumps(options_plist, indent=2, default=str, sort_keys=True))
report["bbfw_info_plist"] = info_plist
report["bbfw_options_plist"] = options_plist

misc_hash_table_body = None
if "Misc-HashTableBody" in [e["name"] for e in entries]:
    # might be a zip entry name or a BuildManifest key; record zip presence
    pass

# ---------------------------------------------------------------- 2. BuildManifest
print("=" * 78)
print("BUILDMANIFEST BASEBAND FIELDS")
with open(BMAN, "rb") as f:
    bm = plistlib.load(f)
idents = bm.get("BuildIdentities", [])
print("identities:", len(idents))
id_reports = []
for i, ident in enumerate(idents):
    info = ident.get("Info", {})
    bb = info.get("BasebandFirmware")
    r = {
        "index": i,
        "ApBoardID": ident.get("ApBoardID"),
        "ApChipID": ident.get("ApChipID"),
        "BbActivationManifestKeyHash": ident.get("BbActivationManifestKeyHash"),
        "BbProvisioningManifestKeyHash": ident.get("BbProvisioningManifestKeyHash"),
        "BbFDRSecurityKeyHash": ident.get("BbFDRSecurityKeyHash"),
        "BbChipID": ident.get("BbChipID"),
        "BbSNUM": ident.get("BbSNUM"),
        "BbTAAddress": ident.get("BbTAAddress"),
        "BbGoldwaterNumber": ident.get("BbGoldwaterNumber"),
        "has_basebandfirmware_component": bb is not None,
    }
    id_reports.append(r)
    print("  [%d] BbChipID=%s BbActivationManifestKeyHash=%s"
          % (i, r["BbChipID"],
             (r["BbActivationManifestKeyHash"] or b"").hex()))
    print("       BbProvisioningManifestKeyHash=%s"
          % (r["BbProvisioningManifestKeyHash"] or b"").hex())
    print("       BbFDRSecurityKeyHash=%r" % (r["BbFDRSecurityKeyHash"],))
report["identities"] = id_reports

# check identity equality of the three fields
fields = ["BbActivationManifestKeyHash", "BbProvisioningManifestKeyHash",
          "BbFDRSecurityKeyHash", "BbChipID"]
report["all_identities_identical"] = all(
    len({json.dumps(r[f], default=lambda o: o.hex() if isinstance(o, bytes) else str(o))
         for r in id_reports}) == 1 for f in fields)

# BasebandFirmware component digest fields (lives under Manifest, not Info)
bf = idents[0].get("Manifest", {}).get("BasebandFirmware", {})
print("\nManifest.BasebandFirmware keys (%d):" % len(bf))
bf_summary = {}
for k in sorted(bf):
    v = bf[k]
    if isinstance(v, bytes):
        bf_summary[k] = {"type": "data", "len": len(v), "hex": v.hex()}
        print("   %-34s data[%d] %s%s" % (k, len(v), v.hex()[:32],
                                          "..." if len(v) > 16 else ""))
    elif isinstance(v, dict):
        bf_summary[k] = {"type": "dict", "keys": sorted(v.keys())}
        print("   %-34s dict keys=%s" % (k, sorted(v.keys())))
    else:
        bf_summary[k] = {"type": type(v).__name__, "value": str(v)}
        print("   %-34s %r" % (k, v))
report["basebandfirmware_component"] = bf_summary

# dump full BasebandFirmware dict (hex for data) to json for hashing later
def enc(o):
    if isinstance(o, bytes):
        return {"__bytes_hex__": o.hex()}
    raise TypeError(str(type(o)))

bf_full_path = os.path.join(OUTDIR, "_basebandfirmware_dict.json")
with open(bf_full_path, "w") as f:
    json.dump(bf, f, indent=1, default=enc)
print("wrote", bf_full_path)

# ---------------------------------------------------------------- 3. key compare
print("=" * 78)
print("BasebandMasterKeyHash vs BbActivationManifestKeyHash")
with open(LOCKDOWN, "rb") as f:
    dev = json.load(f)
master = dev.get("BasebandMasterKeyHash", "")
act = (idents[0].get("BbActivationManifestKeyHash") or b"").hex().upper()
prov = (idents[0].get("BbProvisioningManifestKeyHash") or b"").hex().upper()
print("device BasebandMasterKeyHash   :", master)
print("BuildManifest BbActivation...  :", act)
print("BYTE-IDENTICAL (case-insensitive hex):", master.upper() == act)
print("device BasebandMasterKeyHash == BbProvisioning...:",
      master.upper() == prov)
report["master_key_hash_device"] = master
report["activation_manifest_key_hash_bman"] = act
report["provisioning_manifest_key_hash_bman"] = prov
report["master_equals_activation"] = master.upper() == act
report["master_equals_provisioning"] = master.upper() == prov

target = bytes.fromhex(master)

# ---------------------------------------------------------------- 4. digest tests
print("=" * 78)
print("DIGEST DECOMPOSITION TESTS (48-byte target)")
ALGOS = ["sha1", "sha224", "sha256", "sha384", "sha512"]

candidates = {}
candidates["bbfw_bytes"] = open(BBFW, "rb").read()
candidates["bbfw_info_plist"] = info_plist_bytes
candidates["bbfw_options_plist"] = options_plist_bytes
candidates["buildmanifest_bytes"] = open(BMAN, "rb").read()
candidates["buildmanifest_basebandfirmware_plist_xml"] = plistlib.dumps(
    bf, fmt=plistlib.FMT_XML, sort_keys=True)
candidates["buildmanifest_basebandfirmware_plist_bin"] = plistlib.dumps(
    bf, fmt=plistlib.FMT_BINARY, sort_keys=True)

# Misc-HashTableBody: locate its value inside BasebandFirmware component
def find_key(d, key, path=""):
    hits = []
    if isinstance(d, dict):
        for k, v in d.items():
            if k == key:
                hits.append((path + "/" + k, v))
            hits += find_key(v, key, path + "/" + str(k))
    elif isinstance(d, list):
        for i, v in enumerate(d):
            hits += find_key(v, key, path + "/[%d]" % i)
    return hits

hits = find_key(bf, "Misc-HashTableBody")
print("Misc-HashTableBody hits:", [(p, type(v).__name__,
                                    len(v) if isinstance(v, bytes) else v)
                                   for p, v in hits])
if hits and isinstance(hits[0][1], bytes):
    candidates["misc_hashtablebody"] = hits[0][1]
    report["misc_hashtablebody_len"] = len(hits[0][1])
# also the other named digest blobs as candidates (cheap, more coverage)
for extra_key in ("Misc-HashTableHeaderDefault", "Misc-PartialDigest",
                  "SBL1-HashTableBody", "RestoreSBL1-HashTableBody",
                  "ACDB-DownloadDigest", "BBCFG-DownloadDigest"):
    h2 = find_key(bf, extra_key)
    if h2 and isinstance(h2[0][1], bytes):
        candidates["bf_" + extra_key.lower().replace("-", "_")] = h2[0][1]

results = []
for cname, data in candidates.items():
    for algo in ALGOS:
        d = hashlib.new(algo, data).digest()
        entry = {"candidate": cname, "algo": algo, "digest_hex": d.hex()}
        match = None
        if d == target:
            match = "FULL"
        elif len(d) >= len(target) and d[:len(target)] == target:
            match = "TARGET_IS_DIGEST_PREFIX"
        elif len(d) >= len(target) and d[-len(target):] == target:
            match = "TARGET_IS_DIGEST_SUFFIX"
        else:
            # target prefix vs digest (target longer than digest)
            if len(target) >= len(d) and target[:len(d)] == d:
                match = "DIGEST_IS_TARGET_PREFIX"
            elif len(target) >= len(d) and target[-len(d):] == d:
                match = "DIGEST_IS_TARGET_SUFFIX"
        entry["match"] = match
        results.append(entry)
        if match:
            print("  MATCH %s/%s : %s" % (cname, algo, match))

# also: sha256||sha256-style concatenations of the two obvious halves?
half = len(target) // 2
for cname, data in candidates.items():
    d256 = hashlib.sha256(data).digest()
    if d256 + d256 == target:
        print("  MATCH sha256||sha256 over", cname)
        results.append({"candidate": cname, "algo": "sha256||sha256",
                        "match": "FULL"})

# ordered digest PAIRS whose lengths sum to exactly 48 bytes
# (sha1(20)+sha224(28), sha224(28)+sha1(20), sha1+sha1+.. no; only 2-term)
pair_algos = [a for a in ALGOS]
pairs = [(a, b) for a in pair_algos for b in pair_algos
         if hashlib.new(a).digest_size + hashlib.new(b).digest_size == 48]
print("digest pairs summing to 48 bytes:", pairs)
for cname, data in candidates.items():
    for a, b in pairs:
        d = hashlib.new(a, data).digest() + hashlib.new(b, data).digest()
        if d == target:
            print("  MATCH pair %s||%s over %s" % (a, b, cname))
            results.append({"candidate": cname, "algo": "%s||%s" % (a, b),
                            "match": "FULL"})

# also: target split as first-N-bytes-of-one-hash + rest from another input?
# (covered by prefix/suffix checks above for single hashes)

matched = [r for r in results if r.get("match")]
print("\nTotal digest tests: %d, matches: %d" % (len(results), len(matched)))
report["digest_tests"] = results
report["digest_matches"] = matched

# ---------------------------------------------------------------- extras
# does the target appear anywhere in the bbfw or BuildManifest bytes?
report["target_found_in_bbfw"] = target in candidates["bbfw_bytes"]
report["target_found_in_buildmanifest"] = target in candidates["buildmanifest_bytes"]
print("target bytes present in bbfw:", report["target_found_in_bbfw"])
print("target bytes present in BuildManifest:",
      report["target_found_in_buildmanifest"])

outp = os.path.join(OUTDIR, "_baseband_verify.json")
with open(outp, "w") as f:
    json.dump(report, f, indent=1, default=enc)
print("wrote", outp)
