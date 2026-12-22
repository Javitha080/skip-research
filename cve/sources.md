# Sources and verification ledger

Retrieved 2026-12-07 (27.3 and 27.3.1 added 2026-12-22). Every raw file is stored unmodified under `cve/raw/` and hashed below.

## Primary: Apple CSAF JSON

| Release | Advisory | URL | SHA-256 of raw file |
|---|---|---|---|
| iOS 27 / iPadOS 27 | APPLE-SA-149034 | https://support.apple.com/en-us/149034 · JSON: https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/149034.json | `1ac13876dd9605fc0f99b460520811c3edad4676002d836044f701da113ef140` |
| iOS 27.2 / iPadOS 27.2 | APPLE-SA-149230 | https://support.apple.com/en-us/149230 · JSON: https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/149230.json | `d9c9f988bb4f2fc2d524d838e51e608516018728d38fbfc9513f1956d16cce56` |
| iOS 27.2.1 / iPadOS 27.2.1 | APPLE-SA-149715 | https://support.apple.com/en-us/149715 · JSON: https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/149715.json | `641e054b98f299d710aa6a3de20fe21266b460d4e839dbcfb167f7f9254c6a5a` |
| iOS 27.3 / iPadOS 27.3 | APPLE-SA-150141 | https://support.apple.com/en-us/150141 · JSON: https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/150141.json | `afad39445f8b06e0e581121e8088cb4af11f3fd670a64399fd271c232de54c28` |
| iOS 27.3.1 / iPadOS 27.3.1 | APPLE-SA-150281 | https://support.apple.com/en-us/150281 · JSON: https://support.apple.com/content/dam/edam/applecare/images/en_US/otherassets/security/150281.json | `45840ceff0d84ca5d1d76b8dbf0a5988ebc5a1e7909820459a3cef6fc89e577a` |

Document metadata as shipped: 149034 is a combined iOS/iPadOS advisory; 149230 was revised to
version 2 on 2026-11-19; 149715 is the 27.2.1 advisory with 9 entries; 150141 (27.3, 137 entries)
and 150281 (27.3.1, 3 entries) were retrieved 2026-12-22. No advisory shares a CVE with any other,
so the union is 484.

### Coverage of the intermediate releases (checked 2026-12-08)

The 27 → 27.2.1 window also contains iOS 27.0.1 (23 Oct 2026) and iOS 27.1. Apple's security
releases table (`lab/advisories/raw/apple-security-releases.html`) states for both, verbatim:

> "This update has no published CVE entries."

So there are no missing advisories between 149034 and 149230: the three CSAF documents above are
the complete set of published CVEs for iOS 27 → 27.2.1, and the union of 344 is the full catalog
for that window (27.3 and 27.3.1 extend it to 484, above).
(27.0.1 and 27.1 exist as builds — 24A446 is listed as an unsigned pre-fix build — they just
carry no CVE entries.)

## Second channel: NVD and GHSA

For the **9 CVEs fixed in 27.2.1**, both NVD and GHSA records are stored under
`lab/advisories/raw/` and all 9 confirm "fixed in iOS 27.2.1 and iPadOS 27.2.1":

| CVE | Component | NVD CVSS | NVD CWE | Apple impact (short) |
|---|---|---|---|---|
| CVE-2026-111497 | brotli | 9.2 CRITICAL | CWE-252 | malicious input → memory corruption (OOB write) |
| CVE-2026-113970 | Bluetooth | 8.8 HIGH | CWE-416 | BT range → corrupt process memory (UAF) |
| CVE-2026-113961 | Messages | 7.5 HIGH | CWE-863 | remote attacker can join iMessage group |
| CVE-2026-113969 | rapportd | 7.5 HIGH | CWE-693 | same-network AirPlay pairing rate-limit bypass |
| CVE-2026-113960 | Messages | 6.5 MEDIUM | CWE-284 | added group member reads earlier messages |
| CVE-2026-113963 | App Intents | 5.5 MEDIUM | CWE-863 | app accesses sensitive user data |
| CVE-2026-113964 | CoreUtils | 5.4 MEDIUM | CWE-307 | BT pairing rate-limit bypass, pair without interaction |
| CVE-2026-113965 | CoreUtils | 5.4 MEDIUM | CWE-287 | malicious BT device pairs without user interaction |
| CVE-2026-113968 | AirPlay | 5.4 MEDIUM | CWE-307 | BT-range pairing code rate-limit bypass |

Data-quality note: NVD's 111497 description is written as a Google Brotli advisory (versions
1.0.3–1.2.0, remote unauthenticated) and assigns CWE-252, while Apple describes an out-of-bounds
write. The two sources agree on the fix version and the memory-corruption impact; they disagree
on the CWE. The catalog records Apple's text verbatim.

For the 163 (27.0) and 172 (27.2) CVEs, Apple is the only channel pulled per-CVE. Pulling NVD for
all 335 would require one request per CVE, which was not done. The 27.2 set is also mirrored in
`wiyw/jb-research`'s `public-cves.json` (a copy of the Apple CSAF, not an independent source), so
it does not count as a second channel.

## Device and build facts

| Fact | Value | Source |
|---|---|---|
| Model / SoC | iPhone13,2 / t8101 (A14) | `lab/device-info.json` |
| OS build | 27.2.1 (24B156) | `lab/device-info.json` |
| Activation state | Unactivated, BrickState=true | `lab/device-info.json` |
| Ticket | BasebandActivationTicketVersion=V2, SKeyStatus=0, zero SKeyHash | `lab/device-info.json` |
| Trust | TrustedHostAttached=true, PairRecordProtectionClass=4 | `lab/snapshots/lockdown-20261207-214413.json` |
| Signed build for iPhone13,2 today | 24B156 only (11,505,867,154 bytes) | `api.ipsw.me/v4/device/iPhone13,2?type=ipsw` |
| Unsigned pre-fix builds | 27.2 (24B119, 11,505,886,897 B), 27.0.1 (24A446, 11,302,449,360 B), 27.0 (24A437) | same |
| IPSW URLs | `https://updates.cdn-apple.com/2026FallFCS/…/iPhone13,2,iPhone13,3_27.2.1_24B156_Restore.ipsw` (and per-build equivalents) | same |

Disk budget at catalog build time: C: ~11.5 GB free, D: ~19.7 GB free. One 11.5 GB IPSW is the
maximum that fits, with no room for a second and no room for multi-GB extraction. This is why
binary verification of fixes is `UNVERIFIED`.

## Secondary material consulted

| Source | Used for | Caveat |
|---|---|---|
| `wiyw/jb-research` `public-cves.json` | Cross-checking the 27.2 CVE count (172) | Copy of Apple CSAF; not independent |
| `wiyw/jb-research` `Cinder27` | Public PoCs for 27.0.1→27.2 patch-diffing (32 covered / 140 uncovered) | PoCs target 27.0.1, fixed in 27.2; none run on 24B156 |
| GitHub repository search (`ios 27 cve`, `R1nderPest`, `tr4mpass`) | Locating public tooling | Tool claims are not measurements; tr4mpass Path B is a scaffold and R1nderPest targets A12+ with no 27.2.1 primitive |
| `support.apple.com/en-us/149227`, `149225` | Cross-check of 26.7.2 / 18.7.11 releases containing the same 27.2.1 CVEs | Confirms cross-version fixes, not activation relevance |
| NVD `services.nvd.nist.gov/rest/json/cves/2.0?cveId=…` | Fix versions and CVSS for the 9 | See data-quality note above |

## What is still unverified

- Whether the setup captive-portal web sheet exists and renders remote content on 24B156.
- Whether the brotli fix (111497) covers every decoder in the build.
- Whether the Bluetooth UAF fix (113970) covers every parser path.
- Whether a DataArk write by a root process is accepted by `mobileactivationd` on physical
  hardware without the vphone binary patch.
- Binary-level presence/absence of any of the 344 fixes. No firmware artifact has been
  obtained; the IPSW is 11.5 GB and disk is the constraint.
