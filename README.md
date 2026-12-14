# iOS 27.2.1 Activation Research (24B156, iPhone13,2/iPhone13,3, A14/t8101)

End-to-end research against the **iOS 27.2.1 (24B156)** IPSW and a live
paired device: activation architecture, baseband, Activation Lock, sandbox,
UI, request paths, keys/cryptography — plus assessment of 16 PoC/0-day
submissions against this exact build.

**Status: complete.** All verdicts carry instruction-level (disassembly)
evidence where claimed; confidence labels are explicit.

## Start here

| Document | Contents |
|---|---|
| [`analysis/FINDINGS.md`](analysis/FINDINGS.md) | **Main report** (§1–§9): inventory, AEA decryption, activation architecture, feasibility verdict, certs, endpoints, implementation, PoC assessment, Books/iTunes survey |
| [`analysis/maps/baseband_map.md`](analysis/maps/baseband_map.md) | Baseband activation map |
| [`analysis/maps/activation_lock_map.md`](analysis/maps/activation_lock_map.md) | Activation Lock map |
| [`analysis/maps/request_map.md`](analysis/maps/request_map.md) | Merged XPC + HTTP request/server map |
| [`analysis/maps/keys_map.md`](analysis/maps/keys_map.md) | Keys & crypto map (44 certs, hash inventory, brute-force math) |
| [`analysis/maps/sandbox_map.md`](analysis/maps/sandbox_map.md) | Sandbox map |
| [`analysis/maps/ui_map.md`](analysis/maps/ui_map.md) | Activation UI map |

## Headline verdicts

- **The IPSW cannot be modified to skip activation** — five independent
  barriers (TSS digest chain, Sealed System Volume Merkle roots, AEA HMAC
  verification, no A14 bootrom exploit, server-signed activation record +
  baseband key-hash). Every crypto barrier reduces to an Apple HSM key or
  ≥2^112 preimage/DLP.
- **Reportable findings on 27.2.1:** `hotd0g` (Confirmed —
  `resolveBookmarkData` missing `allowFileBookmarksAccess` gate) and
  PoC-#02 (Confirmed — 18 sensitive services spawn pre-activation; live
  syslog captured on an Unactivated device). `worse_query` and the SCV /
  `lockdown_query` default-allow are Strong-indicators.
- **Not bugs on iOS:** #40/#42 (macOS-only claims; iOS entitlement-gates
  and type-validates), AVE2 CVE-2026-112705 (fixed in this build),
  Books/iTunes string survey (clean).

## Repo contents

- `analysis/` — findings, maps, extracted certs, evidence files,
  disassembly outputs, kernelcache extracts, listings
- `scripts/` — all analysis tooling (Python; see docstrings)
- `poc/` — the 16 assessed PoC/0-day submissions + research reference
- `submission/` — per-PoC writeups (#02/#23/#40/#42)

### Local-only (not in this repo)

Large intermediates are documented in `.gitignore`: decrypted rootfs DMG
(9.35 GB), smoke/ramdisk images (236–256 MB), decoded mtree — these are
regenerable from the IPSW via the scripts here.

## Reproducing

1. Decrypt AEA images: `scripts/hpke_unwrap.py` + `fcs_unwrap*.py`
   (public FCS key; see `analysis/aea_keys.txt`)
2. Mount/extract with `dissect.apfs`; listing: `analysis/rootfs_listing.txt`
3. DSC attribution: `scripts/dsc_image_map2.py`
4. PoC runtime evidence: `analysis/poc02_runtime.json`,
   `analysis/poc02_syslog_sample.txt`

Device identifiers (UDID/ECID) appear in some evidence filenames; this
repository is **private**.
