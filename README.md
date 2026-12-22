# iOS 27.2.1 Activation Research (24B156, iPhone13,2/iPhone13,3, A14/t8101)

End-to-end research against the **iOS 27.2.1 (24B156)** IPSW and a live
paired device: activation architecture, baseband, Activation Lock, sandbox,
UI, request paths, keys/cryptography — plus assessment of 16 PoC/0-day
submissions against this exact build.

**Status: static track complete.** All verdicts carry instruction-level
(disassembly) evidence where claimed; confidence labels are explicit.

Since 2026-12-19 the workspace also runs a **live attack-track campaign**
against the same device's pre-activation captive-portal WebKit sheet: a
delivery harness (`lab/tools/portal/`), tiered proofs AT1–AT7, and the CVE
research feeding it (`cve/`). **AT1–AT6 are proven live on-device; AT7 is in
progress** (see the campaign table below), and `cve/activation-chain-design-20261222.md`
turns the whole body of work into a staged Activation Lock bypass plan.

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
| [`ACTIVATION-LOCK-RESEARCH.md`](ACTIVATION-LOCK-RESEARCH.md) | Nine-repo Activation Lock survey + live-device study of 27.2.1 |
| [`cve/activation-chain-design-20261222.md`](cve/activation-chain-design-20261222.md) | **Chain design**: sheet foothold → escape → one MobileGestalt boolean → home screen; staged, evidence-cited, ranked experiments |
| [`cve/catalog.md`](cve/catalog.md) | 484 CVEs across iOS 27.0 → 27.3.1 with component, bug class, surface, and status on 24B156 (140 open as published) |
| [`cve/fixsites-at7.md`](cve/fixsites-at7.md) | AT7 campaign log: WebKit fix-site RE (CVE-2026-145377), runs 1–23, decision trees |
| [`lab/tools/portal/README.md`](lab/tools/portal/README.md) | Captive-portal WebKit harness: spec, AT tiers, operating rules |
| [`repo-triage.md`](repo-triage.md) | Per-repo triage: entry point, iOS range, stage-1/stage-2 bugs |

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

## Live attack-track campaign (AT1–AT7)

The device sits Unactivated at the Hello screen; the only pre-activation
code-execution surface driven from the network is the Setup Assistant
captive-portal WebKit sheet. The harness in `lab/tools/portal/` raises that
sheet on demand and proves tiers in order:

| Tier | Criterion | Status |
|---|---|---|
| AT1 | `captive.apple.com` resolves to the harness from a 2nd client | **live** 2026-12-19 |
| AT2 | HTTP probe from the phone's IP in the log | **live** 2026-12-19 |
| AT3 | sheet visible (operator) | **live** 2026-12-19 |
| AT4 | beacon from the sheet's WebContent | **live** 2026-12-19 |
| AT5 | capability report (UA, WASM, timings) | **live** 2026-12-19 |
| AT6 | crash page crashes WebContent (CVE-2026-132515) | **live** 2026-12-20 |
| AT7 | JIT-less WebKit bug driven to a paint-walk UAF death (CVE-2026-145377) | **in progress** — run-23 payload deployed |

The campaign's governing spec (JSONL logging, crash-page determinism,
prohibitions) is documented in `lab/tools/portal/README.md`; run-by-run
verdicts and the WebKit root-cause analysis live in `cve/fixsites-at7.md`.
Runtime logs (`lab/logs/`, `lab/snapshots/`) stay local per `.gitignore`.

## Repo contents

- `analysis/` — findings, maps, extracted certs, evidence files,
  disassembly outputs, kernelcache extracts, listings
- `scripts/` — all analysis tooling (Python; see docstrings)
- `cve/` — CVE catalog + raw Apple advisories (`cve/raw/`), per-CVE
  assessments, WebKit fix-site research, portal audits, the activation
  chain design
- `lab/` — live-device assets: the portal harness (`lab/tools/portal/`),
  disassembly windows (`lab/disasm/`), pulled targets (`lab/pulled/`),
  progress reports (`lab/reports/`)
- `docs/` — chain plans, corpus triage, PPL/SPTM assessments, CI and
  legal/publishing notes
- `research/` — third-party research collections (moved from the
  space-containing root folders; see `WORKSPACE.md`)
- `artifacts/`, `records/` — disassembly exports, runtime logs, device
  records, session transcripts (mostly local-only per `.gitignore`)
- `maintenance/` — workspace organization utility, its move record, and the
  verification report
- `poc/` — the 16 assessed PoC/0-day submissions + research reference
- `submission/` — per-PoC writeups (#02/#23/#40/#42)
- `repo-triage.md` — what each exploit repo in the workspace needs to run,
  and on which iOS versions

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

Device identifiers (UDID/ECID) appear in some evidence filenames. They are
excluded by `.gitignore`, but filenames are not the only place they occur —
run the identifier scan in [`docs/CI-DECRYPT.md`](docs/CI-DECRYPT.md) before
changing this repository's visibility.

## License and publishing

| Document | Contents |
|---|---|
| [`LICENSE`](LICENSE) | MIT, for original work only — with an explicit carve-out for Apple material and vendored projects |
| [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) | Inventory of the 22 vendored projects and the license each is governed by (generated by `scripts/gen_third_party_notices.py`) |
| [`docs/LEGAL-PUBLISHING.md`](docs/LEGAL-PUBLISHING.md) | What is in the repo by rights-holder, the real DMCA exposure, an honest §107 fair-use assessment, and what to do if a notice arrives |

**The short version:** three bodies of work live here under three different
regimes. Your research (`scripts/`, `analysis/` findings and maps, `docs/`) is
yours and is MIT-licensed. ~1,900 Apple-derived files under `analysis/` are
not licensed by anything here and remain Apple's property. The vendored
projects each keep their own license — several are copyleft (GPL, MPL-2.0) and
one is noncommercial-only (PolyForm). The `LICENSE` file states this scope
directly rather than implying a grant over material nobody here owns.

Fair use for a complete decrypted firmware image is a weak argument, not a
strong one: research purpose helps factor 1, but copying 100% of the work
weighs heavily against you. Targeted excerpts presented alongside analysis are
a materially different question. `docs/LEGAL-PUBLISHING.md` works through all
four factors honestly.
