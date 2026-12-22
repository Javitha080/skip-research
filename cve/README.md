# iOS 27 → 27.3.1 CVE catalog

Scope: every CVE published by Apple for iOS 27, iOS 27.2, iOS 27.2.1, iOS 27.3 and iOS 27.3.1,
classified by whether it can be reached from the pre-activation state of the lab device
(`iPhone13,2`, A14 `t8101`, iOS `27.2.1 (24B156)`, `Unactivated`, `BrickState=true`,
no SIM, no iCloud account, USB host attached and trusted).

This folder exists to answer one question per CVE:

> On build 24B156, with the device sitting at the hello screen, can this bug be triggered
> before activation — and if triggered, does it move the device toward a home screen?

## Headline

| Fact | Value | Source |
|---|---|---|
| CVEs fixed in iOS 27 | 163 | APPLE-SA-149034 |
| CVEs fixed in iOS 27.2 | 172 | APPLE-SA-149230 |
| CVEs fixed in iOS 27.2.1 | 9 | APPLE-SA-149715 |
| CVEs fixed in iOS 27.3 | 137 | APPLE-SA-150141 |
| CVEs fixed in iOS 27.3.1 | 3 | APPLE-SA-150281 |
| Union (the five advisories share no CVE) | **484** | catalog.json |
| CVEs published after 24B156, therefore **open on the device** | **140** (137 + 3) | 27.3/27.3.1 vs installed build |
| iOS 27.0.1 / iOS 27.1 CVE entries | **0** | Apple security-releases table: "This update has no published CVE entries" (both) — so 344 is the complete 27 → 27.2.1 set, see sources.md |
| CVEs naming `mobileactivationd`, `lockdownd`, activation records, DataArk, IMEI/ticket | **0** | full-text search of all 484 |
| Published CVEs fixed at or before 24B156 (27 → 27.2.1 window) | **0 unfixed by advisory; none verified present** | Apple CSAF |
| Signed builds for iPhone13,2 available today | **1 (24B156)** | api.ipsw.me |
| Pre-activation reachable published bug classes | Wi-Fi/BT/baseband frame parsing, USB host stack, trust validation | surface-map.md |

Within the 27 → 27.2.1 window every published CVE is fixed at or before the installed build.
The 27.3 and 27.3.1 advisories (140 CVEs) postdate 24B156 and are the live open set — the
`web-sandbox-escape ×4`, CVE-2026-145377 (AT7), CVE-2026-145459 (backupd), CVE-2026-114015
(BoringSSL MITM) all sit there (see `activation-relevance.md` §9, `webkit-27.3.md`). A CVE
inside the older window can only work by (a) finding a fix that is incomplete on 24B156, or
(b) finding a new bug in the same class on the same surface. Both require testing the actual
build, which is why every claim below is tagged with a verification status.

## Method — two-step verification

Every statement in this folder is tagged with one of:

| Tag | Meaning |
|---|---|
| `APPLE` | Stated in Apple's CSAF JSON for the release. Primary source, single channel. |
| `NVD` | Independently stated by NVD (fix versions, CVSS, CWE). Second channel. |
| `MEASURED` | Produced by a live probe against the connected device; snapshot named. |
| `INFERRED` | Reasoning from code/protocol structure, not measured. Marked as such. |
| `UNVERIFIED` | Known gap; no artifact yet. |

The rule for the whole folder: a CVE is only considered usable if both channels agree it is
present on 24B156 **and** a live test triggers it. Apple saying "fixed in 27.2" is treated as a
claim to be checked against the binary/protocol, not as a result.

## Files

| File | Contents |
|---|---|
| `catalog.json` | All 484 records, normalized: CVE, component, impact, description, fix release, surface tags, primitive, impact class, credits, references. |
| `catalog.md` | Same data as tables, grouped by component. |
| `mechanisms.md` | How each bug class in the catalog converts (or fails to convert) into a primitive. |
| `surface-map.md` | The pre-activation attack surface, measured; which catalog entries touch it; reachability rules. |
| `activation-relevance.md` | Tiered deep dive on the ~20 CVEs closest to the activation boundary, with chain math and empirical status; §9 covers the open 27.3 set. |
| `activation-chain-design-20261222.md` | **Staged Activation Lock bypass chain** — sheet foothold → WebContent escape → one MobileGestalt boolean (`ShouldHactivate`) → home screen; proven/inferred/experiment split, ranked experiments E1–E8. |
| `fixsites-at7.md` | AT7 campaign log: CVE-2026-145377 WebKit fix-site RE, run-by-run verdicts 1–23, decision trees. |
| `portal-audit-20261221.md` | F1–F8 audit of the portal harness, findings and fixes. |
| `c1-classification.md` | C1 (CVE-2026-132515) crash-only classification — the gate between AT6 and AT7. |
| `webkit-27.3.md` | 27.3 WebKit advisory analysis; the `web-sandbox-escape ×4` open set on 24B156. |
| `darksword-assessment.md` / `hotd0g-assessment.md` / `ios-krw2-assessment.md` / `m2scaler-assessment.md` / `terminus-assessment.md` | Per-repo exploit assessments (live vs patched vs platform-gated on this build). |
| `sources.md` | URLs, SHA-256 of raw advisories, NVD/GHSA cross-check for the 27.2.1 set, IPSW facts. |
| `raw/*.json` | Untouched Apple CSAF documents (27.0 / 27.2 / 27.2.1 / 27.3 / 27.3.1). |
| `build_catalog.py` | Reproducible builder for `catalog.json` / `catalog.md`. |
| `README.md` | This index. |

## The activation boundary in one paragraph

The device is gated by `mobileactivationd` at six layers: identity (L1–L2), session (L3),
record construction (L4), record validation against Apple factory certificates (L5), and the
baseband ticket (L6: `BasebandActivationTicketVersion=V2`, `SKeyStatus=0`, zero `SKeyHash`).
Measured behavior: valid daemon commands exist, the Albert handshake completes, but
`HandleActivationInfo` fails at `-2 Failed to validate activation record with factory
certificates` or `-1 Invalid IMEI/MEID`, and no partial state commits. Lockdown flag writes are
accepted and read back unchanged. AFC content writes are denied. None of the 484 CVEs touches
this stack; a CVE route must therefore obtain code execution in a daemon or root and then
write activation state directly, or break the certificate chain used by L5.

See `activation-relevance.md` for the four ways across the boundary and the measured status
of each.
