# iOS 27 → 27.2.1 CVE catalog

Scope: every CVE published by Apple for iOS 27, iOS 27.2 and iOS 27.2.1, classified by
whether it can be reached from the pre-activation state of the lab device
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
| Union (the three advisories share no CVE) | **344** | catalog.json |
| iOS 27.0.1 / iOS 27.1 CVE entries | **0** | Apple security-releases table: "This update has no published CVE entries" (both) — so 344 is the complete 27 → 27.2.1 set, see sources.md |
| CVEs naming `mobileactivationd`, `lockdownd`, activation records, DataArk, IMEI/ticket | **0** | full-text search of all 344 |
| Published CVEs that remain unfixed on 24B156 | **0 by advisory; none verified present** | Apple CSAF |
| Signed builds for iPhone13,2 available today | **1 (24B156)** | api.ipsw.me |
| Pre-activation reachable published bug classes | Wi-Fi/BT/baseband frame parsing, USB host stack, trust validation | surface-map.md |

Every published CVE is fixed at or before the installed build. A published-CVE plan can only
work by (a) finding a fix that is incomplete on 24B156, or (b) finding a new bug in the same
class on the same surface. Both require testing the actual build, which is why every claim
below is tagged with a verification status.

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
| `catalog.json` | All 344 records, normalized: CVE, component, impact, description, fix release, surface tags, primitive, impact class, credits, references. |
| `catalog.md` | Same data as tables, grouped by component. |
| `mechanisms.md` | How each bug class in the catalog converts (or fails to convert) into a primitive. |
| `surface-map.md` | The pre-activation attack surface, measured; which catalog entries touch it; reachability rules. |
| `activation-relevance.md` | Tiered deep dive on the ~20 CVEs closest to the activation boundary, with chain math and empirical status. |
| `sources.md` | URLs, SHA-256 of raw advisories, NVD/GHSA cross-check for the 27.2.1 set, IPSW facts. |
| `raw/*.json` | Untouched Apple CSAF documents. |
| `build_catalog.py` | Reproducible builder for `catalog.json` / `catalog.md`. |

## The activation boundary in one paragraph

The device is gated by `mobileactivationd` at six layers: identity (L1–L2), session (L3),
record construction (L4), record validation against Apple factory certificates (L5), and the
baseband ticket (L6: `BasebandActivationTicketVersion=V2`, `SKeyStatus=0`, zero `SKeyHash`).
Measured behavior: valid daemon commands exist, the Albert handshake completes, but
`HandleActivationInfo` fails at `-2 Failed to validate activation record with factory
certificates` or `-1 Invalid IMEI/MEID`, and no partial state commits. Lockdown flag writes are
accepted and read back unchanged. AFC content writes are denied. None of the 344 CVEs touches
this stack; a CVE route must therefore obtain code execution in a daemon or root and then
write activation state directly, or break the certificate chain used by L5.

See `activation-relevance.md` for the four ways across the boundary and the measured status
of each.
