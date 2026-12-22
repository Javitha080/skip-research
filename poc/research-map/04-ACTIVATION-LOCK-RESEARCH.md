# 04 — Activation Lock Research Map (combined, both workspaces)

The master research mapping for the stated objective — **Activation Lock bypass research** — now integrating the `poc` workspace with the parent `research/researcher-collections` collection. Supersedes/extends `../../research/researcher-collections/research-map/05-ACTIVATION-LOCK-RESEARCH.md`.

---

## 1. The research problem, and how both collections map to it

Activation Lock ("Locked to Owner") is the visible end of a chain:

```
Find My account binding → device identity & provisioning → activation record / signed state
        ↑                        ↑                              ↑
  token & crypto layer    sandbox & kernel layer          protocol layer
```

Both workspaces were assembled against different halves of that chain:

| Chain link | Parent workspace (`research/researcher-collections`) | This workspace (`poc`) |
|---|---|---|
| **Token / account layer** | 5 repos: ID-token validators, MMe/Find-My token decryptor, Apple Pay crypto ([02](../github%20reserchers/research-map/02-APPLE-AUTH-TOKENS.md)) | — |
| **Device access layer** | WQToolkit, filza-wq, 3 scanners/RE tools ([01](../github%20reserchers/research-map/01-SCANNERS-AND-RE-TOOLING.md)) | **`worse_query` + `bad_query`** — the *origin* primitives those packages build on ([01](01-CONTAINER-QUERY-ESCAPES.md)); `property-lister` artifact extraction ([03](03-DEFENSE-AND-TOOLING.md)) |
| **Privilege layer** | CoreMedia fd theft, libcompression OOB, M2Scaler kext, AVE2 panic ([03](../github%20reserchers/research-map/03-CVE-POCS.md)) | SKVLENT suite (AVE2/CoreGraphics/Brotli on-device) + airlift **Mac-side** escape ([02](02-EXPLOIT-POCS.md), [03](03-DEFENSE-AND-TOOLING.md)) |
| **Protocol layer** | `version-safe-erase` — SetupKit/NeRD/CUPairing, explicitly no AL bypass ([04](../github%20reserchers/research-map/04-REFERENCE-AND-CTF.md)) | — |
| **Defense/awareness** | Cheatsheets, CTF archive | **`WQGuard`** — detects the escape chains, ships CVE shields ([03](03-DEFENSE-AND-TOOLING.md)) |
| **Methodology** | 3 cheatsheets + Frida/LLDB walkthroughs | JSBench delivery pattern, evidence discipline (SKVLENT), exploit anatomy whitepaper (WQGuard USAGE_GUIDE) |

**Net capability position:** the two workspaces together now cover the *complete supporting stack* — identity tokens (parent), stock-device container access with two primitive generations (this workspace is the upstream of the parent's packaged tools), sandbox/kernel escalation with full evidence methodology, Apple's recovery protocol, and the defensive counter-view. Still no direct AL bypass — see §4.

---

## 2. What this workspace adds (capability deltas)

### Tier 1 — On-device access (upstream primitives)
| Capability | Repo | Why it matters for AL research |
|---|---|---|
| **Class-7 symlink confused-deputy** — mint sandbox extensions for arbitrary paths from a signed app (`container_copy_sandbox_token` → `sandbox_extension_consume`) | `worse_query` | The *unminimized* form of the primitive packaged in parent's WQToolkit/filza-wq. Reading the original shows exactly which paths containermanagerd will resolve and how the token minting works — needed if activation-adjacent paths must be reached on a stock device |
| **Class-13 path traversal** — `container_query_operation_set_part_domain` with 8–9 `..` segments; direct route to `systemgroup.com.apple.mobilegestaltcache` | `bad_query` | The MobileGestalt SystemGroup route is the device-identity configuration surface (region, model, internalInstall flags) — configuration state adjacent to how a device presents itself |
| **Inode brute-force enumeration** — `fsgetpath` loop over `statfs` fsid, `com.apple.containermanager.identifier` xattr → UUID↔bundle-ID mapping entirely on-device | `pathleak` / `bad_query_list` | On-device inventory without a computer: find which containers exist, including any activation-adjacent system containers |
| **Bulk plist extraction** from `Cache.db`/IPAs (nested plist-in-plist recursion) | `property-lister` | Offline triage of app artifacts for tokens/session material recovered during device access |

### Tier 2 — Escalation breadth
| Capability | Repo | Relevance |
|---|---|---|
| **Mac-side escape without any iOS app** — AirTraffic/Books `ATAirlock` string-prefix bug: ZIP symlink + Books.plist Persistent-ID traversal → arbitrary-path canary write via `moveItemAtPath` on iOS 27.0 | `airlift` | A *paired-computer* route to on-device file writes — orthogonal to app-install routes; the Books-sync/ATAirlock subsystem is the same family WQGuard's radar flags (`PoC:BookRestore`) |
| **Kernel OOB (AVE2) with exact boundary values** — NTL 20066/20067, `str w24,[x10,x9,lsl#2]`, `far = object+0x18000` | `iOS27-Research-Exploits` | Complements parent's AVETemporalPoC (16463/16462 campaign) — two independent trigger datasets for the same driver, useful for regression across firmware |
| **CoreGraphics PDF ShadingType 5 OOB** — 136-output Type 2 function, attacker-controlled double at `str wzr,[x22,#0xc]`; note **QuickLook `CGPDFService` privileged-renderer corruption** (trust-boundary escalation) | `iOS27-Research-Exploits` | Renderer-privilege angle: PDFs processed by a *more privileged* process — the classic sandbox-boundary shape needed for device-state work |
| **Brotli two-stage trigger reference implementation** (readable CLI variant) | `iOS27-Research-Exploits` | Cross-reads with parent's libcompression evidence corpus and WQGuard's defensive shields — full attack/defense/measurement triangle for one CVE |

### Tier 3 — Defense as a research instrument
| Capability | Repo | Relevance |
|---|---|---|
| **Exploit anatomy whitepaper** — USAGE_GUIDE documents the exact `bad_query`/`worse_query` chain (Stage 1 `fsgetpath`, Stage 2 `Class=7/Part=3/flags 0x80…`, `sandbox_extension_issue_file/consume`) + CSStore2 layouts for iOS 26/27.0/27.2 + threat catalog CM-01…07/EXP-01…12 | `WQGuard` | An independent, *defensive* description of the same primitives — validates understanding and documents what defenders look for (i.e., what a research toolchain must avoid tripping) |
| **13-CVE firmware radar** with per-CVE mitigations | `WQGuard` | Quick posture check: which of the collection's bugs are patched on a given test device |
| **Read-only audit pipeline** (Mach-O/CSBlob/lockdownd/CSStore2/MCM/ZIP engines) | `WQGuard` | Reusable *parsers* (zero-dependency Swift) for analyzing binaries/entitlements/installed-app registries — dual-use analysis infrastructure |

---

## 3. Combined method inventory (new methods only — parent's are in its doc §3)

**Container-manager exploitation**
- `container_query_*` confused deputy: symlink substitution (class 7/part 3) and `set_part_domain` path traversal (classes 13/7), flags `0x800000000`/`0x80000000` — [01](01-CONTAINER-QUERY-ESCAPES.md)
- `fsgetpath` inode brute-force enumeration + `com.apple.containermanager.identifier` xattr correlation — [01](01-CONTAINER-QUERY-ESCAPES.md)

**Cross-device (paired Mac) exploitation**
- `streaming_zip_conduit` contained-symlink extraction; Books.plist `Persistent ID` path traversal; `ATAirlock processCompletedAsset:` string-prefix check defeat; AirTrafficHost sync protocol driving (`SendHostInfo` fake iTunes → `SendSyncRequest` → `ATHostConnectionSendAssetCompleted`) — [03](03-DEFENSE-AND-TOOLING.md)

**On-device JS delivery**
- JSBench `curl POST /exec` pattern; VideoToolbox session grooming (`vtgroom`/`vtnew`/`vtsetidx`/`vtencodeidx`); `pdfguard`/`pdfpixels`/`lastfault` guarded rendering; hand-rolled PDF-1.7 + Base64 + bit-packer construction — [02](02-EXPLOIT-POCS.md)

**Defense techniques**
- Accept-Encoding downgrade + unsolicited-`br` 403 circuit-break (token-boundary regex across `content-encoding`/`transfer-encoding`); 16 negative-exclusion + 21 risky-TLD MITM lists; zero-read-only invariant testing (SHA-256/mtime/`O_ACCMODE` assertions) — [03](03-DEFENSE-AND-TOOLING.md)

---

## 4. Gaps — still absent across BOTH workspaces

Unchanged from the parent doc, with updated status:

1. **No activation-daemon reversing** — no `setup.app`, `lockdownd`, `searchpartyd`/`cloudpd`, `akd`, `fairplayd` artifacts. (Partial adjacency: `WQGuard` implements a *client* of `lockdownd` TLS + `installation_proxy` — a working reference for talking to those services, but not their internals.)
2. **No activation-record / signing-info analysis** — none.
3. **No Apple ID account-level attack material** — token repos are validators/decryptors, not account attacks.
4. **No MDM/DEP route** — absent in both.
5. **No bootrom/SEP/baseband material** — absent in both.
6. **No end-to-end AL bypass** — `version-safe-erase` explicitly disclaims one; nothing else claims one.
7. **New caution:** `iOS-kernel-UAF` contributes *unverifiable* claims only (no CVE, no code, stub files, Telegram recruiting) — treat its methodology taxonomy as a topic checklist, not as evidence.

**Highest-leverage next steps** (unchanged + one new): daemon RE with `iOS-re-lab`/Frida (parent methodology) → activation-record capture → setup-flow protocol capture (transfer `version-safe-erase` technique) → **new:** use `WQGuard`'s lockdownd/installation_proxy client code as the fastest working reference for the device-management channel, and `pathleak`/`bad_query_list` for on-device container inventory during that RE.

---

## 5. Caveats (facts as documented in-repo)

- SKVLENT license: owned-hardware study/repro with attribution; no attacking systems you don't own; no presenting as exploit chain/disclosure.
- `worse_query`: GPLv3; "not relevant to a jailbreak and never will be." `bad_query`: no license.
- `airlift`: MIT; PoC scope = one canary file crossing the Media boundary, explicitly *not* kernel access; Books preimage snapshot/restore preserves user data.
- `WQGuard`: MIT; three iron rules (physical read-only, zero-exploit, zero-telemetry) enforced by tests.
- `property-lister`: MIT, educational-use framing.
- `iOS-kernel-UAF`: CC0 + "No executable exploit code" banner (accurate — repo contains none).
- Parent-workspace caveats apply to the duplicate `CVE-2026-111497-PoC` copy: authorized-testing disclaimers, withheld dumps with SHA-256 commitments.

---

*Compiled from full source-level review of all 8 repos in `poc` + prior review of all 21 in `research/researcher-collections`, 2026-12-09. Index: [00](00-MASTER-MAP.md) · [01](01-CONTAINER-QUERY-ESCAPES.md) · [02](02-EXPLOIT-POCS.md) · [03](03-DEFENSE-AND-TOOLING.md) · parent docs at `../../research/researcher-collections/research-map/`.*
