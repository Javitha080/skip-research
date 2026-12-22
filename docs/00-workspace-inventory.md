# Workspace Inventory — 2026-12-08 (rev. 2026-12-22)

Full survey of `C:\Users\Xe0n0\Downloads\Compressed\skip reaserch` plus the external
analysis cache at `D:\Pentesting\rea\tmp\opencode`. File counts measured live.

> **Revision 2026-12-22:** counts refreshed and new material indexed — the live
> attack-track campaign (AT1–AT6 proven, AT7 in flight, harness `lab/tools/portal/`),
> the expanded `cve/` folder (AT7 campaign log, activation chain design, per-CVE
> assessments, raw 27.3 advisory), 15 new third-party PoC/CVE find dirs at top level,
> `lab/disasm/` growth (43 → 473 windows), and docs 13–14 + CI/LEGAL notes.
> Sections 8-10 remain the 2026-12-08 snapshot; campaign state lives in
> `cve/fixsites-at7.md` and `cve/activation-chain-design-20261222.md`.
>
> **Organization 2026-12-22:** root-level collections moved per `WORKSPACE.md`
> — `github reserchers` → `research/researcher-collections/`, `ios 27 reaserch`
> → `research/ios-27/`, `ios 27 sandbox scape` → `research/ios-27-sandbox/`;
> loose assembly exports, runtime logs, and session transcripts → `artifacts/`
> and `records/`. Paths in this document follow the new layout; the counts
> remain as measured on the dates above.

## 1. Top level

| Path | Type | Size / files | Purpose |
|---|---|---|---|
| `ACTIVATION-LOCK-RESEARCH.md` | file | 22,384 B | Master research log / blocker list |
| `ActivationRecordFromData/` | dir | 1 file | Decompiled C of `_load_and_validate_activation_record` (0x1002efdd8) — the base-path caller |
| `ApplePie-main/` | dir | 131 files | ApplePie bypass tool (docs/01) — write stages NOT run (destructive) |
| `appleservices-family-private-master/` | dir | 248 files | Private Apple services API surface (docs/06) |
| `cve/` | dir | 23 files | iOS 27 → 27.3 CVE catalog, AT7 campaign log, chain design (see §5) |
| `docs/` | dir | 19 files | Numbered research notes 01–14 + CI/LEGAL/README (see §4) |
| `CVE-2026-114015-main/` … `AVETemporalPoC-CVE-2026-112705-main/` (15 dirs) | dirs | ~470 files | New PoC finds 2026-12-22: BoringSSL leaf-skip MITM (114015, live), WebKit JIT arb RW (145404, live), duper-cves 27.2→27.3 diffs, DarkSword sbx, ios-krw2, m2scaler, 3uFPSync, devicecheckd — verdicts in `repo-triage.md` + `cve/*-assessment.md` |
| `research/researcher-collections/` | dir | 280 files | 12 third-party repos (see §7) |
| `iActivator-main/` | dir | 111 files | iActivator activation tool (docs/04) |
| `iCloud-bypass-via-USB-master/` | dir | 7 files | USB iCloud bypass notes (docs/05) |
| `ios-activation-protocol-notes-main/` | dir | 18 files | Independent activation-protocol RE — corroborates L6 wall; reference `activation.py` (OPTIONS_SKIP, deviceActivation POST) |
| `lab/` | dir | 19,217 files | Working lab (see §2) |
| `poc/` | dir | 238 files | Exploit PoC repos (see §6) |
| `R1nderPest-main123/` | dir | 22 files | R1nderPest bypass (docs/02) — write stages NOT run |
| `tr4mpass-main/` | dir | 111 files | tr4mpass (docs/03) |

## 2. `lab/` breakdown

| Path | Files | Contents |
|---|---|---|
| `lab/advisories/` | 45 | Apple 27.2.1 advisory raw + `raw/apple-27.2.1-parsed.json` |
| `lab/captures/` | 6 | Earlier packet captures |
| `lab/disasm/` | 473 | Disassembly windows: mobileactivationd (`handle_activate.asm` 100 KB, `dispatcher.asm`, `verify_record_token_gate.asm`, `load_validate.asm`, `hactivate_decide.asm`, …), plus WebKit/kernel windows from the AT7 fix-site RE |
| `lab/logs/` | 50 | JSONL evidence: `portal-web-20261208-0700.jsonl`, `proxy-proxy-20261208.jsonl`, `dns-redirect-20261208-081850.log` |
| `lab/payloads/` | 8 | Test payloads |
| `lab/pulled/` | 1,626 | Pulled 24B156 device files + rootfs extraction |
| `lab/reports/` | 1 | `PROGRESS_REPORT_20261217.md` |
| `lab/snapshots/` | 97 | Evidence JSONs (`ma-sha1-*`, `ma-calibrate-*`, `tunnel-flow-*`, `root_pems/`) |
| `lab/src/` | 5 | mDNS/DNS source heads (reference for the hand-parsed DNS rig) |
| `lab/tmp/` | 11 | Scratch |
| `lab/tools/` | 1,330 | Python tooling incl. **`lab/tools/portal/`** (24 files — the AT1–AT7 captive-portal WebKit harness: spec, pages, server) plus `ma_tunnel_flow.py`, `dns_redirect.py`, `portal_rig.py`, `http_proxy.py`, … |
| `lab/venv-pmd3-10/` | 17,156 | pymobiledevice3 venv |
| `lab/device-info.json` | 5,926 B | Device identifiers (SENSITIVE — do not publish) |
| `lab/ioreg-ioservice.txt` | 1.4 MB | IORegistry dump |

## 3. External cache `D:\Pentesting\rea\tmp\opencode`

- `pulled-24B156/24B156__iPhone13,2/usr/libexec/mobileactivationd` — decrypted target binary (all static analysis)
- `ghidra-projects/` — headless projects `ma`, `afcd`, `ld`
- `ghidra-scripts/` — GrepDecompNorm etc.
- `decomp-out/{ma,afcd,ld}/` — decompiler output
- `devnet/` — pcaps (`dns-live-20261208-081850.pcapng`, `captive-probe-20261208.pcapngng`), `buddyml_reply.xml`, `range_server.py`
- `agy-*.log` — agent run logs
- `D:\Pentesting\ghidra_12.1.4_PUBLIC\` — Ghidra 12.1.4
- `C:\Program Files\Wireshark\tshark.exe` — tshark 4.6.4

## 4. `docs/`

| File | Bytes | Topic |
|---|---|---|
| `01-applepie.md` | 9,176 | ApplePie analysis |
| `02-r1nderpest.md` | 10,928 | R1nderPest |
| `03-tr4mpass.md` | 14,343 | tr4mpass |
| `04-iactivator.md` | 6,811 | iActivator |
| `05-icloud-bypass-usb.md` | 5,175 | USB bypass |
| `06-appleservices.md` | 6,874 | appleservices-family-private |
| `07-ios-activation-notes.md` | 11,499 | ios-activation-protocol-notes |
| `08-lab-and-next-steps.md` | 19,599 | Lab state / next steps |
| `09-ios27-advisory-landscape.md` | 13,429 | 27.2.1 advisory landscape |
| `10-layer6-teardown.md` | 21,846 | L6 cert-chain teardown |
| `11-six-write-chain.md` | 11,295 | Six-write chain |
| `12-ios27-chain-plan.md` | 75,842 | Master chain plan (§1.1 error ladder, §1.3 `should_hactivate`, Chain H vphone control) |
| `13-ios27-corpus-triage.md` | 26,604 | iOS-27 corpus triage |
| `13-ppl-sptm-bypass-assessment.md` | 14,458 | PPL/SPTM bypass assessment (note: duplicate number with corpus-triage) |
| `14-ppl-sptm-binary-evidence.md` | 22,130 | PPL/SPTM binary evidence |
| `CI-DECRYPT.md` | 6,988 | CI decryption workflow (FCS key as secret) |
| `LEGAL-PUBLISHING.md` | 14,301 | Legal / publishing rules |
| `README.md` | 9,481 | docs index |

## 5. `cve/`

| File | Bytes | Purpose |
|---|---|---|
| `catalog.json` | 343,976 | Machine-readable CVE catalog |
| `catalog.md` | 51,261 | Human catalog |
| `activation-relevance.md` | 19,593 | Which CVEs matter for activation |
| `surface-map.md` | 13,386 | Attack surface map (needs blocker closure update) |
| `mechanisms.md` | 8,100 | Mechanism notes |
| `sources.md` | 5,620 | Source tracking |
| `activation-chain-design-20261222.md` | ~19,000 | **Staged Activation Lock bypass chain**: sheet foothold → escape → one MobileGestalt boolean (`ShouldHactivate`) → home screen; proven/inferred/experiment split, ranked experiments E1–E8 |
| `fixsites-at7.md` | 102,230 | AT7 campaign log: CVE-2026-145377 WebKit fix-site RE, run-by-run verdicts 1–23, decision trees |
| `portal-audit-20261221.md` | — | F1–F8 portal harness audit findings |
| `c1-classification.md` | — | C1 (CVE-2026-132515) crash-only classification — gates AT6 vs AT7 |
| `webkit-27.3.md` | — | 27.3 WebKit advisory analysis (incl. web-sandbox-escape ×4 open on 24B156) |
| `darksword-assessment.md` | — | DarkSword sbx0/sbx1 assessment (iOS-26-only → dead on 27) |
| `hotd0g-assessment.md` | — | hotd0g assessment (app-gated → unreachable from WebContent) |
| `ios-krw2-assessment.md` | — | ios-krw2 assessment (no Mac/Xcode path) |
| `m2scaler-assessment.md` | — | m2scaler assessment (device PoC, parked) |
| `terminus-assessment.md` | — | terminus assessment |
| `raw/*.json` | — | Untouched Apple CSAF documents (27.0 / 27.2 / 27.2.1 / 27.3) |
| `build_catalog.py` | 9,653 | Catalog builder |
| `README.md` | 4,205 | Index |

## 6. `poc/` repos

| Repo | Files | Value |
|---|---|---|
| `airlift-main` | 16 | iOS exploit research |
| `bad_query-main` | 13 | Query-based bug PoC |
| `CVE-2026-111497-PoC-main` | 13 | LZMA/CVE-111497 PoC — verify against 24B156 liblzma |
| `iOS-kernel-UAF-main` | 8 | Kernel UAF research |
| `iOS27-Research-Exploits-main` | 13 | iOS 27 exploit collection (blocked pre-activation — needs JSBench) |
| `property-lister-main` | 18 | Property enumeration |
| `worse_query-main` | 17 | Query bug variant |
| `WQGuard-main` | 140 | WQ guard research |

## 7. `research/researcher-collections/` repos

| Repo | Files | Relevance |
|---|---|---|
| `Cryptic-CodeCruncher-s-Cache-main` | 122 | Mixed cache — survey pending |
| `iOS-re-lab-main` | 43 | iOS RE lab notes |
| `My-iOS-Pentesting-Cheatsheet-main` | 37 | Cheatsheet |
| `ios-penetration-testing-cheat-sheet-main` | 22 | Cheatsheet |
| `verify-apple-id-token-main` | 21 | Sign in with Apple idToken verification (server-side; JWKS/ES256 — not activation tokens) |
| `Apple-Login-Token-Validator-master` | 6 | Apple ID token validator (same class) |
| `go-verify-apple-id-token-main` | 7 | Go port of same |
| `ipa_sec_scanner-main` | 4 | IPA scanner |
| `ios-pentesting-101-main` | 5 | Intro notes |
| `iOS-Binary-Security-Analyzer-main` | 2 | Binary analyzer |
| `MMeTokenDecrypt-master` | 2 | MMe token decrypt |
| `apple-pay-signature-and-decrypt-master` | 9 | Apple Pay crypto |

Note: the three `*-apple-id-token*` repos verify **Sign in with Apple** identity tokens
(JWKS, ES256) — a different token class from the activation `AccountToken`. Useful only
as signing/verification reference, not as an activation-record shortcut.

## 8. Active processes / network rig (2026-12-08)

| Component | Evidence |
|---|---|
| `portal_rig.py` PID 11372 | DNS :53 (all A → 192.168.8.166) + HTTP :80 (probe → 302 /portal); log `lab/logs/portal-web-20261208-0700.jsonl` |
| `http_proxy.py` PID 3804 (was 17944) | Forward proxy :8080; log `lab/logs/proxy-proxy-20261208.jsonl` |
| `dns_redirect.py` | ARP+DNS hijack rig, selftest PASS; run-1 log `lab/logs/dns-redirect-20261208-081850.log` |
| Phone DNS | Manual DNS 192.168.8.166 confirmed live: 94+ queries from 192.168.8.108 incl. `albert.apple.com` |
| tshark capture | `devnet/captive-probe-20261208.pcapng` (10 min window) |

## 9. Key blocker status (short)

1. **L6 record wall** — both server ends; binary-level closure achieved (see docs/10).
2. **Rootfs/SystemOS AEA-encrypted, no key** — unchanged.
3. **Wi-Fi lockdown TLS reset at hello** — mitigated by USB lockdown path; DNS interception now works (94 queries captured).
4. **Crash contents gated pre-unlock** — unchanged.
5. **No rootfs write / code exec** — installation_proxy/springboardservices/mobilegestalt/afc2 refused.
6. **Captive/portal interception** — DONE end-to-end: DNS + HTTP + WebContent proven; sheet harness `lab/tools/portal/` runs AT1–AT6 live on-device (AT7 in flight — see `cve/fixsites-at7.md`).
7. **Ranged extraction / disk space** — resolved.
8. **crashreportcopymobile gate** — closed.
9. **Doc closures** — docs/12 closed (§1.1 error ladder, §1.3 `should_hactivate`); ACTIVATION-LOCK-RESEARCH has the live addendum; `cve/surface-map.md` unchanged; chain synthesis landed in `cve/activation-chain-design-20261222.md`.
10. **pymobiledevice3** — works.
11. **iOS version support** — Hackt1vator ≤26 out of scope; only 24B156 signed.

## 10. Current objective (operator, 2026-12-08)

**Skip the Hello/activation UI and reach SpringBoard home screen — no iCloud login, no
SIM/baseband.** Levers in flight:

1. `OPTIONS_SKIP` submission via `HandleActivationInfoRequest` (from ios-activation-protocol-notes `activation.py`).
2. Base-path door: `_load_and_validate_activation_record` builds options `{UseCommittedUIK: true}` only → verifier base path keyed off record's own `AccountTokenCertificate`.
3. **Hactivation short-circuit**: binary contains `"Hactivation is enabled, short circuiting activation state to Activated."`, `HactivationEnabled`, `DisableHactivation`, `disable-hactivation-ma` — xref scan running (`lab/tools/ma_hactivation_xref.py`).
4. XPC command enumeration: `GetActivationStateRequest`, `DeactivateRequest`, `DisableHactivation`, `ForceExistingUCRTRefresh`, …
