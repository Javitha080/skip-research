# Terminus — assessment (Revealer Project iOS 27 kernel R/W)

External item: no local repository exists in this workspace (a full-text
scan for "terminus" across all workspace .md/.txt came back empty), so
this is an open-source status assessment compiled 2026-12-21 from the
CyberSec Guru writeup ("iOS 27 Kernel Read/Write Exploit - Terminus",
thecybersecguru.com/exploits/terminus-ios-27-kernel-exploit/), Google
results, and r/jailbreak / X coverage (Dec 14–18, 2026).

## What it is

**Kernel read/write (KRW) exploit for iOS 27**, built by the Revealer
Project — 0xjohnny, forcequitOS, htrowii, weezerOSINT (their prior
public work: the AirLift sandbox escape and the worse_query sandbox
escape; both families have repos in this workspace).

Capability per the demo: `kread64(addr)` / `kwrite64(addr, val)` over
arbitrary kernel virtual addresses, with the demo sequence

1. defeat KASLR,
2. rematerialize kernel state,
3. locate SpringBoard from inside kernel context

— i.e. a data-oriented (PAC-aware) chain, not control-flow hijack.

## Coverage (as of 2026-12-18)

| axis | status |
|---|---|
| iOS 27.1 – **27.2.1** | **confirmed** (27.2.1 = the demoed build — our target) |
| iOS 27.0.1 | confirmed after the initial announcement |
| iOS 26.x | "appears susceptible", untested at announcement |
| iOS 18.x | explicitly NOT susceptible (bug is new in the 26/27 lineage) |
| devices | spot-tested A13 → A20 Pro (iPhone 11 → iPhone Duo); our A15 in range |

Coverage is build-specific: offsets, grooming parameters and KASLR
recovery are per-kernel-build, so each version needs re-derived
constants (the reason 27.0.1 confirmation lagged).

## Availability — NOT public

Google's indexed answer, corroborated by the writeup and r/jailbreak:
**no GitHub repository, no writeup, no tool** — only a video demo.
"Watch out for fake downloads" warnings are circulating. Nothing to
acquire, audit, or run; treat any "Terminus IPA/release" as a scam.

## The ceiling: SPTM

SPTM versions: 27.0.1 = 820.0.22, 27.2 = **820.40.24**, 27.3 beta =
820.60.12 (TXM byte-identical across builds). SPTM sits below the
kernel and enforces page-table integrity: a `kwrite` that works on
ordinary heap objects faults or is silently blocked on monitored
pages. A public SPTM bypass exists only as a hardware-based demo for
**A12/A13** ("Momentarius"); **no A14+ bypass** — our A15 therefore
gets the KRW layer only. Full jailbreak additionally needs: sandbox
escape + SPTM bypass + code-signing/trustcache bypass + persistence.

## Relevance to this target (iPhone13,2 / A15 / 27.2.1 / 24B156)

- The KRW layer itself would apply to this exact build — but it does
  not exist in any obtainable form, so there is nothing to run.
- Even obtained: A15 lacks a public SPTM bypass → no root, no code-
  signing bypass. Useful KRW outcomes short of that (data-only cred
  patching, kernel-memory reads) still cannot spawn unsigned code.
- The team's *other* two layers ARE in this workspace and ARE open on
  this target: `worse_query` (CVE-2026-132413, fixed only in 27.3
  beta 2 → **unpatched on 24B156**) and `airlift-main` — see the
  worse_query note below. The chain pattern the team themselves
  describe is: sandbox escape (worse_query/AirLift) → KRW (Terminus)
  → SPTM bypass (missing) → codesign → persistence.

## Companion finding: worse_query = CVE-2026-132413 (in workspace)

The same writeup pins down an item already sitting in
`research/ios-27-sandbox/worse_query-main/`:

- App with an App Group container asks the container manager for a
  sandbox extension to an **arbitrary path** → escapes the app
  sandbox, exposes other apps' data containers + shared system dirs.
- Public PoC: iOS 26.0–26.7.2 and 27.2 working; derivative tools
  claim 27.2.1. Apple's Nov 9 2026 updates (27.2.1 / 26.7.3) did NOT
  fix it; assigned CVE-2026-132413; **fixed in iOS 27.3 beta 2**
  (36 days after disclosure) → **our 27.2.1 (24B156) is vulnerable.**
- Binance publicly warned about wallet-secret exposure via this flaw.

## Verdict

Terminus is real, matches our exact build, and is the missing KRW
layer of the modern iOS chain — but it is demo-only, unreleased, and
on A15 it stops at KRW (no SPTM bypass). No action possible on it
beyond tracking. The actionable members of this cohort on OUR target
are the sandbox escapes that are actually present: **worse_query
(CVE-2026-132413, open on 24B156)**, AirLift, and hotd0g (see
`hotd0g-assessment.md`) — all blocked on the same missing app-signing
toolchain, not on vulnerability status.
