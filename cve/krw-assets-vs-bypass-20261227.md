# KRW / exploit assets vs pre-activation bypass — iPhone13,2 iOS 27.2.1 (24B156)

Date: 2026-12-27

Target: `iPhone13,2` (iPhone 12, A14 / T8101, HWX subtype 4), iOS 27.2.1
`24B156`, retail, at Hello, never signed in to an Apple ID. Question: with
the KRW/exploit drops now in the workspace (`sl0pra1n`, `Terminus`,
`lara-f2`, `OffsetFinder2`, `cyanide`, `natsuk1`, `iOS27-Research-Exploits`,
`AVETemporalPoC`, `iOS-kernel-UAF`, `CVE-2026-145459`), can any of them be
used to bypass activation on this device?

## Bottom line

**No.** None of the KRW/app-based assets can be launched on this device in
its current state, and none of the pre-activation-reachable bugs among them
is live on `24B156`.

- The only surface reachable before activation is the captive-portal
  **WebSheet WebKit** (auto-launched on join). Every KRW asset here is an
  **app-based** chain: it needs a signed app installed and launched (and
  most need macOS/Xcode to build). The phone is at Hello with no Apple ID,
  so third-party app install/launch and Developer Mode are unavailable.
- `sl0pra1n` is **dead on 24B156**: it targets iOS 27.0/27.0.1 only, its
  bugs are fixed in 27.2/27.2.1, and it has no A14 (`iPhone13,x`) tables.
- **Chain α (AT7 CVE-2026-145377 + CVE-2026-132521-A) remains the only live
  path**: both fixes shipped in 27.3, and 132521-A is now confirmed live
  in the pre-activation WebSheet (20:55 noabort oracle clean; 21:02 spray
  reclaimed the UAF and turned the crash from SIGSEGV into an arm64 `brk`
  fatal triage, `foundation(19) code:1` — §12 of
  `cve/captive-join-gating-20261227.md`).

## Asset-by-asset verdict

| Asset | What it is | Status on 24B156 | Usable pre-activation? | Verdict |
|---|---|---|---|---|
| **sl0pra1n** | iOS 27.0 exploit chain (native call / WebKit bug 324735 / 328129; boringfail helper) | **DEAD**: supported 27.0/27.0.1 only; `offsets.json` says 27.2.1/24B156 is `reference-only — we do not have the bugs to reach either build`; bugs 112615, 113897 fixed 27.2; 111497 fixed 27.2.1 (verified function-level in local `libcompression.dylib`); models list only iPhone18,x/iPhone19,x (no A14); 114015 boringfail fixed 27.3.1 | No | **No.** Architecture reference + boringfail helper only |
| **Terminus** | ANE HWX `PlanarMap` plane-ID OOB (0x581) → KASLR slide + kernel read/write; app-based | Bug **LIVE** on 24B156 (fixed 27.3 beta 1 `24C5037i`) | No: needs signed app + launch | **No.** No macOS/Xcode here to build; signing needs Apple ID (never); Hello blocks install/launch/Developer Mode; shipped `device_profiles/` cover only `iphone12,1`/`12,3`/`12,8` (A13, 24B156), `iphone19,2`, `iphone19,4` — no `iphone13,x`/A14 (subtype-4 carriers never hardware-validated); no public A14+ SPTM bypass; KRW would be data-only at best |
| **lara-f2** | iOS 27.0 RC ANE chain, dev-signed IPA | `iPhone17,5` / 27.0 gate only | No | **No.** Needs Xcode/macOS + dev signing + app launch |
| **OffsetFinder2** | Terminus profile generator from kernelcache/ANE kext | Ran offline; generated iPhone13,2 24B156 row (`cve/gamma-profile-20261226.md`, `artifacts/gamma-profile-20261226/`) | Only feeds Terminus | **No.** Static derivation, not hardware-validated (subtype-4 templates generated/retargeted; 235/236 vs lara 237/238 sink-plane mismatch); downstream chain unusable anyway |
| **cyanide** | Jailbreak-era chain | DEAD: iOS 17–18.7.1 / 26.0–26.0.1 only; bugs fixed 18.7.2 / 26.1; jailbreak-dependent | No | **No** |
| **natsuk1** | iOS 27.2 research archive + unsigned app IPAs | No kernel R/W claimed | No | **No** |
| **iOS27-Research-Exploits** | JSBench PoCs (27.0.1) | All fixed at/before 24B156: 112611 fixed 27.2; 111497 fixed 27.2.1; 112705/112706/112474/113910 fixed 27.2; needs JSBench app | No | **No** |
| **AVETemporalPoC** (CVE-2026-112705) | AppleAVE2 dword write at `object+0x18000` | Fixed 27.2 | No (app-only, panic/DoS, not controlled write) | **No** |
| **iOS-kernel-UAF** | Analysis methods documentation | — | No | **No.** Docs only, no executable exploit |
| **CVE-2026-145459 chain β** | Data-only root file write retarget (vphone `aColName`/`Mem`) | Bug LIVE (fixed 27.3.1) | No | **No.** PAC/AMFI block on stock; data-only retarget not viable; USB backup trigger needs missing Apple Mobile Device driver; `gen_vec1_512.py` missing (`cve/chain-beta-retarget-20261226.md`) |
| **Chain α: CVE-2026-145377 (AT7) + CVE-2026-132521-A** | WebKit WebContent allocator tournament + IDB transaction-abort UAF | Both **LIVE** (fix 27.3); WebSheet WebKit takes the vulnerable path (20:55 noabort oracle; 21:02 spray) | **Yes** — pre-activation captive WebSheet | **LIVE PATH.** Only viable route |

## Notes / corrections to earlier audit

- `cve/exploit-chain-audit-20261226.md` is partly superseded: CVE-2026-111497
  is now verified fixed at function level on 24B156
  (`cve/verify-111497-24B156.md`); the target model typo `iPhone12,2`
  stands for `iPhone13,2`; `cve/terminus-assessment.md` (2026-12-21, "no
  local repository") is superseded by the `Terminus-main`/`lara-f2-main`/
  `OffsetFinder2-main` drops and `cve/gamma-profile-20261226.md`.
- Prebuilt IPAs in the workspace: `natsuk1` unsigned (`AGXReconnect-unsigned.ipa`,
  `F1OOB-PoC-unsigned.ipa`, `XMLFuzz-unsigned.ipa`) plus unrelated unsigned
  `LocalDevVPN`, `Filza-wq`, `VersionSafeErase`, `WQToolkit`; no Terminus/lara
  prebuilt app exists, and unsigned IPAs cannot install without signing anyway.
- What would unblock an app-based KRW chain: macOS/Xcode build host, an
  Apple ID or other signing route, and a way to install + launch the app on
  the device (not available at Hello); plus a public A14+ SPTM/PAC/AMFI
  bypass and a hardware-validated A14 subtype-4 profile. None exists.
- Therefore the campaign stays on chain α in the captive WebSheet: next
  discriminating runs are `twoindex` (no spray control), a repeat `spray`
  for determinism, and a spray count/size variation (see §12.7 of
  `cve/captive-join-gating-20261227.md`).
