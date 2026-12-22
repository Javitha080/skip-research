# 14 — PPL/SPTM bypass with hotd0g and the corpus: binary evidence (24B156 / 24C69, T8101)

**Date:** 2026-12-20
**Question (operator):** "examin we can find out ppt bypass with hotd0g and other exploits we can use it so lets go". "ppt" is read as **PPL** (Page Protection Layer); nothing in the workspace targets any other "ppt".
**Device:** iPhone 12 — `iPhone13,2` / `iPhone13,3`, A14 `t8101`, boards `d53gap` / `d53pap`.
**Build:** iOS 27.2.1 (24B156); 27.3 (24C69) as the patched comparison.

> **Record note.** A parallel draft, `docs/13-ppl-sptm-bypass-assessment.md` (2026-12-20 00:36), concluded
> "PPL is primary on A14, PPL→SPTM starts at A15+" and treated finding #27 as an existing PPL-bypass lead.
> Two corrections from the binaries, detailed below: (a) 24B156 ships `sptm.t8101.release.im4p` for `d53gap`
> and the T8101 kernel carries `__DATA_SPTM` + SPTM paths, so a PPL-only model of this device is unsupported
> (§14.2); (b) #27 exists only as one README row in this checkout — no writeup, no code, not in the repo's own
> index, and its named symbol is in neither T8101 kernel (§14.3). The bottom line is the same: hotd0g is the
> wrong layer and unreachable, and there is no chain.

---

## 14.0 Verdict

- **hotd0g cannot be part of a PPL/SPTM bypass.** It is a userland sandbox escape that ends in plain file I/O
  as `mobile`; it never enters EL1, never touches a page table, and requires a running signed app that does not
  exist pre-activation. Wrong layer *and* unreachable.
- **No PPL/SPTM bypass exists as working material in this workspace.** The single claim (#27) has no writeup in
  the checkout, 404s upstream, is absent from the corpus's own ranked index, and names
  `pmap_cs_allow_invalid_internal` — a name that appears in neither the 24B156 nor the 24C69 T8101 kernel strings
  or symbol names.
- **24B156 is not a PPL-only device.** For `d53gap` the 24B156 BuildManifest carries `Ap,SecurePageTableMonitor`
  → `Firmware/sptm.t8101.release.im4p` and `Ap,TrustedExecutionMonitor` → `Firmware/txm.iphoneos.release.im4p`;
  the T8101 kernel has a dedicated `__DATA_SPTM` segment and SPTM init/pmap paths, alongside PPL paths. Which
  monitor is actually enforced at runtime (PPL, SPTM, or both) has no live receipt either way.
- **Chain status unchanged:** wall **j** stands. The repo's chosen route is the data-only kernel CVE chain,
  which sidesteps PPL/SPTM entirely (`lab/reports/PROGRESS_REPORT_20261217.md` §3.4–3.5).

---

## 14.1 hotd0g — what it is, where it stops

Source: `research/ios-27-sandbox/hotd0g-main/hotd0g-main/`.

| Stage | Mechanism | Evidence |
|---|---|---|
| 1 | `siriactionsd` vends `com.apple.siri.VoiceShortcuts.xpc`; `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]` resolves caller bookmarks **without** the `allowFileBookmarksAccess` gate used by `resolveFilePath:workflowID:completion:`, and does not validate the FileProvider blob | `README.md` lines 38–110; static DSC check `analysis/maps/sandbox_map.md`: IMP `0x243e25010` has 0 `bl` to the gate getters while the gated sibling `0x243e249b4` calls them |
| 2 | Forge the FileProvider identifier to `PhotosFileProvider` with item `../../../../Data/Application` (or `LocalStorage` + `fid=<inode>` via `fsgetpath`) → sandbox extension resolving outside its tree | `README.md` lines 112–118 |
| Yield | Read/write of **mobile-owned** files under `/private/var/mobile/Containers`, `/private/var/mobile/Media`, `/private/var/mobile/Library` (excluding Keychain, TCC, live Health) | `README.md` lines 7–11 |
| Entry requirement | A **running signed app** on the device that opens the XPC connection | `poc/hotd0g/Hotd0gShim.m` lines 321–323 `initWithMachServiceName:@"com.apple.siri.VoiceShortcuts.xpc"`; line 413 `resolveBookmarkData:`; lines 445–450 `sandbox_extension_consume`. `poc/hotd0g.xcodeproj/project.pbxproj`: `PRODUCT_BUNDLE_IDENTIFIER = com.example.hotd0g`, `CODE_SIGN_STYLE = Automatic`, `DEVELOPMENT_TEAM = ""`, **no** `CODE_SIGN_ENTITLEMENTS` — a plain app suffices, which is the point: it still has to exist |

### Why it is unreachable pre-activation

- `docs/12-ios27-chain-plan.md` App. I.1 line 997: **NOT REACHABLE** — no caller exists before Setup completes;
  the framework selectors exist in 24B156's DSC (`analysis/dsc_hotd0g_hits2.txt`, doc/12 I.3 counts:
  `resolveBookmarkData` ×8, `allowFileBookmarksAccess` ×1, `VCVoiceShortcutManagerAccessWrapper` ×23,
  `com.apple.siri.VoiceShortcuts.xpc` ×3), but presence of strings is not a caller.
- `docs/13-ios27-corpus-triage.md` §13.2: the hello session offers 13 services; every service that would imply
  an app runtime is refused — `com.apple.mobile.installation_proxy`, `com.apple.springboardservices`,
  `com.apple.mobile.house_arrest` → `InvalidService`. No third-party app container exists in this state (§13.1).
- Static vulnerability of stage 1 on the build is real at instruction level; it is moot without a caller.

### Why it is not a PPL/SPTM step

- Every path in `Hotd0gShim.m` ends in file syscalls / `sandbox_extension_consume` as the `mobile` user. There is
  no IOKit user client, no `sysctl`, no kernel memory write, no `pmap`, no EL1 transition.
  PPL/SPTM exists precisely to stop code that **already has kernel read/write** from editing page tables. A
  userland file primitive cannot interact with that layer — neither prerequisite nor accelerator.

### Even as an activation tool it adds nothing

- Its write scope does include `/private/var/mobile/Library`, and `data_ark.plist` is stored at
  `/private/var/mobile/Library/mad/` (`analysis/FINDINGS.md` lines 402–403).
- But Phase 12 recorded that state-record writes without a valid signed record are **dropped**; MAD remains
  sole state authority (`lab/reports/PROGRESS_REPORT_20261217.md` lines 45, 114, 170; wall **i**). And the
  app-runtime gate already closes the road before any such write. No activation skip.

---

## 14.2 What 24B156 actually ships on A14: PPL **and** SPTM

### 14.2.1 BuildManifest (24B156) — SPTM/TXM firmware is pinned for `d53gap`

Parsed `lab/pulled/BuildManifest.plist` (helper `lab/tools/bm_sptm.py`, `lab/tools/bm_detail.py`):

- `ProductVersion = 27.2.1`, `ProductBuildVersion = 24B156`, 6 identities, `d53gap` and `d53pap`; **all six**
  identities carry the four keys below (`idents_without = 0`).
- `Ap,SecurePageTableMonitor` — `Path: Firmware/sptm.t8101.release.im4p`, `IsFUDFirmware: True`, `Personalize: True`, `Trusted: True`
- `Ap,RestoreSecurePageTableMonitor` — `Path: Firmware/sptm.t8101.release.im4p`, `Img4PayloadType: rspt`, `IsLoadedByiBoot: True`, `Trusted: True`
- `Ap,TrustedExecutionMonitor` — `Path: Firmware/txm.iphoneos.release.im4p`, `IsFUDFirmware: True`, `Trusted: True`
- `Ap,RestoreTrustedExecutionMonitor` — `Path: Firmware/txm.iphoneos.release.im4p`, `Img4PayloadType: rtrx`, `IsLoadedByiBoot: True`
- `LLB`, `iBEC`, `iBSS`: `BuildString: iBoot-15391~1971`; `KernelCache`: `Path: kernelcache.release.iphone13`.
- The 27.3 manifest `D:\Pentesting\rea\tmp\opencode\ipsw\BuildManifest.plist` (`27.3` / `24C69`) carries the same
  four SPTM/TXM keys for `d53gap` / `d53pap`.

The firmware file name is **T8101-specific**: `sptm.t8101.release.im4p`. This is Apple's own build system shipping
SPTM and TXM to the A14 board, not a generic or newer-SoC leftover.

### 14.2.2 T8101 kernelcaches — `__DATA_SPTM` and SPTM code paths in all builds held

| File | Size | sha256 | Version | `__DATA_SPTM` |
|---|---|---|---|---|
| `analysis/kernelcache_release.bin` = `lab/pulled/kernelcache.24B156.bin` | 66,813,952 | `2F50AC8D…6DE2ED0E591` | Darwin 27.2.0 xnu-13432.42.3~28 RELEASE_ARM64_T8101 | vm `0xfffffff0080e8000`, size `0x4c000`, foff `0x10e4000` |
| `analysis/kernelcache_research.bin` = `lab/pulled/kernelcache.24B156.research.bin` | 66,813,952 | `D151AAE5…CFDFD52777` | same | same segment |
| `D:\…\ipsw\kernelcache.24C69.macho` | 67,092,480 | `603A78D8…E12A8758D` | Darwin 27.3.0 xnu-13432.62.1~10 RELEASE_ARM64_T8101 | vm `0xfffffff0080fc000`, size `0x4c000`, foff `0x10f8000` |
| `lab/pulled/kernelcache.24A446.bin` (27.0) | 66,535,424 | `76E0DA78…` | Darwin 27.0.0 xnu-13432.2.10~2 RELEASE_ARM64_T8101 | present (`kver.py` segs) |
| `lab/pulled/kernelcache.24B119.bin` (27.2) | 66,813,952 | `5EDBA8BA…` | Darwin 27.2.0 | present |

Strings and symbol names (file offsets in `analysis/kernelcache_release.bin`; helper `lab/tools/ctxgrep.py`):

- `0x41814` `SPTM version: %.256s` / `SPTM load address: %p`
- `0x8cc7c` `SPTM (Secure Page Table Monitor)` · `sptm_init. Timestamp (timebase ticks) of SPTM initialization`
- `0x504de` `pmap.%s: insufficient number of ASIDs (%u) supplied by SPTM`
- `0x509ae` `%s: Unexpected SPTM return code %u for non-managed PA 0x%llx`
- `0x50bfe` `%s: failed to map CPU copy-window VA 0x%llx with SPTM status %d`
- `0x5128e` `32-bit 4k commpage not currently supported for SPTM configurations`
- `0x514f0` `%s is unimplemented on SPTM-based systems`
- `0x52a42` `memsize=%u MB leaves no memory for XNU/SPTM to manage…`
- `0x52ad5` `Mismatch of ARM_LARGE_MEMORY in SPTM (%#llx)/XNU (%#llx)`
- `0x52c8c` `Development SPTM / Release XNU is not a supported configuration.`
- `0x3df5f7c` `UAT SPTM`; `0x3df60bd` `SART SPTM`

Exported symbol names in `__LINKEDIT` (`lab/tools/linkedit_count.py`): **33 `sptm*` names** in both 24B156 and
24C69 (e.g. `_sptm_cputrace_get_carveout_addr` `0x3f39414`, `_sptm_gen3dart_map`, `_sptm_gen3dart_init`). SPTM
strings are also present in the 27.0 (`24A446`) and 27.2 (`24B119`) T8101 kernels — it is not new in 27.2.1.

The same kernel also contains PPL paths, so both ecosystems are compiled in:

- `0x55c56` `UAT PPL: invalid state`; `0x91ab66` `Image4: attempted to get … without PPL context`;
  `0x63276b` `TXM.PPL.XNU.monitor`
- symbols: `_pmap_claim_reserved_ppl_page` `0x3f37b9b`, `_pmap_cs_configuration` `0x3f37be3`,
  `_pmap_in_ppl` `0x3f37c8e`

### 14.2.3 Extracted T8101 bootloader payload

`analysis/ibss.bin`, `ibec.bin`, `iboot.bin`, `llb.bin` are byte-identical (2,178,680 B, sha256 prefix
`41D45184857E03E81FB103080010BBA9` — one payload, four filenames). It is T8101-specific and contains:

- `0x19e3b8` `…platform-name.t8101…`
- `0x19e950` `…SPTM-uuid-offset.exclave-memory-map.range.flags.exclave-misc.bootargstring.lay_out_sptm_objects…`
- `0x1a0ec9` `…SPTM.TXM.CL4…`
- `0x200951` `iBootData.Trustcache.DCP.RTBuddy.SPTM.Exclave…`
- `0x19c3c2` `…Ap,ExclaveOSIntegrityCatalog…`

Caveat: this is the decoded payload form; it does not match a manifest `Digest` (48-byte digest over the IMG4
container), so treat it as supporting evidence only, not a build-pinned receipt. The BuildManifest above is the
pinned receipt.

### 14.2.4 Reading

- The premise "A14 = PPL generation, PPL→SPTM starts at A15+/M2+" is **not supported** on 24B156: Apple ships
  `sptm.t8101.release.im4p` for `d53gap`, pins `Ap,SecurePageTableMonitor` + `Ap,RestoreSecurePageTableMonitor`
  in the restore manifest, and the T8101 kernel runs SPTM init and pmap paths (`is SPTM-based systems`,
  `supplied by SPTM`). PPL-named paths remain present too.
- Whether the active runtime monitor on this phone is PPL, SPTM, or both is **not settled** by any live receipt.
  - The userspace syslog captures (`lab/logs/syslog-*.jsonl`, 2026-12-10…17) contain **0** hits for
    `SPTM`/`PPL`/`pmap_cs`/`allow_invalid`; that is expected — `syslog_relay` does not carry kernel boot text
    (known PPL strings are absent from it too), so it is not evidence of non-enforcement either way.
- The only SPTM decompilation in the corpus (`research/ios-27/natsuk1-main/reports/SPTM_27.2_TTBAT_2026-11-04.md`,
  SPTM 820.40.24 / 24B115) was measured on **iPhone14,7 / T8110 (A15)** — technique reference, not a measurement
  of this phone. Its own result: no public SPTM bypass on 27.2 from sandbox (Rocket/Gruber dead; public PE dead;
  TTBAT-skip alive but needs a paddr primitive).

---

## 14.3 The single PPL-bypass claim (#27) — no artifacts, unverifiable

`poc/ios-26-activation-research-main/ios-26-activation-research-main/README.md` line 25:

> `| 27 | [PPL `pmap_cs_allow_invalid_internal` + OOP-JIT type confusion](documentation/bounty/27-ppl-oopjit-type-confusion.md) -- arm64e PPL bypass | Confirmed |`

Status in this checkout and upstream (checked 2026-12-20):

- **Writeup absent.** `documentation/` does not exist in the checkout; the linked
  `documentation/bounty/27-ppl-oopjit-type-confusion.md` returns **404** on
  `raw.githubusercontent.com/tr4m0ryp/ios-26-activation-research/main/…`. The README claims 31 findings / 28
  writeups, but only `README.md`, `ranking_vulnb.md`, `.gitignore` and four `submission/` directories
  (`02`, `23`, `40`, `42`) are present.
- **Not in the repo's own index.** `ranking_vulnb.md` (the "all 31 findings ranked" file) contains no PPL entry;
  it lists #04/#15/#24/#01/#40/H1/H2. The repo's own ranked index and its headline disagree.
- **Different target.** Test environment (README line 45): **iPhone 15 Pro (iPhone16,1), iOS 26.3 (23D127)** —
  not 24B156 and not A14.
- **Named symbol absent from both T8101 kernels.** String/symbol scans (`bin_strfind.py`, `linkedit_count.py`)
  over 24B156 release, 24B156 research, 24A446, 24B119 and 24C69 kernels: `pmap_cs_allow_invalid_internal`,
  `pmap_cs_allow_invalid` and `allow_invalid` → **0 hits**. What exists is the pmap_cs subsystem:
  - 24B156: strings `_pmap_cs_runtime_init … _pmap_cs_runtime_get_identifier_cstr` (`0x50b333`),
    `pmap_cs_log_level` (`0x50f631`); symbol `_pmap_cs_configuration` (`0x3f37be3`).
  - 24C69: same set at `0x517773`, `0x51ba71`, `0x3f7bd33`.
  A stripped kernel not carrying a name cannot prove a function does not exist, but the claimed symbol is tied
  to no code, offset, or PoC we hold.

**Assessment: an unreviewable README row, not a lead.** `docs/12` App. I.1 line 1002 already classes the repo
`DEAD / INCOMPLETE` (#23 falsified live; #02 restatement; #40/#42 macOS-only; #04/#15/#24/#01 component-level
and stop at L4/L6). #27/#28 (`AppleBasebandPCIUserClient` physical R/W) are in the same category until their
writeups exist.

---

## 14.4 Other corpus exploits — gate and ceiling on 24B156

| Artifact | Claimed primitive | Gate on this device | Source |
|---|---|---|---|
| **hotd0g** | mobile-owned R/W under Containers/Media/Library | running signed app → no app runtime; no kernel/EL1 path | §14.1; docs/12 I.1 |
| **worse_query / bad_query / evenworse_query** | container-manager sandbox token via App Group symlink | installed app **with App Group**; `installation_proxy` `InvalidService`; repo triage marks all `needs exec` | `repo-triage.md` lines 6–8, 18–22; docs/13 §13.3 |
| **kamui-escape / filza-wq / WQToolkit** | container escape / repackaged Filza | installed app (+ App Group); no install | repo-triage.md line 10, 26; docs/13 §13.3 |
| **airlift** | AirTraffic symlink escape → write outside Media | paired Mac + `streaming_zip_conduit` + `atc` → both `InvalidService` | docs/13 §13.3–13.4 |
| **JSBench / iOS27-Research-Exploits** | CVE PoCs via on-device JS console | installed JSBench app + network; AVETemporal fixed 27.2, CVE-2026-112706 fixed 27.2, CVE-2026-112611 needs PDF-rendering app | docs/13 §13.3, §13.4 |
| **natsuk1 F1OOB** | IOSurface F1 wrap → in-context AGX GPU OOB | installed app + `IOSurfaceRoot`; range is 24B115/T8110; README: "NOT a kernel R/W primitive"; other processes/kernel/SPTM not mapped | repo-triage.md line 28; docs/13 §13.3 |
| **natsuk1 SPTM TTBAT** | SPTM `MAP_BEGIN` TTBAT-skip | **T8110/A15 only** (iPhone14,7), needs a kernel paddr primitive; no public SPTM bypass on 27.2 from sandbox | `SPTM_27.2_TTBAT_2026-11-04.md`; §14.2.4 |
| **iOS-kernel-UAF** | methodology | prose only, no code | docs/13 §13.3 |
| **#27 PPL / #28 baseband physical R/W** | arm64e PPL bypass / physical R/W | writeups missing (404), not in `ranking_vulnb.md`; iOS 26.3 / iPhone16,1 | §14.3 |
| **record11 / icloud-bypass-server / iDeviceActivator / appbug** | serial ticket / local Albert spoof / GUI wrapper / Albert check | legacy iPad2,1 path; self-conceded rejection; Apple server account path; server-side only | docs/12 I.1 lines 998–1001 |

**No artifact supplies pre-activation code execution, kernel R/W, or a page-table bypass.** Every item either
needs an installed/running app (impossible at Hello), a refused service, or is an unverifiable/dead claim.
Also closed by prior passes: Track A/A' activation-record logic and BAA parser chains, DDI mount
(`DeveloperModeIsNotEnabledError`), hello surface fixed at 13 services, pairing/trust does not widen it
(`docs/13` §13.8, §13.15, §13.16; `lab/logs/a1p-findings.md`).

---

## 14.5 The chain the operator asked for — where each link dies

```
hotd0g ──► mobile-owned file R/W (Containers / Media / Library)
              │  needs a running signed app  ──✗ no app runtime pre-activation (13-service hello surface,
              │                                     installation_proxy InvalidService)
              │  ends in file syscalls as mobile — no kernel entry, no EL1, no pmap
              ✗ cannot touch PPL / SPTM at all
                          │
                          ▼
                 PPL / SPTM bypass  ──✗ no working material in corpus (#27 writeup absent; symbol not in
                                       either T8101 kernel); only matters after kernel R/W anyway
                          │
                          ▼
   data-only kernel CVE chain (repo's chosen route; PROGRESS_REPORT §3.4–3.5) — zero PoCs, partial localization
                          │
                          ▼
   root ──► data_ark write ──► MAD verifier is still the authority (Phase 12 silent-drop; wall i/j/k)
                          │
                          ▼
                      UI skip  ──► NOT ACHIEVED
```

Layer scoreboard unchanged (`docs/12` line 1093–1094; `docs/13` §13.11): L1 open, L2 bypassable, L3 solved,
L4 Apple-rooted, L5 solved, L6 blocked. A PPL/SPTM bypass is only meaningful to an attacker who already holds a
kernel memory primitive trying to edit page tables. hotd0g never gets there; the corpus has no kernel primitive
in hand either (the CVE chain is localization-stage only), and even a successful page-table bypass does not
produce activation — the record remains Apple-rooted (`_verify_activation_record` `0x100325068` on 24B156 per
`lab/reports/PROGRESS_REPORT_20261217.md` wall **a**) and MAD is the sole state authority.

---

## 14.6 What would move this

1. **Do not spend effort on hotd0g** for PPL/SPTM or for pre-activation. It fails on layer and on reachability;
   there is no variant of the chain in which it helps.
2. **Do not treat #27/#28 as leads until their writeups exist.** Upstream 404 at check time. Even if recovered,
   they are iOS 26.3 / iPhone16,1 — porting and a trigger would be new work.
3. **Drop the "PPL primary / SPTM starts at A15" premise.** If a page-table bypass is ever pursued on this
   phone, it must be against the T8101 24B156 reality (SPTM firmware pinned, `__DATA_SPTM`, SPTM pmap paths,
   PPL paths also present) — and no entry primitive exists.
4. **Stay on the data-only kernel CVE route** (`PROGRESS_REPORT_20261217.md` §3.4–3.5; first pending action
   `kc27_loc12.py`, written but not run) — it is the one route that does not care about PPL/SPTM.
5. If a live layer receipt is wanted, it must come from the device boot path (kernel debug / boot log), not
   from IPSW strings or userspace syslog; none exists yet.

---

## 14.7 Evidence index and helpers added this pass

| Path | Establishes |
|---|---|
| `lab/pulled/BuildManifest.plist` | 27.2.1 / 24B156; all 6 d53gap/d53pap identities pin `sptm.t8101.release.im4p` (`Ap,SecurePageTableMonitor`, `Ap,RestoreSecurePageTableMonitor`) and `txm.iphoneos.release.im4p` (`Ap,TrustedExecutionMonitor`); bootloader `iBoot-15391~1971` |
| `D:\Pentesting\rea\tmp\opencode\ipsw\BuildManifest.plist` | 27.3 / 24C69; same four keys for d53gap/d53pap |
| `analysis/kernelcache_release.bin` = `lab/pulled/kernelcache.24B156.bin` | Darwin 27.2.0 xnu-13432.42.3~28 T8101; `__DATA_SPTM` at vm `0xfffffff0080e8000` size `0x4c000` foff `0x10e4000`; SPTM + PPL strings/symbols; no `allow_invalid` |
| `analysis/kernelcache_research.bin` | same build research variant; same segment/strings; no `allow_invalid` |
| `D:\…\ipsw\kernelcache.24C69.macho` | Darwin 27.3.0 xnu-13432.62.1~10 T8101; `__DATA_SPTM` at vm `0xfffffff0080fc000` size `0x4c000` foff `0x10f8000`; same pmap_cs set; no `allow_invalid` |
| `lab/pulled/kernelcache.24A446.bin`, `kernelcache.24B119.bin` | SPTM segment/strings already in 27.0 and 27.2 T8101 kernels |
| `analysis/ibss.bin` / `ibec.bin` / `iboot.bin` / `llb.bin` | one identical T8101 bootloader payload (`t8101`, `SPTM.TXM.CL4`, `lay_out_sptm_objects`, Exclave FUD paths) |
| `research/ios-27-sandbox/hotd0g-main/…/README.md`, `poc/hotd0g/Hotd0gShim.m`, `…/project.pbxproj` | hotd0g mechanism, XPC caller requirement, plain-app target (no entitlements) |
| `analysis/dsc_hotd0g_hits2.txt`, `docs/12-ios27-chain-plan.md` App. I.1/I.3 | selectors exist in 24B156 DSC; NOT REACHABLE pre-activation |
| `docs/13-ios27-corpus-triage.md` §13.1–13.4 | 13-service hello surface; `installation_proxy` etc. `InvalidService`; corpus gate table |
| `poc/ios-26-activation-research-main/…/README.md:25,45`; `ranking_vulnb.md` | #27 claim; missing writeup (404); different test device; not in ranking |
| `repo-triage.md`, `analysis/maps/sandbox_map.md` | per-repo `needs exec` gates; hotd0g static instruction-level check |
| `analysis/FINDINGS.md:402-403`; `lab/reports/PROGRESS_REPORT_20261217.md` | `data_ark.plist` path; Phase 12 silent-drop; walls; CVE chain status |

Helpers written/updated this pass: `lab/tools/kver.py`, `bm_sptm.py`, `bm_detail.py`, `logscan_re.py`,
`ctxgrep.py`, `linkedit_count.py`, `linkedit_symscan.py`, `macho_sections.py`, `kernel_symscan.py`,
`bin_strfind.py`.
