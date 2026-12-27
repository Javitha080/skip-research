# Chain γ step 1 — offline Terminus profile for iPhone13,2 / 27.2.1 (24B156)

Date: 2026-12-26
Scope: offline derivation only (no device, no signing, no macOS build). Target: `iPhone13,2` (iPhone 12, A14/T8101, HWX subtype 4) on iOS 27.2.1 `24B156`.

## Verdict

- **Derived:** a complete `kProfiles[]` row was generated from the raw 24B156 fileset kernelcache by `OffsetFinder2-main\OffsetFinder2-main\terminus_profile.py` (exit 0). It is wrapped as `artifacts\gamma-profile-20261226\iPhone13,2 27.2.1 24B156.h` (same header wrapper as `run.sh`).
- **Status:** statically derived, **not hardware-validated**. A14/subtype 4 has no validated carrier in OffsetFinder2 (see caveats); `read_s4_template` and `zero_s4_template` are generated compiles, and write/exact keep subtype-7 templates retargeted to subtype 4. `capabilities = 0xfef` is the generator's static default for that plan.
- **Cross-check:** the public lara cloud profile for `iphone13,2-24b156` confirms kernel SHA-256/UUID and **34 of 36** comparable fields match the OffsetFinder2 row exactly. The two differences are `readSinkLowPlane`/`readSinkHighPlane` (OffsetFinder2 **235/236** from this 24B156 kext vs lara **237/238**); evidence below supports keeping 235/236.
- No existing workspace files were modified and nothing was committed. Only new files under `artifacts\gamma-profile-20261226\` and this note were created.

## Derived row (verbatim, `row.stdout`)

```c
    {
        .identifier = "iphone13,2-24B156",
        .machine = "iPhone13,2",
        .build = "24B156",
        .capabilities = KRWCapabilityBootKCRead | KRWCapabilityBootKCWrite |
            KRWCapabilityUnalignedBufferIO | KRWCapabilityExactRelayRestore |
            KRWCapabilityArbitraryMappedRead | KRWCapabilityArbitraryMappedWrite |
            KRWCapabilityCrossQwordIO | KRWCapabilityCrossPageIO |
            KRWCapabilityNeighborPreserving | KRWCapabilityNoTargetZero |
            KRWCapabilityPersistentLifecycle,
        .staticKernelBase = 0xfffffff00700c000ULL,
        .imageSize = 0x3ef8000ULL,
        .traceRingBase = 0xfffffff00aec1280ULL,
        .traceRingCounter = 0xfffffff00aed9280ULL,
        .scratchBase = 0xfffffff00aed6280ULL,
        .scratchSize = 0x3000ULL,
        .textExecBase = 0xfffffff00a194000ULL,
        .textExecProbeSize = 0x100000ULL,
        .hostVMInfo64ControlBase = 0xfffffff00acec0f0ULL,
        .hostVMInfo64DataBase = 0xfffffff00ad7a650ULL,
        .hostVMInfo64Size = 0x1a0,
        .bulkReadControlBase = 0xfffffff00acec1e0ULL,
        .bulkReadDataBase = 0xfffffff00ad7a8ecULL,
        .bulkReadFlavor = 3,
        .bulkReadCount = 4,
        .bulkReadAckControlBase = 0xfffffff00acec118ULL,
        .bulkReadAckDataBase = 0xfffffff00ad7a7f0ULL,
        .bulkReadAckFlavor = 5,
        .bulkReadAckCount = 12,
        .readPostObjectLinkOffset = 0x0,
        .readSinkLowPlane = 235,
        .readSinkHighPlane = 236,
        .hwxCPUSubtype = 4,
        .readTemplate = "read_s4_template",
        .readTemplateSize = 65536,
        .readTemplateSHA256 = "33c2fa3e3ec07e7edb7c69f44db9980f0ce341d915b0d82d60f5d037522973a0",
        .writeTemplate = "write_max_template",
        .writeTemplateSize = 81920,
        .writeTemplateSHA256 = "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280",
        .writeLowPlane = 91,
        .writeHighPlane = 92,
        .exactBindVectorOffset = 0x160,
        .exactWriteTemplate = "write_exact6_template",
        .exactWriteTemplateSize = 81920,
        .exactWriteTemplateSHA256 = "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636",
        .zeroTemplate = "zero_s4_template",
        .zeroTemplateSize = 65536,
        .zeroTemplateSHA256 = "6c23e162d4ac06c92fb962f164aa2db35feaef1a6814e0fc3d024ea2a00fdb0a",
        .zeroMapCount = 1,
    },
```

Derivation notes (`row.stderr`):

- `host_stats`: `umull` signature `0xfffffff00a1dfbb8`; host_statistics cache table confirms bulk/ack slots (`+0x0/+0x28/+0xf0`).
- ANE kext: `com.apple.driver.AppleH11ANEInterface`; helper `0xfffffff00895c344`, immediate caller `0xfffffff00895aec0` (frame `0x2b0`), consumer `0xfffffff008943d04`.
- `hwxCPUSubtype 4` inferred from `iPhone13,2` (A14).
- `readSink (235, 236)` from ANE kext (result `x27` -> consumer slot `0x1f8`); `writeSink (91, 92)` from ANE kext (`x25` -> caller slot `0x268`); `readPostObjectLinkOffset 0x0` from ANE kext (context link offset `0x2748`).
- `capabilities 0xfef` derived from template plan (NoTargetZero, direct exact write); statically inferred, **hardware untested for subtype 4**.
- `scratchBase 0xfffffff00aed6280` (ring-tail; no static references).
- Templates: read `read_s4_template.hwx` (65536 B, subtype 4), write `write_max_template.hwx` (81920 B, subtype 7), exact `write_exact6_template.hwx` (81920 B, subtype 7), zero `zero_s4_template.hwx` (65536 B, subtype 4); `zeroMapCount 1`.
- Compiler arch `h13`, clone MLIR token `h13g`; if the direct loader gives error 59 / `bad program image`, the target needs the compiler-clone transport with `h13`/`h13g`.
- Subtype 4: no validated carrier; `read_s4`/`zero_s4` are generated compiles, write/exact stay subtype-7 templates retargeted to 4 (hardware untested; complete row for that route if the device admits it and the proof passes).

## Inputs / provenance

Local firmware artifacts (all existing workspace files, read-only use):

| File | Size | SHA-256 |
|---|---:|---|
| `lab\pulled\kernelcache.24B156.bin` (= `analysis\kernelcache_release.bin`) | 66,813,952 | `2f50ac8d8c1f846e0e856c6034a397ecf8b337921d25e956c90026de2ed0e591` |
| `lab\pulled\kernelcache.release.iphone13` (= `analysis\kernelcache_dec.bin`) | 21,122,469 | `50b648349a4125650e4436834eae1b447960a075233d9f685d3504af2bce8297` |
| `lab\pulled\kernelcache.24B156.research.bin` (= `analysis\kernelcache_research.bin`) | 66,813,952 | `d151aae59b7177e71ece3d014d365533254bc6802c9b53bedd4b49cfdfd52777` |

Kernelcache identity:

- Raw file is a 64-bit Mach-O fileset (`0xfeedfacf`), 250 fileset images.
- `com.apple.kernel` vmaddr `0xfffffff00700c000`; `__TEXT_EXEC` `0xfffffff00a194000`; `__TEXT` foff `0x8000`; LC_UUID `F875A564-5A52-3AB8-920D-B388DD870CAF`.
- Version string: `Darwin Kernel Version 27.2.0: Tue Oct 13 21:44:36 PDT 2026; root:xnu-13432.42.3~28/RELEASE_ARM64_T8101` (T8101 = A14).
- ANE kext in fileset: only `com.apple.driver.AppleH11ANEInterface`.
- `com.apple.iokit.IOMobileGraphicsFamily` `__DATA` vmaddr `0xfffffff00aebc858`, size `0x1ca48`.
- Shared-cache attribution: `lab\pulled\BuildManifest.plist` has `ProductVersion 27.2.1`, `ProductBuildVersion 24B156`, `SupportedProductTypes ['iPhone13,2', 'iPhone13,3']`, and both device identities map to `KernelCache` path `kernelcache.release.iphone13`. The extraction folder `lab\pulled\ipsw-24B156\24B156__iPhone13,2_3\` exists (empty).

Public IPSW lookup (queried 2026-12-26 via `https://api.ipsw.me/v4/device/iPhone13,2?type=ipsw`, saved to `ipswme-iphone13,2-24B156.json`):

- Device: iPhone 12, `iPhone13,2`, board `d53gap` (D53gAP), platform `t8101`, cpid 33025, bdid 12.
- 27.2.1 / `24B156`: `https://updates.cdn-apple.com/2026FallFCS/b7f407dc-c729-4c40-8d78-f9d3b4114bc8/iPhone13,2,iPhone13,3_27.2.1_24B156_Restore.ipsw`
- Size 11,505,867,154 bytes; SHA-256 `11490c24e2d0b65d1cc8e4ea0180bae3e1b815200817b47e311c4a67bf3b9c3d`; released `2026-11-09T18:27:47Z`; `signed: false` (as reported by ipsw.me at query time).
- The 11.5 GB IPSW was **not** downloaded; the local raw fileset kernelcache is byte-identical in role and was used directly.

Tooling: Python 3.14.7, capstone 5.0.7, lzfse installed. `ipsw` CLI is **not** installed; `run.sh` (bash) was not run directly (its output header wrapper was reproduced around the `terminus_profile.py` stdout).

## Commands run (key ones)

```powershell
python -u OffsetFinder2-main\OffsetFinder2-main\terminus_profile.py `
  --kernelcache lab\pulled\kernelcache.24B156.bin `
  --machine iPhone13,2 --build 24B156 `
  --templates OffsetFinder2-main\OffsetFinder2-main\terminus\resources `
  > artifacts\gamma-profile-20261226\row.stdout 2> artifacts\gamma-profile-20261226\row.stderr

python -u OffsetFinder2-main\OffsetFinder2-main\ane_kext.py lab\pulled\kernelcache.24B156.bin `
  > artifacts\gamma-profile-20261226\ane_kext.txt

python -u Terminus-main\Terminus-main\tools\target_profile.py lab\pulled\kernelcache.24B156.bin `
  --machine iPhone13,2 --build 24B156 `
  --templates OffsetFinder2-main\OffsetFinder2-main\terminus\resources `
  > artifacts\gamma-profile-20261226\terminus-target_profile.json

python -u OffsetFinder2-main\OffsetFinder2-main\ane_offset_finder.py `
  OffsetFinder2-main\OffsetFinder2-main\terminus\resources\read_s4_template.hwx --soc 4
python -u OffsetFinder2-main\OffsetFinder2-main\ane_offset_finder.py `
  OffsetFinder2-main\OffsetFinder2-main\terminus\resources\zero_s4_template.hwx --soc 4

python -u artifacts\gamma-profile-20261226\compare_all.py > artifacts\gamma-profile-20261226\compare.txt
```

Cross-checks:

- `Terminus-main\tools\target_profile.py` independently produces identical static addresses/sizes (`staticKernelBase`, `imageSize`, `textExecBase`/probe size, `traceRingBase`/`Counter`, `hostVMInfo64ControlBase`/`DataBase`/`Size`), same ANE interface, `host_stats` signature `0xfffffff00a1dfbb8` (`umull`), kernel SHA-256, and `status: candidate`, `templates_validated: false`. Its template list carries generic names/hashes (read `read_template`, zero `zero_template`) because it does not select subtype-4 carriers; the OffsetFinder2 row uses the subtype-4 `read_s4_template`/`zero_s4_template`.
- `ane_kext.py` standalone output matches the generator notes (`helper 0xfffffff00895c344`, `imm_caller 0xfffffff00895aec0`, `consumer 0xfffffff008943d04`, frame `0x2b0`, `readSink (235, 236)` via `x27` slot `0x1f8`, `writeSink (91, 92)` via `x25` slot `0x268`, `post_link_offset 0x2748`, `readPostObjectLinkOffset 0x0`).
- `ane_offset_finder.py` confirms `read_s4_template.hwx` is HWX cpusubtype 4 (`H13`), 27 maps, common pair at planes 237/238 (patched to the profile planes at runtime by `PatchGenericReadCarrier`), and `zero_s4_template.hwx` is cpusubtype 4, 12 maps, single majority pair at planes 105/106.

## lara cross-check (`iphone13,2-24b156`)

Local lara repo has only `lara-f2-main\lara-f2-main\lara\offsets_profiles\iphone17,5-*.json`; no local `iphone13,2` profile exists. Public cloud profile fetched (read-only GET, raw bytes saved):

- `https://lara-f2.pages.dev/v1/profile/iPhone13,2/24B156.json` -> `artifacts\gamma-profile-20261226\lara-iphone13,2-24b156.raw.json`
- 16,075 bytes, SHA-256 `068bd1da9c1fa35d5b58df9b1cb3b624a76be64ec0bec3664cbf3ca80d80da40` (Edge `ETag`/`X-Profile-SHA256`); `generated_at 2026-12-26T16:50:39Z`, `generated_from data/offsets.db`; completeness 68/68, 189 offsets; kernel SHA-256 `2f50ac8d...e591` and kernel UUID `F875A564-5A52-3AB8-920D-B388DD870CAF` match the local kernelcache exactly.
- Earlier snapshot fetched ~16:50Z (`generated_at 16:42:15Z`) differed only by not yet having `profile.ane_template.read.out_offset`; the audit's reported lara digest prefix `a13c31f0…` was not matched by either snapshot (current edge digest is `068bd1da…`).
- Field comparison (`compare_all.py` -> `compare.txt`): **34/36 match**, including all static addresses/sizes, hostVMInfo64*, bulkRead*, `readPostObjectLinkOffset 0`, write planes 91/92, `hwxCPUSubtype 4`, `capabilities 0xfef`, `exactBindVectorOffset 0x160`, and all four template names/sizes/SHA-256s.
- **2 differences:** OffsetFinder2 `readSinkLowPlane/HighPlane = 235/236` vs lara `237/238`.
  - OffsetFinder2 derives 235/236 from the exact 24B156 `AppleH11ANEInterface` kext (result `x27` -> consumer slot `0x1f8`).
  - OffsetFinder2 README notes the 24B156 kexts give 235/236 + 91/92 + postLink 0, while 24A446/24A94425 kexts give 237/238 + 93/94 + postLink `0x2710`.
  - Terminus `sources/krw/krw.m` (lines 3443–3446) states the same: "24B156 uses the enclosing frame's saved x27 (planes 235/236), while 24A94425 writes its result object through saved x26 (planes 237/238)".
  - The shipped Terminus `iphone12,1-24B156` row (same build, A13) uses readSink 235/236 (and its native `read_h12_template` has 235/236 baked in). lara's `iphone12,1-24b156.raw.json` (SHA-256 `e812abcc...cd78e`, also `generated_at 16:50:39Z`) still reports 237/238, which would be rejected by `KRWHWXResolveNativeReadLayout` for that row; this indicates lara's 237/238 is a generator-level constant rather than a per-build kext derivation. Therefore the row keeps **235/236**.
  - Note lara uses a different schema (lara offsets + `extra_db_offsets`); the 36 fields above are the overlapping subset, while the 68 lara offsets/carrier fields were not compared one-by-one.

## Output paths (all new, under `artifacts\gamma-profile-20261226\`)

- `iPhone13,2 27.2.1 24B156.h` — 2,638 bytes, SHA-256 `0a1c5ace218a7d25022efdcb02c3dc84945ccd68be4af5f7d57b4715cdd743c8`; wrapper (matching `run.sh`) + row, uniform CRLF. This is the file to paste into `kProfiles[]` in `sources/krw/target_profile.m`.
- `row.stdout` (2,428 B, SHA-256 `8794095f8891de9558d793d6cfb86cd5b3d85c19e2b4223671466b3e0849de39`) / `row.stderr` (1,883 B, SHA-256 `697f9e20b268f7fc391bbb792e0adaef608c85a4e81537e198d91c46d5883697`).
- `ane_kext.txt`, `terminus-target_profile.json`, `kc_probe.py`.
- `lara-iphone13,2-24b156.raw.json`, `lara-iphone12,1-24b156.raw.json`, `lara-headers.txt`, `compare_all.py`, `compare.txt`, `ipswme-iphone13,2-24B156.json`.

## Caveats / blockers

1. **A14 / HWX subtype 4 carriers are not runtime-validated.** OffsetFinder2 README: subtypes 4/5/6/9/10 (A14/A15/A16/A18/A19) have no validated carrier; `read_s4_template.hwx` and `zero_s4_template.hwx` are generated compiles (`read_seed_h13.mil` padded 28-map variant), and write/exact are subtype-7 templates retargeted to 4. The generated row compiles and is complete for that route, but carrier admission and the on-device proof must be run on hardware first. `capabilities 0xfef` (NoTargetZero / direct exact write) is statically inferred, not measured.
2. **No macOS/Xcode:** Terminus app cannot be built here, and the device proof cannot be run. Signing the app requires an Apple ID (operator decision; no sign-in attempted).
3. **Compiler-clone fallback:** if the direct loader returns error 59 / `bad program image`, the target needs the compiler-clone transport with arch `h13` and MLIR token `h13g` (generator notes; not tied to a subtype).
4. **Not derivable from kernelcache:** `exactBindVectorOffset = 0x160` is the convention used by every shipped row (not derivable from the kernelcache); `scratchBase` chosen as ring-tail `0xfffffff00aed6280` (0x3000 B, no static references); H12-native path does not apply because `readTemplate != read_h12_template` (generic read path patches template planes to profile planes).
5. **Device attribution** relies on `BuildManifest.plist` (27.2.1/24B156, `SupportedProductTypes` iPhone13,2/iPhone13,3, `kernelcache.release.iphone13`), the `24B156__iPhone13,2_3` extraction folder, T8101/A14 kernel version string, and `--machine iPhone13,2`; no product-type string is embedded in the kernelcache itself.
6. **IPSW not downloaded** (11.5 GB, `signed: false` at query time); local raw fileset was used. `ipsw` CLI and bash `run.sh` were not available; `terminus_profile.py` was invoked directly with the same arguments `run.sh` would use after extraction.
7. **Crux of chain γ remains unresolved upstream:** this row is only the KRW-layer target profile; SPTM has no public A14+ bypass (audit). A14 hardware validation of carrier admission/proof is the gate.

## Confidence

- Static kernel/profile addresses, sizes, template hashes, UUID/SHA binding: **high** (agree across OffsetFinder2, Terminus `target_profile.py`, and lara's 34-field match; kernel SHA/UUID match).
- `readSink`/`writeSink` planes and `readPostObjectLinkOffset`: **high** for kext derivation (matches generator notes, standalone `ane_kext.py`, README, and Terminus `krw.m` 24B156 comment); lara's divergent 237/238 is assessed as a lara constant.
- Runtime/hardware correctness on A14 subtype 4: **unverified / low** until carrier admission and on-device proof are run.
