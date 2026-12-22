# DarkSword / Dancho Danchev iOS package — assessment

Source: `Dancho_Danchev_IOS_Exploit_DarkSword_iPhone_Injected/` (16 files) +
`iOS-Threat-Intelligence.pdf` (Dancho Danchev, static analysis, 19 Dec 2026).
All 14 JS/HTML attachment sizes match the PDF's SHA-256 evidence register
byte-for-byte (m.js 12,573 … dispatcher 1,568) — the package is
self-consistent with the report.

## What it is

A browser-delivered iOS chain whose evident objective is **Keychain and
cryptocurrency-wallet theft**, not (primarily) kernel research. The PDF's
own verdict: high confidence coordinated package, high confidence
wallet-first collection, moderate confidence financial theft, unverified
exploitation/transfer. Our reading of the source agrees.

## Chain (file map: iPhone_NN → real name)

```
landing page → /assets/js/m.js                       [01] m.js 12,573
  ├─ a8c3f01e6b47d295.js   fingerprinting            [02] 9,695
  │    XOR-decodes /hx + POST; device ID, browser,
  │    version, model, build, hostname, campaign,
  │    URL/referrer → POST /hx; hq_devid 1-yr cookie;
  │    C2 fallback lubodomdlya[.]com (was igszb[.]icu)
  └─ group.html            orchestrator              [03] 21,273
       ├─ chain_plan.js (JSON gates: prior visit,
       │   crash, completion; /log.html decisions)
       ├─ POST /rr registration (deny → 404.html;
       │   async, does NOT reliably gate download)
       ├─ version prefetch matrix:
       │   iOS 18.7 → 18x7/{sbx0_main_18.7.js,
       │     sbx1_main_22h20.js, pe_worker_22h20.js}  ← NOT supplied
       │   iOS 26+  → 06-09 set (but m.js exits ≥26!)
       └─ 53e601d69f0a5275.js  version dispatcher    [16] 1,568
            ├─ iOS 18+ → b8def7dab9dd9ad8.js          ← NOT supplied
            └─ iOS 13-17 → 49554fde7424c31c.js        ← NOT supplied

iOS 26 worker family (placeholders / incomplete):
  [06] 05a1481817e68ee4.js  RCE worker: UAF trigger + JOP chain,
       CVE-2026-31001 StructureID FTL regression (main thread via
       rce_module_26.js), type-confusion primitives, dyld slide
       detect, 10 s PAC epoch; STAGE_SBX0/1 = 24e456…/8eaac7…
  [07] 24e456ddbae20123.js  sbx0: WebContent → GPU IPC (mach_msg
       shared-buffer gpuRead64/Write64/fcall); hardcoded 26.0-beta
       offset fallback, TODO-IPSW slide=0, BLOCKER-3 fcall bridge
  [08] 8eaac7f2840810b0.js  sbx1: GPU → kernel via IOSurface spray
       (256) + property type-confusion leak, kernelRead64/Write64,
       MH_MAGIC_64 self-test → eval kernel_priv_26.js (allproc
       ucred root + amfi_allow_any) → spawn pe_worker
  [09] e0e65d55905b9342.js  pe_worker 408 KB: rebuilds 5 staged
       modules from in-memory C strings (loader, c2_agent,
       keychain_copier, migfilter, free_thread — NO network from
       worker), libc sym resolve, injects keychain copier into
       configd + agent into SpringBoard, wallet inventory
       (MetaMask/Phantom/Coinbase/Exodus, mnemonic/privatekey/
       keystore), JSON dump → /tmp/keychain_c2_dump.json + markers,
       C2 base lubodomdlya[.]com, build 20260914-aks40

iOS 18 worker families (complete-looking, per-build offsets):
  [10] 63917d95bd1c7f18.js  browser worker old-dyld-v1 (STG2WKR
       context/thread/butterfly selection)
  [11] 1973d8bb8d9c2b66.js  first sandbox stage for 10 (sbx0 GPU
       IPC; per-device tables e.g. iPhone11,2_4_6_22F76; AGXA13
       FamilyBuffer+0xa0 write-primitive A/B note)
  [13] 8150b44e89f06890.js  browser worker, 18.4–18.5 preload set
  [15] e1105852cab6ef49.js  alternate 18.x browser worker
  [14] 717d3ef037488de5.js  first sandbox stage shared by 13/15
  [12] e698499e769d1643.js  sbx1 + payload coordinator: requests 09
       (line 6792), maps the 5 modules (6818), {{LPE_64BITE}}
       template, shared-cache slide via sysctl(294)
```

Cross-checks hold: every JS name appears in group.html; 10→11,
13/15→14, 11/14→12, 12→09→5 modules — source references, not an
execution trace.

## Key judgments (source + report agree)

1. **Missing bodies = unproven chain.** Both dispatchers, all 5 module
   bodies, and the 18x7/ set were never supplied. The PDF's "further
   exploit stages not yet recovered" is exactly right; the diagram
   (iPhone_04.png) says the same.
2. **iOS 26 path is unfinished AND unreachable.** m.js gates
   `_mmaj >= 26 → return`, so the 06–09 set never dispatches through
   this entry; 06–08 carry placeholder offsets (slide=0 TODO-IPSW,
   BLOCKER-3) and the report calls iOS 26 exploitation unproven.
3. **On our target (iPhone13,2 / iOS 27.2.1 / 24B156) it is dead on
   arrival**: 27 ≥ 26 → m.js returns before any injection. Nothing in
   this package runs against the phone as delivered.
4. **Different bug class from our AT7**: CVE-2026-31001 is a JSC
   StructureID **FTL/JIT** regression — incompatible with our C1
   JIT-less constraint and irrelevant to the WebCore paint-walk UAF
   (CVE-2026-145377) we're driving. No reusable primitive for AT7.
5. **Objectives differ**: this is consumer credential theft (keychain
   copier in configd, wallet inventory, JSON dump, C2 agent). Our work
   is spec-gated portal/WebKit validation. No overlap in target,
   method, or artifact.

## What IS worth borrowing (technique only)

- **Crash-recovery re-arm**: `_x_crash` / 0.5–7 s Safari reload
  allowance — mirrors our one-sheet-per-boot discipline; their
  `__hq_done` completion marker (stale completion → fake ok) is a
  pattern to avoid in our oracle (we never cache verdicts).
- **Cache-bust forwarding** (`?v=` through every hop, bare 3600 s
  cacheable names) — we hit the same class of problem with
  MemoryCache residency in run 5/6.
- **Worker module staging as C strings** (no network inside the
  worker) — clean separation if we ever need a worker-side spray.
- **`x-safari-` breakout** from the embedded frame — irrelevant for us:
  the captive CNA WebSheet already gives us the WebKit context we need.

## IOCs (from the report, for the workspace)

Domains: `lubodomdlya[.]com` (tracker fallback + pe_worker base),
`igszb[.]icu` (historical comment), `blackon[.]rest` (build comments).
Browser markers: `hq_devid`, `__hq_panel`, `__hq_sf`, `__hq_done`,
`_x_nav`, `_x_crash`, `_x_prog`, `_x_rt`, `_x_done`, `_x_done_ttl`,
`__pe_retry`. Device paths: `/tmp/keychain-2.db`,
`/tmp/keychain_c2_dump.{json,json.tmp,done,wallet}`,
`/tmp/pe_wallet_hit_bundles.json`, `/tmp/pe_worker_trace.log`,
`/tmp/p7_debug.log`, `/tmp/p7_l3done.txt`. HTTP: `POST /hx`,
`POST /rr`, `/log.html?id=worker|gs`.
iPhone_05.txt = AV label `IOS/Exploit.DarkSword` + 3 MD5s (scanner
output, not part of the chain).

## Bottom line

A competent, well-structured **infostealer delivery kit** with two
generations of sandbox→kernel scaffolding (18.x looks maintained, 26.x
is scaffold with placeholders), currently missing the parts that would
make it work. For our AT7 campaign it contributes no primitive and can't
even reach the iOS 27 target; its value to us is limited to the
operational patterns noted above.
