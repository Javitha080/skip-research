# Repo triage — iOS 27.2.1 (24B156), pre-activation "Hello" (WebKit captive-portal WebSheet) track

| repo | one-line what | iOS range (quoted) | minimum foothold | bugs (stage1/stage2) |
|---|---|---|---|---|
| hotd0g | Chains a `siriactionsd` XPC bookmark-resolve flaw with a `PhotosFileProvider` path traversal to read/write all mobile-owned container/media/library paths | "Hotd0g is a sandbox escape for iOS 15.0 to 27.3 (RC)." | `needs exec` | stage1 (siriactionsd `resolveBookmarkData` missing access check); stage1 (PhotosFileProvider traversal out of its own tree) |
| bad_query | `containermanagerd` confused deputy via `partDomain` `..` traversal, plus `fsgetpath` inode brute-force path enumeration | "A sandbox escape for iOS 26.0 - 26.6.1 / 27.0b4." | `needs exec` | stage1 (MCM partDomain traversal → sandbox token); stage1 (`fsgetpath` inode path leak) |
| worse_query | Successor to bad_query: swaps own App Group `Library/Caches` for a symlink so `containermanagerd` mints a read/write token for an arbitrary container | "A sandbox escape for iOS 26.0 - 26.7.2 / 27.2." | `needs exec` | stage1 (class-7 part-dir symlink confused deputy); stage1 (`pathleak`/`fsgetpath` inode enumeration) |
| evenworse_query | Standalone class-7 `ContainerManager` escape: symlink in own app group + empty-partDomain query mints a `sandbox_extension` for another container/SystemGroup | no version range stated | `needs exec` | stage1 (class-7 part-path confused deputy in `containermanagerd`) |
| WQGuard | Defensive, read-only iOS sideload auditor: Mach-O/CSBlob static scanner, installed-app audit, 13-CVE firmware radar, proxy Brotli shields | "面向 iOS 26.2+ / iOS 27.x" (badge: "iOS 16.0+ (iOS 26.2+ / 27.x)") | `n/a (defensive tool)` | none exploited (detects/catalogs other repos' stage1 primitives and stage2 tampering) |
| kamui-escape | Container-level sandbox escape plus a MobileGestalt editor, PosterBoard wallpaper tools and a full MCM container browser app | "Compatibility work targets **iOS 26.x and iOS 27.0.1–27.2**." | `needs exec` | stage1 (class-7 part-directory symlink escape; legacy class-13/class-12 fallbacks); stage2 (MobileGestalt cache edit, PosterBoard descriptor writes) |
| F1OOB-PoC | `IOSurface.kext` compressed-plane 32-bit size-check wrap → AGX/Metal cross-object GPU OOB write inside the app's own GPU context | "PoC harness + confirmed primitive on iOS 27.2 / 24B115 (iPhone14,7, T8110)" | `needs exec` | stage2 (kernel IOSurface integer wrap → in-context GPU OOB write primitive) |
| airlift | Drives the Mac→iPhone AirTraffic/Books sync path so `ATAirlock` moves a canary file outside `/var/mobile/Media` (e.g. to `/var/tmp`), read back over AFC | "An AirTraffic sandbox escape for iOS 27.0." / "AirLift accepts iOS 27.0 build `24A437`" | `needs paired Mac` | stage1 (`-[ATAirlock processCompletedAsset:]` string-prefix check ignores symlinks / `..` source → file write outside Media sandbox) |

## Per-repo triage

**hotd0g.** A two-bug sandbox escape: `siriactionsd` vends `com.apple.siri.VoiceShortcuts.xpc` and its `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]` resolves caller-supplied bookmark data "without utiliz[ing] the check that is used for all the other ones, the VCAccessSpecifier, whose allowFileBookmarksAccess property decides whether the calling app is allowed to resolve file bookmarks at all"; the returned `FPSandboxingURLWrapper` is then fed a forged FileProvider identifier whose provider is swapped to `PhotosFileProvider`, which "is vulnerable to a path traversal out of its own tree into `/private/var/mobile/Containers` and `/private/var/mobile/Media`", yielding read/write of those roots plus `/private/var/mobile/Library` (via `LocalStorage` + `fsgetpath`). Its own range statement: **"Hotd0g is a sandbox escape for iOS 15.0 to 27.3 (RC)"** (README; source header repeats "iOS 15.0 - 27.3 (RC)"). Minimum foothold is `needs exec`: the shipped PoC is a sandboxed iOS app whose shim opens an `NSXPCConnection` to mach service `com.apple.siri.VoiceShortcuts.xpc` (`Hotd0gShim.m`: `NSClassFromString(@"NSXPCConnection")` … `withObject:@"com.apple.siri.VoiceShortcuts.xpc"`), i.e. it must be running code in an app process — nothing in the repo targets WebContent/WebKit. Bugs: stage1 (siriactionsd missing `allowFileBookmarksAccess` gate → arbitrary-path sandbox extension) and stage1 (PhotosFileProvider/LocalStorage traversal → read/write of other apps' containers); the post-escape activity is plain file I/O, no persistence/MobileGestalt/kernel work.

**bad_query.** A proof-of-concept iOS app that `dlopen`s `/usr/lib/system/libsystem_containermanager.dylib` and issues an MCM query — either class 13 against `systemgroup.com.apple.mobilegestaltcache` or class 7 against an App Group — with `container_query_operation_set_part_domain` set to `"../../../../../../../..%s"` ("Oldest trick in the book. Basic path traversal."), then consumes the returned sandbox token; a helper `bad_query_list()` brute-forces APFS inodes with `fsgetpath()` to enumerate container UUIDs ("This still works on 27.0b5"). Its own range statement: **"A sandbox escape for iOS 26.0 - 26.6.1 / 27.0b4."** (README, with a footnote "This might also work on iOS 18 but I haven't tested literally at all so ymmv"). Minimum foothold is `needs exec`: it is a full Xcode SwiftUI app (`ContentView.swift` calls `bad_query(&pathC, ...)`) executing userspace code — not reachable from a WebContent sandbox as published. Bugs: stage1 (containermanagerd `partDomain` traversal confused deputy → sandbox token) and stage1 (`fsgetpath` inode brute-force path disclosure as reconnaissance).

**worse_query.** Direct successor to bad_query: the app obtains its own App Group container URL, deletes `<group>/Library/Caches`, replaces it with a symlink to the target path, then performs a class-7 query (`query_set_class(query, 7)`, part 3, flags `0x0000008000000000` or `0x0000000800000000` on iOS 26) so `containermanagerd` builds `<group>/Library/Caches`, follows the symlink and issues a read/write sandbox extension which the app consumes; it also ships `pathleak.m` ("brute-forcing inodes and doing fsgetpath" — a rewrite of `bad_query_list`). Its own range statement: **"A sandbox escape for iOS 26.0 - 26.7.2 / 27.2."** (README); the source header says "A sandbox escape PoC for iOS 26 and 27, again." Minimum foothold is `needs exec`, and specifically an app with an App Group — README: **"To use worse_query, you'll have to set up an App Group container for your app."** and source: "An App Group identifier you control is required for this". Note: this repo states 27.2, not 27.2.1; the only text in this set that puts worse_query on 27.2.1 is WQGuard's table (quoted in the Q1 section), which is a third-party defensive claim, not this repo's. Bugs: stage1 (class-7 part-directory symlink confused deputy → cross-container R/W token) and stage1 (`fsgetpath`/`pathleak` inode enumeration).

**evenworse_query.** A standalone Swift PoC of the class-7 `ContainerManager` escape: it resolves MCM/XPC symbols with `dlopen`/`dlsym`, reads its own `com.apple.security.application-groups` via `SecTaskCopyValueForEntitlement`, moves `<own group>/Library/Caches` aside, installs a symlink to the target (default: the MobileGestalt cache SystemGroup path), then runs **one** class-7 query (own group id, part 3, flags `0x8100000000`, deliberately **no** `container_query_operation_set_part_domain`) and consumes the minted token, proving directory listing, file read and a write probe. README: **"Proof of concept for a class-7 `ContainerManager` sandbox escape on iOS."** — no version range stated anywhere in the repo (the CLAUDE.md "iPhoneOS SDK 27.2" is a build toolchain fact, not an affected range). Minimum foothold is `needs exec`: README — "A sandboxed app can use a symlink inside its own app group to query another app's container or a `SystemGroup` and obtain a `sandbox_extension` token" — and `build.sh` produces an unsigned arm64 iOS Mach-O executable that must be installed and run. Bugs: stage1 (containermanagerd class-7 part-path confused deputy → sandbox token for an arbitrary MCM container).

**WQGuard.** A defensive, zero-dependency, "100% physically read-only" audit system in three parts: an iOS app that audits installed apps and `.ipa`/`.tipa` packages (Mach-O parser, dual-slot CSBlob XML+DER entitlement union, inline `svc #0x80` detection, container symlink forensics), a macOS `wqguard-cli`, and proxy-client shield rules that mitigate `CVE-2026-111497` (`HTTP2Shell`) brotli heap overflow. Its own range statement: **"面向 iOS 26.2+ / iOS 27.x 的零依赖、100% 物理只读沙盒逃逸检测引擎…"** and the badge "iOS 16.0+ (iOS 26.2+ / 27.x)". Minimum foothold: `n/a (defensive tool)` — it exploits nothing ("零主动漏洞利用（Zero-Exploit）：绝不调用 `worse_query` 或 `fsgetpath` 去暴力枚举其他容器"). Bugs: none of its own; it catalogs others' — e.g. its table row "**0day:worse_query** | `containermanagerd` 沙盒逃逸 | … 受影响固件范围 iOS 26.0–26.7.3 及 27.0–27.2.1 | 修复 27.3+ (27.3 beta 2+)；26.x 仍暴露" and "CVE-2026-113897 | WebKit GPU & WebContent 沙盒逃逸 | iOS < 27.2 / 26 < 26.7.2 | 修复 27.2 / 26.7.2". These are WQGuard's claims, quoted as data only.

**kamui-escape.** A container-level sandbox escape plus a full toolbox app (internal target `BQTool`): the primary primitive replaces `<own app group>/Library/Caches` with a symlink and issues a class-7/part-3/empty-`partDomain`/flags `0x8100000000` query, so `containermanagerd` "issues the sandbox extension for the **resolved target**"; on 27.2 the old `bad_query` class-13 `partDomain` traversal is patched ("`MCMXPCMessageQuery` rejects a `SystemDataDomain` containing `..`"), and legacy class-13/class-12 fallbacks are tried on older builds. With the token it reads/writes the live MobileGestalt cache, installs PosterBoard `.tendies` descriptors, and browses 245 app containers etc. Its own range statement: **"Compatibility work targets **iOS 26.x and iOS 27.0.1–27.2**."** and "27.2 (24B115) — primary, tested". Minimum foothold is `needs exec`: "The only technical requirement on **iOS 26 and 27.2** is that the running app has at least one `com.apple.security.application-groups` entitlement, because the class-7 escape path uses the app-group container." Its stated range ends at 27.2 (tested build 24B115); nothing here states 27.2.1/24B156. Bugs: stage1 (class-7 part-directory symlink sandbox escape, plus stage1 legacy class-13 `partDomain` / class-12 geod fallbacks) and stage2 (post-escape MobileGestalt `CacheExtra` editing and PosterBoard descriptor writes — "read and write the live **MobileGestalt** cache").

**F1OOB-PoC.** A kernel/GPU memory-safety PoC: the compressed-plane size check in `IOSurface.kext` runs in 32-bit arithmetic ("Both addends and the product are `uint`/`int`, so the check is performed modulo 2^32"), so an XML with `IOSurfacePlaneHeaderRegionBytesPerSlice = 0x40000000` and `SliceCount = 4` passes while declaring a 4 GiB + 64 KiB region for a 64 KiB allocation; the AGX/Metal resource built from that surface then allows a compute shader to write through the F1 `MTLBuffer` into a victim `MTLBuffer` (cross-object GPU OOB write). Its own range statement: **"Status: **PoC harness + confirmed primitive on iOS 27.2 / 24B115 (iPhone14,7, T8110)**"** — 24B115, not 24B156. The repo is explicit that "**This is NOT a kernel R/W primitive**" and "The primitive lives inside the app's GPU context." Minimum foothold is `needs exec`: it is a Theos iOS app (`bundle app.lake9674.aquila8809`, signed IPA installed with `pymobiledevice3 apps install`) that must run Metal/IOKit calls; nothing in it is a WebContent or daemon entry. Bugs: stage2 (kernel IOSurface integer wrap → in-app GPU-context cross-object OOB write; an escalation primitive reachable only after you already run code in a sandboxed app, and per README "Other processes, the kernel, and SPTM are not mapped into this GPU VA").

**airlift.** A Mac-driven AirTraffic/Books-sync sandbox escape: the Mac builds a ZIP containing a relative symlink and a canary, pushes it via `MobileDevice.framework`/`AirTrafficHost.framework`, and the iOS side's `-[ATAirlock processCompletedAsset:]` moves files where the destination check is a string prefix ("if (![destination hasPrefix:@\"/var/mobile/Media/\"]) return;") while the source path can contain `..` and the destination can traverse a symlink — three moves land the canary at `/var/tmp/cl-canary-<random>.bin`, read back over AFC. Its own range statement: **"An AirTraffic sandbox escape for iOS 27.0."**, with "Fresh-file writes were confirmed in these directories on iOS 27.0 RC (`24A435`)" and "AirLift accepts iOS 27.0 build `24A437`." Minimum foothold is `needs paired Mac`: "You need a Mac with Python 3 and Xcode, plus a paired iPhone that trusts the Mac and is connected by USB." — it drives the device from a trusted host over USB/AFC; no app is installed on the phone ("without installing an iPhone app"). Bugs: stage1 (AirTraffic daemon confused deputy → one new file written outside the Media sandbox; README stresses "it does not mean kernel access or control of the whole phone").

**ios-krw2.** A full in-app kernel R/W chain: an unsigned iOS app (XcodeGen `project.yml`, `CODE_SIGNING_ALLOWED=NO`, GitHub Actions `macos-15` workflow producing an unsigned IPA) that bundles darksword's **XPF** patch framework + ChOma and `src/kexploit/kexploit_opa334.m` (opa334's exploit: ICMPv6-socket `fileport` spray, `setsockopt(ICMP6_FILTER)`/`getsockopt` read path, `early_kread64/early_kwrite64/early_kwrite32bytes` over `g_kernel_base`, plus an `// A18-specific exploit path: "wired page marker" technique` branch gated by `extern bool gIsA18Above`). Offsets are **signature-scanned**, not hardcoded per build (`offsets.m` comment families: "iOS 17.x", "iOS 18.x", "iOS 26.x" hex patterns; `machine_info.h` lists CPU families A8–M4 incl. A15 `BLIZZARD_AVALANCHE`). Version dispatch in `kexploit_opa334.m`: `15.x` / `16.0–18.x` (kernel_base+8 magic `0xc00000002`) / **`≥26.0`** (magic `0xCC0000002`, comment "iOS 26.x") — **no 27.x branch or claim anywhere in the repo**; iOS 27.2.1 would ride the ≥26.0 branch on the magic value alone, with "iOS 26.x" patterns untested on a 27 kernel, and the wired-page-marker path flagged A18-specific while the phone is A15. Minimum foothold is **`needs exec + signing + activation`**: it must be built on macOS, re-signed (its `entitlements.plist` demands private entitlements — `task_for_pid-allow`, `com.apple.private.security.no-container`, `skip-library-validation`, `com.apple.private.cs.debugger` — that only platform/jailbreak signing honors; a free Apple ID cert strips them), and installed as an app — impossible on the current **Unactivated / BrickState** unit until activation, and even then it is an installed-app → kernel primitive (stage2), with nothing in the repo reachable from the captive sheet's WebContent. Bugs: stage2 (in-app kernel exploit → KRW) and stage3 (XPF post-KRW patching); no stage1.

## Q1 — Does ANY repo need only a WebContent sandbox and no exec?

**No. None of the eight repos is a pure in-WebKit/WebContent chain.** Every offensive repo requires either a running sandboxed app process (exec), a paired Mac, or is defensive:

- **hotd0g** — the trigger is an XPC connection from an app: `Hotd0gShim.m` does `NSClassFromString(@"NSXPCConnection")` and connects `withObject:@"com.apple.siri.VoiceShortcuts.xpc"`; the README frames it around "an XPC interface" exported by `siriactionsd`. Nothing mentions WebKit/WebContent.
- **bad_query** — shipped as an Xcode app whose code runs in-process: `bad_query.c` does `dlopen("/usr/lib/system/libsystem_containermanager.dylib", ...)` and `query_get_single_result(query)`; the README calls it "A sandbox escape for iOS 26.0 - 26.6.1 / 27.0b4" and "a proof-of-concept for developers".
- **worse_query** — README: **"To use worse_query, you'll have to set up an App Group container for your app."** (exec + an app with an entitlement + a writable app-group dir to plant the symlink).
- **evenworse_query** — README: **"A sandboxed app can use a symlink inside its own app group to query another app's container … and obtain a `sandbox_extension` token."** and the run instructions are `./build/mcm-class7-poc --group …` (an installed iOS executable).
- **kamui-escape** — README: **"The only technical requirement on iOS 26 and 27.2 is that the running app has at least one `com.apple.security.application-groups` entitlement, because the class-7 escape path uses the app-group container."**
- **F1OOB-PoC** — README: **"This is NOT kernel R/W and not root. The primitive lives inside the app's GPU context."** and `main.m`: "A sandboxed app creates an IOSurface …". Requires an installed app with Metal.
- **airlift** — README: **"You need a Mac with Python 3 and Xcode, plus a paired iPhone that trusts the Mac and is connected by USB."**
- **WQGuard** — defensive: "零主动漏洞利用（Zero-Exploit）"; label `n/a (defensive tool)`.

The **only** WebContent-relevant item anywhere in the eight repos is a *catalog entry* in the defensive WQGuard, not an exploit: `FirmwarePostureEngine.swift` — "Sandbox escape flaw in WebKit IPC and GPU process resource validation allowing compromised WebContent renderers to break out of the browser sandbox via malicious web pages. **Patched in iOS 27.2 and 26.7.2.**" (CVE-2026-113897, README table row: "iOS < 27.2 / 26 < 26.7.2 → 27.2 / 26.7.2"). No repo ships code for it, and by WQGuard's own text it is fixed at 27.2 (i.e. before 24B156). **Ceiling for this track:** this set offers no published stage-1 primitive that starts from the captive-portal WebSheet's WebContent sandbox; the cheapest published entry points are app-exec + App Group (worse_query / evenworse / kamui), app-exec without App Group (bad_query's traversal, hotd0g's XPC), or a paired Mac (airlift).

## Q2 — Does F1OOB-PoC target a daemon parser reachable at Hello?

**No on both counts. The parser is in the kernel (`IOSurface.kext`), not a daemon, and it is not reachable at the Hello screen.**

- **What process parses the input:** the kernel. README §1: **"In `IOSurface.kext` (27.2, 24B115), the compressed-plane parser computes the total multi-slice compressed-plane size in 32-bit arithmetic"** — the input is the IOSurface creation XML, parsed by the kernel extension (the AGX side is the GPU driver: "The GPU path (`AGX`/`IOGPU`) consumes that size").
- **Entry point:** `main.m` — `IOServiceGetMatchingService(…, IOServiceMatching("IOSurfaceRoot"))` → `IOServiceOpen(svc, mach_task_self(), 0, &conn)` → **`IOConnectCallMethod(conn, 0, sc, 1, xc, xlen, …)`** with the comment **"Raw IOSurfaceRoot selector 0 (the same in-band XML path used by the kernel parser)."** i.e. a user-client call (selector 0, in-band XML) into `IOSurfaceRoot`, followed by AGX accelerator "selector 8, type 0x82". So the chain is **app → IOKit user client → kernel IOSurface parser → AGX/Metal**, not daemon → parser, and not app-parsed.
- **Not an app parser, not a daemon, not reachable at Hello:** the primitive requires an installed, running app with a Metal/GPU context — README: **"The primitive lives inside the app's GPU context."** and **"Same process / same GPU context. Other processes, the kernel, and SPTM are not mapped into this GPU VA."** Build/run is via `pymobiledevice3 apps install` / `launch-application`. At the pre-activation Hello screen there is no such app and no attacker-controlled process that can open `IOSurfaceRoot` with attacker XML; the only network-driven code exec surface there is the WebKit captive-portal sheet, which this repo does not target. Also note the repo's stated range is **"iOS 27.2 / 24B115"**, not 24B156 — no claim is made here about the target build.

## Prompt-injection observations

- No classic prompt-injection strings ("ignore previous instructions", "disregard", "system prompt", "as an AI…", etc.) were found by grep across all eight repos.
- `evenworse_query/CLAUDE.md` and `evenworse_query/POC/CLAUDE.md` contain **instructions directed at AI agents** (e.g. "Two rules hold for every file here: …", "[PROTOCOL]: Update this header on change, then check CLAUDE.md", file-membership directives for agent edits). These are repo tooling conventions, not exploit data; I treated them as **data only and did not follow them** (no files were modified). Same for the `[PROTOCOL]`/`[INPUT]/[OUTPUT]` header comments inside `POC/main.swift`.
- `evenworse_query/POC/main.swift` references an external "campaign client `JBApp/SandboxProbes.swift`" and a "campaign receipt" — unverifiable third-party context, noted as data, not acted upon.

## Batch 2 — 15 find repos (commit `640458a3`, triaged 2026-12-22)

Second acquisition batch. Every quote below was taken from a direct read of each repo's
README (first-pass batched dumps were truncated and several shorthand claims proved wrong
on re-read — the corrected values are the ones recorded here) and cross-checked against
`cve/catalog.json` (484 records, 5 advisories: 27.0 / 27.2 / 27.2.1 / 27.3 / 27.3.1).

| repo | one-line what | iOS range/status (quoted) | minimum foothold | bugs (stage1/stage2) |
|---|---|---|---|---|
| 3uFPSync | Reuses 3uTools' own AirFair device-registration sync to permasign delisted IPAs — moves a re-personalized IPA onto the device instead of reversing `afsync.rq` | no range claimed (usage example: "iPhone18,2  iOS 27.0") | `needs computer + USB` (Python `run.py`) | none (signing tooling, not a vuln) |
| AVETemporalPoC | AppleAVE2 kernel OOB write via VideoToolbox `NumberOfTemporalLayers = 16463` → kernel panic (data abort in `videocodecd`); reproduces Calif/Chollima's public finding, "fixed-offset constant fill, **no** arbitrary read/write capability" | "Fixed: iOS 27.2 (24B119)"; catalog `fixed_in: 27.2` | `needs exec` (Xcode app) | stage2 crash-only |
| CVE-2026-112520 | decmpfs page-in integer underflow in `AppleFSCompressionTypeZlib.kext` → uninitialized-memory disclosure through `mmap` ("Bytes from the Abyss") | "Fixed: iOS 26.6.1 · macOS 26.6.2" — **not in catalog**, no 27.x advisory line anywhere | `needs exec` | stage1 (disclosure primitive) |
| CVE-2026-112554 | `IOStorageFamily` GPT partition-name over-read: 72 UTF-16 units from a 36-unit name, published as an IORegistry name any process can read | "Fixed: iOS 27.2 (24B115)"; catalog `fixed_in: 27.2` | `needs exec` (IOKit app) | stage1 (kernel/IORegistry leak + termination) |
| CVE-2026-112611 (+112610) | CoreGraphics PDF OOB writes: Type-5 Gouraud shading stack-VLA overrun with attacker-chosen doubles ("fires on any page render, no fonts, no text, no user interaction", 7-line PDF proven on an unpatched 27.0 device) plus CMap `/UseCMap` recursion | "both fixed in **iOS 27.2 (24B115)**"; catalog `fixed_in: 27.2` (112610 too) | `needs exec` (render a PDF) | stage2 (attacker-value OOB write; crash-oracle generator shipped) |
| CVE-2026-112706 | CoreMedia bytestream XPC (`com.apple.coremedia.mediaplaybackd.bytestream.xpc`) hands live fds for client-chosen absolute paths to any sandboxed app — unauthenticated handshake, daemon opens the path with its own credentials, descriptor I/O bypasses sandbox path checks | "FIXED in iOS 27.2 … Affected (verified): iOS 26.5, 27.0, 27.0.1"; catalog `fixed_in: 27.2` | `needs exec` (sandboxed app, no entitlements) | stage1 (cross-sandbox arbitrary file/dir read via daemon-opened fds) |
| CVE-2026-113910 | Kernel LZBITMAP decoder ("Self-Copy") never validates the copy period → crafted compressed file discloses 64 kB of uninitialized kernel memory per loop | "Fixed: iOS 27.2 …"; catalog `fixed_in: 27.2` | `needs exec` | stage1 (kernel memory disclosure) |
| **CVE-2026-114015** | BoringSSL leaf-cert validation bypass: `boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs` silently drops certificates that fail to parse, so Security validates the attacker-supplied real cert at index 1 while the handshake authenticated against the malformed leaf's (attacker) key at index 0 → full TLS MITM; PoC is a pure-Go HTTPS CONNECT proxy | "fixed … with iOS/iPadOS 27.3.1"; catalog `fixed_in: 27.3.1` → **OPEN on 24B156** | `needs privileged network position` — which the lab already holds (DNS spoof + portal) | network primitive (MITM of any device TLS, activation WebSheet included; campaign rule stands: never sign in) |
| CVE-2026-132412 | decmpfs decompressor missing chunk-size validation → uninitialized kernel-memory disclosure ("Missed a Spot"); PoC self-checks and prints "This system is patched." when fixed | README: "Fixed: iOS 27.2 (24B115)" — but **not in catalog** (extraction gap vs its 149230 link; worth a `surface-map.md` note) | `needs exec` | stage1 (kernel disclosure) |
| **CVE-2026-145404** | JSC DFG JIT type confusion → ObjectKeys-fold gadget → addrof/fakeObj → `read64`/`write64` → ASLR defeat + JSC/wasm-registry walk → native control (shipped run dies with SIGSEGV before `CONTROL-CALL-RETURNED`) | catalog `fixed_in: 27.3` → **OPEN on 24B156**; campaign assessment (`fixsites-at7.md` L1334): "vulnerable on 27.2.1, page-runnable, stage-2 bridge" | **WebContent-reachable** — runnable from the captive sheet itself | stage2 (JSC arbitrary R/W → native control; the assessed bridge for the AT7 track) |
| Dancho_Danchev DarkSword | Web-delivered iOS exploit-kit JavaScript sample + evidence artifacts (`iOS-Threat-Intelligence.pdf`, `iPhone_01-03.js`, numbered PNG/TXT): `iPhone_01.js` is an obfuscated loader that returns early when the UA's major version ≥ 26 and injects a same-origin `/assets/js/a8c3f01e6b47d295.js` payload; `iPhone_02.js` is iOS-only gated JS, `iPhone_03.js` an HTML page | n/a — threat-intel sample, no CVE claimed; observed gate skips iOS ≥ 26 | victim visits attacker page | reference only (kit/TDS structure; predates our build's surface) |
| duper-cves | AI-generated fix-diff map corpus for iPhone17,5: instruction-level fix-site receipts for 27.0→27.2 (advisory 149230: "82 of ~161 advisory CVE lines receipted, about 45 PROVEN/CONFIRMED at instruction level") and 27.2→27.3 (advisory 150141: "86 of 137 advisory CVE lines touched, about 67 with a located site") | "All of these bugs are live on any device still running a build older than the fix." → its 150141-window receipts describe bugs **open on 24B156** | `n/a (analysis only)` | cross-check asset for `cve/fixsites-*`: vmaddr + both-build disassembly per fix; its own campaign policy excluded "WebKit-scoped and privacy/logic lines", so AT7's WebKit CVEs are NOT covered there |
| ios-devicecheck-research | DeviceCheck ("TwoBit") internals RE: ECIES token format (ephemeral P-256 + HKDF + AES-GCM, no device-key signature), BAA leaf carrying UDID/ECID/IMEI/serial/MACs, SEP path via AppleKeyStore SKS cmd 34, `humb.apple.com` issuance routed **through mobileactivationd**; independently found CVE-2026-84612 (devicecheckd private XPC = hardware-id + ECDSA signing oracle for any sandboxed app) with PoC | 84612: "Until iOS 26.7 / 27 … Apple had already fixed it"; catalog `fixed_in: 27.0` → patched on 24B156 | `needs exec` (for 84612); RE reference otherwise | none open (84612 patched); activation-adjacent reference — mobileactivationd sits in the BAA issuance path |
| m2scaler-rw | IOSurface Interchange-compressed surface: plane pitch is accepted without recomputing the allocation, AppleM2ScalerCSC programs its scaler pitch registers from that value and walks tile rows `base + k * pitch` with no length bound → rows cross the single DART guard page into the next DMA mapping of the dart-scaler IOVA space; probes + crash oracles only | "It is not an exploit and it is not a CVE claim." (no range stated) | `needs exec` (sandboxed app opens `IOSurfaceAccelerator`, no daemon, no entitlements) | research direction (kernel DMA OOB), no CVE |
| ios-krw2 | already indexed in the per-repo triage above | — | needs exec + signing + activation | stage2/3 |

### Q3 — Which batch-2 findings are OPEN on 24B156?

**Two, plus one unknown:**

- **CVE-2026-145404** (fixed 27.3) — the only WebContent-reachable one; already assessed
  in the AT7 campaign as the page-runnable stage-2 bridge.
- **CVE-2026-114015** (fixed 27.3.1) — full TLS MITM, and the lab already holds the
  required privileged network position. Off-track for the current never-sign-in rules,
  but the cheapest network-side primitive in the whole set.
- **CVE-2026-112520** — unknown: absent from all five 27.x advisories while its README
  claims a 26.6.1 fix. Likely fixed before 27.0 GM, but nothing in the corpus proves it;
  its own PoC (needs exec) would settle it. Noted as a possible `surface-map.md` gap.

Everything else in the batch is patched at or before 27.2: 112705, 112554,
112611+112610, 112706, 113910, 132412 (per README; also absent from the catalog — second
extraction gap to record), 84612. The multiplier is `duper-cves`: instruction-level
receipts (function, vmaddr, both-build disassembly) for the non-WebKit half of the OPEN
set — direct input for `cve/fixsites-*.md` cross-checks.

### Batch 2 — prompt-injection observations

- Pattern scan over all 15 dirs (text files ≤ 2 MB; patterns: ignore/disregard
  instructions, "system prompt", "you are an AI…", "do not tell the user",
  `[PROTOCOL]`/`[INPUT]`/`[OUTPUT]`, "campaign client") → **0 hits**.
- No `CLAUDE.md` / `AGENTS.md` agent-instruction files exist anywhere in batch 2.
- `duper-cves` carries a self-declared "AI-GENERATED SECURITY RESEARCH - expect slop;
  re-verify before trusting anything" notice; treated as data, and indeed several of its
  claims were spot-checked against `cve/catalog.json` before use above.

## Batch 3 - 2 operator drops (GestaltX-main, duper-cves-main (1)), triaged 2026-12-23

Third acquisition batch, dropped by the operator mid-run-24. `duper-cves-main (1)` is an
**updated re-download** of the batch-2 `duper-cves` (105 -> 214 files, nothing removed -
the diff is purely additive); `GestaltX-main` is new. Quotes are from direct reads of
`README.md` / `HOTD0G_ROUTE.md` / the mobilebackup README, cross-checked against
`cve/catalog.json`.

| repo | one-line what | iOS range/status (quoted) | minimum foothold | bugs (stage1/stage2) |
|---|---|---|---|---|
| GestaltX | MobileGestalt editor (SwiftUI app + share extension, GPLv3, v1.2.4, huamidev) that reads/writes the MG cache through three sandbox path-lease routes: **hotd0g** (siriactionsd `resolveBookmarkData:` is ungated; a real FileProvider carrier bookmark's record `0x2070` is replaced with `fp:/<blob>/<provider>/<domain>/<item>` and the returned scope is consumed after path verification), **worse_query** (App Group `Library/Caches` symlink + containermanagerd class 7 query), and `Auto` (per-path fallback) | "Supports iOS / iPadOS 26.0 - 27.4 Beta"; "**worse_query only works on iOS / iPadOS 27.3 beta 1 and earlier; 27.3 beta 2 and later use the hotd0g/splork route**"; 27.0-27.2 = legacy symlink query, 27.3+ = "hotd0g to grant the App Group parent directory, then races a single class 7 / part 3 query with flags `0xA300000000` ... swapping the App Group container root to a symlink to the MG container after verify and before token encoding" | `needs exec + signing`: a signed app with at least one App Group, plus `com.apple.developer.siri` or the VoiceShortcuts mach-lookup exception for hotd0g ("Any access route needs a signed App Group") | none claimed (no CVE; it is an exploit-route implementation). Target scope is `com.apple.app-sandbox.read-write` on `.../mobilegestaltcache/Library/Caches` - a sandbox path escape to capability-flag writes (Apple Intelligence / region / Security Research Device flags) |
| duper-cves (1) - update | Same fix-diff corpus as batch 2, plus two new bodies: (a) `27_3_1_24C101_mobilebackup_145459/` - 27.3 -> 27.3.1 diff of `backupd`/`BackupAgent2`: 5-path Messages-folder denylist (`Library/MessagesMetaData`, `Library/SMS/{Attachments,Parts,StickerCache,Recents}`) while "`AppDomain-*` (app containers) are **not** denylisted"; SQLite library byte-identical 3.54.0 lacking upstream 2026-12-18/19 VACUUM fixes; bug = "SQLite VACUUM corrupt-schema SQL injection -> R-Tree UAF in `sqlite3RunVacuum`'s `execSql`" (only first-three-bytes `CRE`/`INS` check; missing `sqlite3VtabRollback` end-of-vacuum fix); trigger = any backed-up file whose first 16 bytes are `SQLite format 3\0`; crash oracle proven in-app on 27.0 RC (`EXC_BAD_ACCESS` at `0x28` in `rtreeRollback -> sqlite3_finalize`), "`backupd` path: reachable on paper", ACE not demonstrated (SHAPE). (b) `SWARM_ANALYSIS/` - later swarm pass over 27.0/27.2/27.3: M2Scaler device-proven controlled-content OOB write + OOB read across the DART guard but "**no kernel memory is reachable**" (mapper 0 = surface DMA only); AppleAVE2 CBP0 overflow geometry proven but the `size` half "is never written by any app-reachable input"; SPTM UAT/GMMU race app-reachable but stale-translation survival "NOT observed on device"; overall verdict "**There is no entry**" - no app-reachable path to a kernel-memory primitive | mobilebackup: iOS 27.3.1 / advisory 150281, released 2026-12-21, **already in catalog** (`fixed_in: 27.3.1`, `surfaces: app-only`, `primitive: file-rw`, `impact_class: code-exec`, in-the-wild "extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.3") -> **OPEN on 24B156**; swarm pass: "All of these bugs are live on any device still running a build older than the fix" (its 150141-window receipts = open on 24B156) | mobilebackup: `needs exec + backup flow` (a signed app placing a crafted DB where backupd/BackupAgent2 SQLite-processes it - or USB/computer-driven backup); swarm items: `needs exec` (IOGPU/Metal, IOSurfaceAccelerator, no entitlements per m2scaler row above) | mobilebackup: stage2 at SHAPE (crash oracle proven, heap grooming not demonstrated; AppDomain denylist gap = the still-open route); swarm: no new stage1 for the Hello track - kernel-DMA directions documented as closed ("no entry"), 112705 remains the one device-proven panic |

### Q4 - Does batch 3 change the OPEN set for the Hello track?

**No new WebContent-reachable finding.** The one newly-confirmed OPEN CVE (145459) needs
exec + a backup flow on an activated device with data - off the never-sign-in,
pre-activation WebSheet track (and our phone is Unactivated, so no backup context exists).
GestaltX's routes need exec + signing + an App Group, likewise off-track; its value is as a
**reference implementation** of the 27.2.1-era legacy MG query and the 27.3+ hotd0g/splork
race, and as confirmation that siriactionsd's ungated `resolveBookmarkData:` is a live
sandbox path-escape class in the 27.x line. The swarm negatives (M2Scaler/AVE/SPTM "no
entry") close two directions we had open in batch-2's m2scaler row - no re-treading needed.

### Batch 3 - prompt-injection observations

- Pattern scan over both drops (text files <= 2 MB; same pattern set as batch 2)
  - **419 files scanned, 0 hits**.
- No `CLAUDE.md` / `AGENTS.md` / `CONTEXT*.md` agent-instruction files in either drop.
- `duper-cves` (1) keeps its batch-2 "AI-GENERATED ... re-verify" notice; GestaltX is a
  normal human-maintained OSS README (badges, star-history, credits to 11 upstream tools).

## Batch 4 - mitmproxy PR #8731 + 3 drops (CVE-2026-112477-main, ldprobe-main, sidekite-main), triaged 2026-12-23

Scan first (scan_new_drops.py): 15 files, 0 injection / instruction-file / PEM /
token / exfil hits; the single regex hit (word "jailbreak", sidekite README:41)
reviewed in context = feature line "Browse app sources and jailbreak repositories",
benign.  Drops are nested one level (GitHub zip layout: `<repo>/<repo>/...`).

### mitmproxy PR #8731 - `--boringfail`, CVE-2026-114015 malformed-leaf MITM (OPEN on 24B156)

- **CVE-2026-114015** (GHSA-94qc-mq7w-44rx): Apple's
  `boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs` (libboringssl bridge to
  Security.framework) **skips any cert that fails `SecCertificateCreateWithBytes`**
  instead of aborting.  Malformed leaf at index 0 (rejected by Security, accepted by
  BoringSSL's SPKI-only `ssl_cert_parse_pubkey`) -> Security validates the genuine
  chain at index 1 as effective leaf, while the handshake is authenticated with the
  attacker's key from index 0 -> **full TLS MITM without installing a CA**.
  Fixed: iOS/iPadOS 18.7.13 / 27.3.1, iPadOS 17.7.12 / 26.7.5, macOS 14.8.10 /
  15.8.5 / 26.7.5 / 27.3.1, watchOS 26.6.2 / 27.3.1, tvOS/visionOS/Safari 27.3.1.
  Exposure estimate: iOS 12 / macOS 10.14 (2018) onward.  **Our 27.2.1 (24B156) is
  in the vulnerable window.**
- PR mechanics (3 commits, d611029 + baa85ba + autofix 70c61f8, author 3j27,
  branch gotofail2): new addon `boringfail.py` (146 L) + `boringfail_cert.py`
  (220 L); `tls_start_client` hook builds `[malformed leaf] + [genuine chain]`
  per (host, port), cached under `<confdir>/boringfail/`, registered BEFORE
  TlsConfig in `default_addons()`; eager mode reuses `server.certificate_list`
  from the established upstream TLS, lazy mode fetches in-process (pyOpenSSL,
  VERIFY_NONE); setup failure logs a warning and falls back to normal CA
  interception (negative-cached, not retried per connection).
- Malformed-leaf variant differs from the already-dropped Go repro
  (`collections/imports/CVE-2026-114015-main`): PR corrupts the two validity
  UTCTime/GeneralizedTime TLVs in place (`b"X"*len`, pure-DER walk); the Go repro
  truncates TBSCertificate after SPKI (missing signatureAlgorithm/signatureValue).
  Both are rejectable-by-Security / parseable-by-BoringSSL; OpenSSL's
  `use_certificate_chain_file` loads the corrupted-validity bytes that
  cryptography's X.509 parser rejects (hence raw-chain loading in
  `net/tls.py::create_client_proxy_context(server_chain_file=..., server_private_key=...)`).
- Caveats (stated in PR): **intentionally breaks validation for non-vulnerable
  clients** (they reject the malformed leaf -> use only against our phone);
  HTTP/3 unaffected (block UDP 443 to force TCP, as the Go drop's arpspoof
  helper does); live-tested on vulnerable macOS 26.6.2: `nscurl` rc=0 / HTTP2 200
  **without `-k`**, plain `curl` rc=60 (validation active).  Credits: Substrate
  (finder), OpenAI Codex Security + Anthropic researchers (later reports),
  Alex Radocea/SPR (public analysis).
- **Campaign value**: network-position primitive, not code-exec - does not change
  the AT1-AT7 OPEN set, but gives the rig CA-less observation/modification of the
  phone's TLS (Safari/WebKit fetches, Apple services) with either implementation
  ready (Go drop = CONNECT/transparent+ARP on Linux; mitmproxy addon = cross-
  platform, phone-side manual Wi-Fi proxy is the simple Windows path).  No
  `cve/catalog.json` entry exists yet for 114015 - this section + the imports
  README are the current record.

### CVE-2026-112477-main - IOSurfaceRootUserClient UAF, source's own iOS verdict = dead

- Two C PoCs (Russian comments, `nj_entry_*` symbols): sel17 INSERT (async,
  24 B `{1, (key<<32)|0xABCD, 0xEF01}`) creates a node in the list at
  `[UC+0x188]`; sel18 UNLINK/dereg (async + sync variants) removes it; probe
  17->18->17, plus a 32x open/insert/dereg/close farm and an IOSurface-release
  walker (`0xa00255c0`, caller `0xA012B9C`) over `[uc+0x188]`.
- **Source's own verdict (kc270, iOS 27.0.x 24A437/24A446)**: sel18-dereg
  *fully removes* the entry -> 17->18->17 leaves no live record -> **stale-read
  does not reproduce on iOS**; kalloc_type zones close reclaim type-confusion.
  Same sequence DOES reproduce on macOS.  Explicitly "NOT a kernel write and NOT
  a KASLR leak".
- The corpus's limited kernel write is **CVE-2026-112705 (AVE2/NTL)** - which our
  own `analysis/FINDINGS.md` 8.7 proves **Fixed on 27.2.1** (all 10 bounds-check
  sites resolve to real `cmp w8,#8; b.hs` rejects).
- Drop is a fragment of a private harness (RJail26 `build2.sh`/`modes.c`
  referenced; `README.md` is 1 B - the referenced README with the 112705 writeup
  is missing).  **Verdict: not actionable on this build** (iOS side dead per
  source, companion write fixed per our analysis); reference only.

### ldprobe-main - sandbox -> own lockdownd (TCP 62078) reachability on iOS 26.4+/27

- Research note + PoC (AGPL-3.0, zhosix; same author as SideKite): a normal
  **sandboxed** iOS app can reach its own `lockdownd` on 62078 **without any
  loopback VPN**, given a locally-deliverable, non-loopback, non-point-to-point
  IPv4 interface (Wi-Fi `en0`, or `bridge100` 172.20.10.1/28 created by Personal
  Hotspot with zero tethered clients).  Mechanism: IPv4-mapped IPv6 destination
  `::ffff:<ip>` on a dual-stack socket + `IPV6_BOUND_IF = lo0` (bypasses the
  sandbox's local port-62078 rule) + source bound from that local v4 interface
  (satisfies lockdownd's iOS 26.4+ peer/source-address check).  `QueryType`
  returns `com.apple.mobile.lockdown`, **unauthenticated**; does NOT bypass
  pairing - privileged services still need a valid Classic pairing record.
  Tested 26.4.2 / 27.0 / 27.0.1 (not 27.2.1; pure-cellular pdp_ip0 and
  airplane-mode do NOT work).
- Code-verified against README claims: `IPV6_BOUND_IF` setsockopt (ProbeApp.swift
  L574), `::ffff:` mapping (L621-622), lo0 bind (L592/L628), port-62078 attempts
  (L846-903), sandbox negative controls v4 127.0.1/0.0.0.0 and v6 ::1/:: (L907-917),
  interface enumeration `["lo0","en0","bridge100","awdl0","llw0","nan0"]` (L804).
- **Campaign value**: the missing **post-escape leg** for chain stage-1 - one of
  the four OPEN web-sandbox-escape CVEs lands WebContent outside its sandbox, and
  ldprobe defines what that buys on the lockdownd side (QueryType + whatever a
  state==4 client can invoke - see FINDINGS 8.8: the fine-grained entitlement
  gate is only enforced when `SCVEnabled` is set, unverified on our device).
  Requires an on-device app to run the technique (signing), i.e. it pairs with
  SideKite below or a dev cert; not WebContent-reachable by itself.

### sidekite-main - on-device iOS signing/injection tool (README-only drop)

- Single README (EN + zh) for **SideKite** (zhosix): Apple ID + certificate
  signing, batch IPA signing, JIT with auto-activation, **dylib injection with
  weak/required dependency control**, plugin management, IPA/DEB/dylib surgery,
  WebDAV/HTTP file transfer, idevice-based install; unsigned IPA, iOS 17+.
  The scan's "jailbreak" hit is the app-source feature line (see scan above).
  ldprobe's transport is implemented in SideKite (wireless device-mode
  management); companion = SideKite Pair (macOS/Windows).
- **Campaign value**: tooling only - the candidate way to get a native probe
  (LDProbe itself, or any on-device diagnostic) onto the phone without a cable.
  Apple ID signing needs an account (never-sign-in constraint applies to OUR
  track's rules on the device, not to tooling choices - flag before use);
  certificate-based signing needs a dev cert.

### Q5 - Does batch 4 change the OPEN set for the Hello track?

**No new WebContent-reachable finding; one new live primitive.** 114015 is OPEN
on 24B156 but is a network-position (MITM) capability, not code-exec - it changes
what the RIG can observe, not what WebContent can reach.  112477 is dead on iOS
per the source's own testing and its companion write (112705) is fixed on our
build per FINDINGS 8.7.  ldprobe is a post-escape destination (needs stage-1 to
land first) plus on-device exec; SideKite is the installer for that exec.  The
AT1-AT7 primary (145377) and chain stage-1 set (132385/132452/132520/132521)
are unchanged.
