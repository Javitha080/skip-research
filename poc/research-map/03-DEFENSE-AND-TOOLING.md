# 03 — Defense, Exploit Tooling & Artifact Extraction

Three repositories: `WQGuard` (defensive audit suite + Brotli CVE shields), `airlift` (macOS→iOS AirTraffic sandbox escape PoC), and `property-lister` (SQLite/plist extraction utility).

---

## 3.1 `WQGuard-main` — sideload security audit app + CVE shields (defensive)

**140 files, ~5.3 MB** · MIT © 2026 WQGuard Contributors · v1.3.6 (build 27) · upstream `github.com/Kianuni/WQGuard` · claims 50 XCTest suites / 1,020 tests

### Purpose — confirmed: defensive, not an exploit
1. **Zero-dependency iOS sideload security audit app** (`WQGuard.app`, SwiftUI, bundle `com.wqguard.app`) — detects sandbox-escape tooling (`bad_query`/`worse_query` chains), malicious `.ipa` packages, wallet-impersonation drainers, injected dylibs — via a **100% read-only, zero-exploit** pipeline.
2. **macOS CLI** (`wqguard-cli`) for CI/forensics with exit-code gating (0 clean / 1 high-risk / 2 usage).
3. **Proxy-app "Shields"** for Surge / Shadowrocket / Quantumult X / Loon / Stash mitigating **CVE-2026-111497 (`HTTP2Shell`, CVSS 9.2)** — the libbrotli heap OOB write — by downgrading `Accept-Encoding` and circuit-breaking unsolicited `Content-Encoding: br` responses.

### Architecture
```
Package.swift (swift-tools 5.9, macOS 13 / iOS 16, dependencies: [] ← "Zero external dependencies")
 ├─ WQGuardCore (library)
 │   ├─ MachO/     MachOParser.swift (220 KB), CSBlobParser.swift (215 KB)
 │   ├─ CSStore/   CSStore2Parser.swift (39 KB), MCMReader.swift
 │   ├─ Engine/    14 files: SecurityPipeline, IPAPackageScanner (264 KB),
 │   │             InstalledAppRegistryScanner, LockdownInstProxyClient (78 KB),
 │   │             SurgeBrotliShieldHelper (223 KB), FirmwarePostureEngine (58 KB),
 │   │             ExpandedThreatCatalog, SignatureCatalog, WhitelistEngine,
 │   │             MachOScanner, EntitlementGating, ChannelClassifier,
 │   │             ContainerScanner, OnDeviceAppProbeScanner
 │   ├─ Export/    ReportGenerator (JSON/Markdown/plain)
 │   ├─ Models/    ScanFinding, RiskTier, ScanSession, ThreatIndicator, InstallChannel…
 │   └─ CLI/       CLIArgumentParser, CLICommandRunner, CLIConfig
 ├─ wqguard-cli (executable)
WQGuard.xcodeproj → iOS app (bundle com.wqguard.app, target iOS 16.0,
    DEVELOPMENT_TEAM = "", CODE_SIGNING_ALLOWED/REQUIRED = NO)
    entitlements: only group.com.wqguard.app
Shields/ (5 clients) + scripts/brotli-guard.js
Tests/WQGuardCoreTests/ (50 suites + TestHarness: SyntheticMachOGenerator,
    MockIPAGenerator, MockContainerTree, ReadOnlyAssertions, Tier1-4,
    Adversarial M1-M6/Round1-11, AuditV135*, SurgeModuleTests)
```

**Seven hand-written engines:** Mach-O 32/64/Fat parser; dual-slot CSBlob (XML Slot 5 `0xfade7171` ∪ CoreEntitlements DER Slot 7 `0xfade7172`); pure-Swift `lockdownd` TLS stack (TCP 62078, fail-closed cert pinning, `installation_proxy` Browse); CSStore2 `"bdsl"` LaunchServices cache reader (iOS 26 & 27 layouts); POSIX MCM/Container reader (`O_RDONLY|O_NOFOLLOW|O_CLOEXEC`); selective `.ipa/.tipa` ZIP unpacker (Zip-Slip, symlink strip, inflate-bomb caps); 5-client shield compiler.

**4-layer scan pipeline:** L1 entitlement/CSBlob gating → L2 Mach-O static/symbol/`svc #0x80` instruction scan → L3 `lstat`+`readlink` symlink forensics → L4 four-tier risk verdict (`highRisk`/`knownTool`/`caution`/`safe`) + whitelist.

### What the iOS app does (5-tab `TabView`, `ScanViewModel.shared`)
1. **Dashboard** — "installed apps" scan (engine config sheet), multi-select `.ipa/.tipa` queue, metric cards, report links
2. **Findings** — filtered list + detail: evidence cards, remediation cards, risk badges, install-channel badges
3. **IPA Scan** — document picker, package card, injected-dylibs view
4. **Firmware Radar** — `FirmwarePostureEngine` evaluating **13 CVE IDs** (`0day:worse_query`, `CVE-2026-111497`, `-112676`, `-112611`, `-86950`, `-113963`, `-113960/1`, `-113964-70`, `-65339`, `-20700`, `-113897`, `-84493`, `PoC:BookRestore`) against the OS version, per-CVE mitigations, **plus the multi-client Brotli Shield card** — 5-client selector, preview sheet, one-tap deep-link install (`surge:///install-module?url=…`, `shadowrocket://install?module=…`, `quantumult-x:///add-resource?…`, `loon://import?plugin=…`, `stash://install-override?url=…`) via `SurgeBrotliShieldHelper.oneTapInstallURL`
5. **Settings** — whitelist management, scan-source config

**Scan sources (zero-exploit):** (1A) LocalDevVPN loopback `lockdownd`/`installation_proxy`; (1B) Mac-exported `installed_apps.json` snapshot (pymobiledevice3/devicectl); (2) local `.ipa/.tipa` queue; (3) URL-scheme presence probes — cross-correlated by bundle ID.

### The Shields — two-layer mitigation + MITM host list
1. **Request downgrade:** `header-replace Accept-Encoding "gzip, deflate"` (QX: case-insensitive regex rewrite) → compliant origins never send `br`.
2. **Response guard** (`requires-body=false` / `script-response-header`, `max-size=0`): touches **zero body bytes** (avoids ~50 MB Jetsam ceiling of iOS network extensions), returns top-level HTTP 403.
3. **MITM host list:** 16 mandatory negative exclusions (`-*.apple.com`, `-*.icloud.com`, `-*.icloud-content.com`, `-*.mzstatic.com`, `-*.cdn-apple.com`, `-guzzoni.apple.com`, `-*.siri.apple.com`, `-gspe1-ssl.ls.apple.com`, `-apple-relay.*`, `-cp4.cloudflare.com`, `-*.openai.com`, `-*.chatgpt.com`, `-*.binance.com`, `-*.okx.com`, `-*.tenpay.com`, `-*.alipay.com`) **plus 21 high-risk phishing TLDs** (`*.xyz *.top *.icu *.cyou *.sbs *.cfd *.buzz *.fun *.click *.link *.site *.online *.shop *.vip *.pw *.work *.rest *.monster *.quest *.zip *.mov`), with `EXTRA_MITM_HOSTS` arg (Surge/Loon; `*` = full-site).
4. **Documented scope limits:** WebKit `.woff2` fonts embed their own Brotli; HTTP/3 QUIC bypasses HTTP `Accept-Encoding` → recommends blocking UDP 443/QUIC + Lockdown Mode.

### `Shields/scripts/brotli-guard.js` (90 L) — filtering logic
- IIFE; exits if `$done` isn't a function (not in a proxy runtime).
- `safeCoerceHeaderValue(val, depth)`: hostile-header-safe stringifier (undefined/null → `""`, arrays recursive depth-capped 4 joined `", "`, else `try String(val)` → `""` on throw) — prevents a hostile header object from throwing and neutralizing the guard.
- Reads `$response.headers`, iterates **all** keys, collects values of every `content-encoding` **and** `transfer-encoding` (case-insensitive, duplicate- and array-tolerant).
- **Detection regex:** `/(^|[^A-Za-z0-9_.-])((?:x-)?(?:br|brotli|dcb|sbr))($|[^A-Za-z0-9_.-])/i` — token-boundary match for `br`, `x-br`, `brotli`, `dcb` (draft Brotli), `sbr` — catches smuggling (`brotli-something`) while avoiding substring false positives.
- No brotli token → `$done({})` passthrough.
- Brotli detected → **Quantumult X** (`$task`/`$prefs`, neither `$loon` nor `$httpClient`): `$done({ status: "HTTP/1.1 403 Forbidden", headers: {…} })` (QX needs full status line). **Surge/Shadowrocket/Loon/Stash** (`http-response`, `requires-body=false`): `$done({ status: 403, headers: { "Content-Type": "text/plain; charset=utf-8", "Content-Length": "0", "Connection": "close", "X-WQGuard-Shield": "Blocked-Unsolicited-Brotli" } })` — top-level status+headers, no body, no nested `response` wrapper.
- **Net effect:** an origin force-pushing unsolicited `br` is circuit-broken with an empty 403 before anyone (CFNetwork, WebKit, proxy) decompresses the malicious payload.
- Stash `.stoverride` embeds an equivalent inlined copy as `script-providers`; others reference the raw GitHub URL.

`SurgeBrotliShieldHelper.swift` (223 KB): `ProxyShieldPlatform` enum (5 cases: extensions, remote raw URLs, one-tap install URLs, bilingual hints), `mandatoryNegativeExclusions` (16), `defaultHighRiskTLDs` (21), `generateShieldContent(for:extraHosts:)` with `sanitizeExtraHost` (blocks newline/section/YAML injection + leading-`-` negatives), `validateShield`, embedded YAML parser for `.stoverride`, JS token-state machine validating the guard script (tests run it on macOS JavaScriptCore).

### `scripts/ipabuild.sh` (288 L)
5 steps: (1) `swift test --disable-sandbox -q` pre-flight (unless `-s`/`WQ_SKIP_TESTS=1`); (2) headless `xcodebuild … CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO`; (3) strip `_CodeSignature` + `embedded.mobileprovision`; (4) inject entitlements via `ldid -S` if present else `codesign --force --sign - --entitlements … --generate-entitlement-der --timestamp=none` (ad-hoc); (5) zip → IPA, `unzip -tqq`, re-extract, `codesign --verify --deep --strict`. Exit 0/1/2, cleanup trap on failure/INT/TERM.

### Deployment (USAGE_GUIDE.md, 898 L)
- **Mobile:** download `WQGuard_v1.3.6.ipa` from Releases, sideload; audit via (A) LocalDevVPN + Mac `jitterbugpair` `.mobiledevicepairing`, or (B) `python3 -m pymobiledevice3 apps list > installed_apps.json` AirDropped to the app; multi-select IPA deep scans.
- **macOS CLI:** `wqguard-cli --ipa <path> | --scan-system | --container <path> | --firmware-radar [version] | --export-surge <path> | --format text|json|markdown | -o | --whitelist <bundleID> | -v`; exit 0/1/2; TTY-only ANSI.
- **Shields:** subscribe `https://raw.githubusercontent.com/Kianuni/WQGuard/main/Shields/<Client>/WQGuard-Brotli-Shield.<ext>`.
- Whitepaper also contains **full exploit anatomy** (Stage 1 `fsgetpath` inode brute-force, Stage 2 `containermanagerd` confused-deputy symlink escape with `Class=7/Part=3/flags 0x80…`, `sandbox_extension_issue_file/consume`), CSStore2 record-layout tables for iOS 26/27.0/27.2, threat catalog **CM-01…CM-07 + EXP-01…EXP-12**, hardening guidance (Lockdown Mode, Bluetooth/AirDrop/iMessage).

### SECURITY.md — three iron rules
1. **100% physical read-only** (`O_RDONLY|O_NOFOLLOW|O_CLOEXEC` → `ELOOP`; `PROT_READ`; `lstat`+`readlink` non-recursive; RAII `ScopedSandboxToken`; `defer`-wiped `tmp/wqguard_ipa_<UUID>/`)
2. **Zero-exploit** — never calls `worse_query`/`bad_query`/`fsgetpath`
3. **100% on-device, zero telemetry** — no analytics/network APIs; artifacts confined to `Application Support/WQGuardRegistry/`

Verified by tests: pre/post SHA-256 equality, nanosecond `st_mtimespec` equality, `fcntl(F_GETFL) & O_ACCMODE == O_RDONLY`, full pipeline on `0444`/`0555` filesystems. Zero-trust whitelist: only `com.wqguard.app` itself; Feather/SideStore/AltStore/ESign/GBox/Scarlet/LocalDevVPN/StikDebug/TrollStore **never** auto-whitelisted.

### Build
`swift test` → `swift build -c release --product wqguard-cli` → `./scripts/ipabuild.sh --clean -o build/WQGuard_v1.3.6.ipa`. CI: `.github/workflows/ci.yml` (macOS-14/15 build & test + packaging).

---

## 3.2 `airlift-main` — AirTraffic/Books sandbox escape (macOS-side PoC)

**17 files** · MIT © 2026 Johnny Franks · two implementations: `cleanroom/` (current) + `archive/original/`

### Purpose
**macOS-side proof-of-concept sandbox escape for iOS 27.0 via Apple's AirTraffic (Books/media sync) service.** Runs entirely from a paired Mac (USB/Wi-Fi), **no iOS app installed**. Creates **one fresh canary file** outside AirTraffic's Media area (default `/var/tmp/cl-canary-<random>.bin`), reads it back byte-for-byte through AFC, then deletes it. Scope: *"the media service crosses that file boundary; it does not mean kernel access or control of the whole phone."*

**Confirmed fresh-file-write paths on iOS 27.0 RC `24A435`:** `/var/mobile`, `/var/mobile/{Documents,Library,Library/{Preferences,Caches,SpringBoard,SMS,Safari}}`, `/var/mobile/Containers{,/Data/Application,/Shared/AppGroup}`, `/var/tmp`. PoC runs on `24A437` / iPhone 18 Pro (`iPhone19,2`). A path to the MobileGestalt plist has **not** been shown.

### Structure
```
airlift-main/  Makefile (delegates to cleanroom), LICENSE, trollface.svg in archive
├── cleanroom/            current, independent reimplementation
│   ├── Makefile          xcrun clang -fobjc-arc -O2 → single `host` binary
│   ├── poc.py (169 L)    orchestrator
│   └── host.m (494 L)    AFC + streaming_zip_conduit + AirTrafficHost
└── archive/original/     original PoC
    ├── Makefile          build/device_helper + build/airtraffic_host
    ├── airlift.py (533 L)  interactive device picker (xcrun devicectl)
    └── Sources/  airtraffic_host.m (201 L), device_helper.m (888 L),
                  airlift_target.h (tested builds + name prefixes)
```
`cleanroom` README disclaimer: *"'cleanroom' refers to a separate implementation. It does not claim the vulnerability was discovered without studying earlier AirLift code."* Original supports `--target` (default `/var/mobile/Library/SpringBoard`), includes a **Books preimage snapshot/restore** system (tracked `Books/Books.plist`, `Books/Sync/Books.plist`, `Books/Sync/Upload.plist`, `Books/Sync/Database/OutstandingAssets_4.sqlite{,-shm,-wal}` + dirs) so user Books content is preserved. Target gate: iPhone; tested `27.0/24A435`, `27.0/24A5390f`. Cleanroom hardening: generated-name validation (`cl-src-`/`cl-link-`/`cl-read-` + shared 20-hex token), canary ownership check before deletion, build gate **exactly iOS 27.0 `24A437` + iPhone**, USB-only search, results as `AIRLIFT_RESULT={json}` on **stderr** (AirTrafficHost blocks stdout in the sync process).

### Mechanical operation (7 stages)
1. **`poc.py make_archive`:** stored ZIP with `META-INF/com.apple.ZipMetadata.plist` (`Version: 2`), dirs `a/ a/b/c/ var/ var/tmp/`, a **relative symlink** `a/b/c/jump → ../../../var/tmp` (Unix mode via Apple extra field `0x5A53`, *contained while still inside the extraction dir*), `payload` = canary. Apple's `com.apple.streaming_zip_conduit` accepts it because the link resolves inside the extraction tree at extract time.
2. **`stage` (host.m):** validates preflight, opens `com.apple.afc` session (AMDevice* APIs, pairing validation, secure IO context), starts `com.apple.streaming_zip_conduit`, sends `{MediaSubdir: source}` plist + raw ZIP bytes, verifies `source/a/b/c/jump` + `source/payload` via AFC, creates `Books/`, `Books/Sync/`, writes `Books/Sync/Books.plist`.
3. **Books.plist** contains three rows whose **`Persistent ID`s are path-traversal strings:**
   - `../../<source>/a/b/c/jump` → move the symlink into Media
   - `../../<source>/payload` → move the canary through the now Media-relative link into `/var/tmp`
   - `posixpath.relpath('/var/tmp/<leaf>', '/var/mobile/Media/Airlock/Book')` → move it back into Media
4. **`sync` (AirTrafficHost):** `ATHostConnectionCreate` → wait `SyncAllowed` → `SendHostInfo` (fake iTunes 13.7.0.161, `SyncedDataclasses: ["Book"]`) → `SendSyncRequest` → wait `ReadyForSync` → `SendMetadataSyncFinished` → read `AssetManifest`, verify all three AssetIDs present with `IsDownload` → three `ATHostConnectionSendAssetCompleted(id, "Book", destination)` calls 900 ms apart.
5. **On-device chain:** `com.apple.streaming_zip_conduit` → `com.apple.afc` → `com.apple.atc`/AirTrafficDevice → Books sync client → `ATLegacyAssetLink` → `ATAirlock` → `NSFileManager`. Vulnerable logic in **`-[ATAirlock processCompletedAsset:]`**: source = `/var/mobile/Media/Airlock/Book/<asset.identifier>` (unchecked, accepts `..`), destination = `stringByStandardizingPath` of `/var/mobile/Media/<asset.path>` with only a **string-prefix check** (`hasPrefix:@"/var/mobile/Media/"`) — it doesn't verify where symlinks actually resolve; then `moveItemAtPath:toPath:`.
6. **`finish`:** polls AFC for readback (≤60×250 ms), compares bytes to canary, checks canary ownership through the moved link, deletes leaf/link/readback/source tree/`var/tmp` scaffolding, restores Books preimage, reports `{bytesMatch, cleanupComplete, failures, …}`. `exactBytesRecovered: true` + `cleanupComplete: true` = success; on failure leaves a `recoveryFiles` dir.

### Build/run
Mac with Python 3 + Xcode, paired iPhone on USB.
```sh
make            # → make -C cleanroom
xcrun clang -fobjc-arc -O2 -Wall -Wextra -framework Foundation \
  /System/Library/PrivateFrameworks/MobileDevice.framework/MobileDevice \
  /System/Library/PrivateFrameworks/AirTrafficHost.framework/AirTrafficHost \
  cleanroom/host.m -o host && codesign --force --sign -
xcrun devicectl list devices
python3 cleanroom/poc.py --device YOUR_UDID     # exit 0/1, JSON result
```
Original: `make && ./airlift.py [--target /path] [--device UDID] [--verbose]`.

### Tone
"Proof of concept for developers and security researchers… if you are worried about burning bugs for clout — there are always more bugs" (trollface SVG in archive).

---

## 3.3 `property-lister-main` — SQLite/plist extraction utility

**16 files** · MIT © 2023 Ivan Sincek · v3.3 · upstream `github.com/ivan-sincek/property-lister` · tested Kali Linux 2024.2 · "Made for educational purposes." Windows not supported (needs `plistutil`).

### Purpose
*"Extract and convert property list files from SQLite database files and from other property list files."* The **step-1 data-extraction tool** in the author's iOS pentest workflow (same author as `ios-penetration-testing-cheat-sheet` in the parent workspace).

### Packaging
`pyproject.toml`: setuptools ≥75.3.0, `requires-python >=3.10`, classifier `POSIX :: Linux`. Runtime deps: `biplist>=1.0.3`, `colorama>=0.4.6`, `termcolor>=2.4.0`. Console script: `property-lister = "property_lister.main:main"`. External: **`plistutil`** (Kali: `apt-get -y install plistutil`; macOS: `brew install libplist`). CI: build + `--help` smoke test (ubuntu/macos × py3.10/3.x) + CodeQL.

### Architecture (all files read)
```
main.py (41 L)  Stopwatch → validate_args → banner → extractor.run() →
                "Files created: N" / "No results" (removes empty out dir)
utils/
├── validate.py (131)  custom argparse (overridden print_help/error);
│                      mutually-exclusive required -db/--database | -pl/--property-list;
│                      required -o/--out; optional -ds/--directory-structure;
│                      dirs walked recursively → general.File(path, relative_dir);
│                      single file forces -ds off; overwrite prompt on out dir
├── extractor.py (100) CORE:
│   Extension enum: .txt .blob .plist .xml .plist.xml
│   DB mode → __dump_and_extract():
│     sql.read(db) = sqlite3 iterdump() full text → <name>.txt
│     regex-scrape hex blobs (?<=,X')[\w\d]+ (multiline, i) → <name>.blob.N
│       (unhexlified) → recursively __extract each as internal plist
│   plist mode → __extract(path, internal=False) per file:
│     subprocess plistutil -f xml -i "<file>" (shell=True)
│     if output matches <plist…</plist> → write .plist.xml (internal) or
│       .plist.xml chain for top-level
│     biplist.readPlist → for every biplist.Data value in a dict:
│       readPlistFromString → write .plist.N + RECURSE
│       (property-list-inside-property-list), delete internal temps
├── sql.py (21)    sqlite3.connect + iterdump() joined → (text, error)
├── plist.py (16)  subprocess.run(f'plistutil -f xml -i "{file}"', shell=True)
├── file.py (73)   validate/validate_silent (readable + non-empty),
│                  silent text/binary writers, unique() (" (n)" on collision),
│                  build(out, file, ext, append)
├── directory.py (110) create/remove (rmtree), exists/validate/abspath,
│                  recursive list_files (deduped), count_files, overwrite prompt
├── general.py (37) File dataclass (path, relative_directory), timestamps,
│                  print_error/green/yellow (colorama + termcolor)
├── config.py (17)  APP_VERSION = "v3.3" + ASCII banner
└── array.py (8)    order-preserving unique()
```

### CLI & outputs
```bash
property-lister -db Cache.db -o results_db          # plists embedded in SQLite
property-lister -db Payload -o results_db           # unzipped IPA dir (recursive)
property-lister -pl Info.plist -o results_pl        # plist file(s)
property-lister -pl Payload -o results_pl -ds       # preserve dir structure
```
Outputs per input: `<file>.txt` (SQL dump), `<file>.blob.N` (extracted blobs), `<file>.plist.xml` (XML conversion), `<file>.plist.N` (nested plists inside `biplist.Data`). Prints created files + elapsed time; deletes out dir if nothing found.

### Pentest workflow role
Pull `Cache.db` over SSH (`scp root@…:/var/mobile/Containers/Data/Application/…/Library/Caches/…/Cache.db`) or unzip a target IPA → run against `Payload` → then use the author's cheat-sheet to search converted plists for session tokens/credentials/config. A **bulk plist-decoder for offline artifact triage** — not a scanner, not an exploit.

---

## Cross-comparison & relationships

| Repo | Type | Lang | License | Core mechanism |
|---|---|---|---|---|
| WQGuard | Defensive audit suite + CVE shields | Swift (zero deps) | MIT | Read-only 4-layer pipeline; Accept-Encoding downgrade + 403 circuit-break for unsolicited `br` |
| airlift | Exploit PoC (macOS↔iOS) | ObjC + Python | MIT | ZIP symlink + Books.plist Persistent-ID traversal through `ATAirlock` string-prefix check |
| property-lister | Artifact extractor | Python | MIT | `plistutil` + `biplist` recursive nested-plist extraction from SQLite dumps |

**Documented links:**
- **WQGuard ↔ `worse_query`/`bad_query` (siblings):** WQGuard's README, USAGE_GUIDE, and SECURITY.md **explicitly anatomize both PoCs** (Stage 1 `fsgetpath` inode brute-force = `pathleak`; Stage 2 containermanagerd symlink confused-deputy `Class=7/Part=3/flags 0x80…`) as the chain it *detects against* while guaranteeing it never embeds them ("no `worse_query`, no `bad_query`, no `fsgetpath`"). Its signature catalog (`SYM_FSGETPATH`, `SYM_QUERY_CREATE`, `XPC_CONTAINERMANAGERD`, `TUPLE_OBFUSCATED_EXPLOIT`) is essentially a detector for those two repos' code. The "WQ" in WQGuard derives from *worse_query*, **not** from `WQToolkit` (zero references to WQToolkit anywhere).
- **WQGuard ↔ CVE repos:** same CVE (shields mitigate CVE-2026-111497; `EXP-04:BrotliSupplyChain` flags apps bundling vulnerable `libbrotli`); its 13-CVE radar also tracks `CVE-2026-112611` from `iOS27-Research-Exploits`. No textual cross-references — thematic.
- **WQGuard ↔ airlift:** no textual link; thematic overlap only — WQGuard's radar covers `PoC:BookRestore`/`BLDatabaseManager.sqlite`/bookassetd-adjacent primitives, the same subsystem family airlift abuses (Books sync → `ATAirlock`).
- **property-lister:** no links to the others; shares its author with `ios-penetration-testing-cheat-sheet` (parent workspace).
