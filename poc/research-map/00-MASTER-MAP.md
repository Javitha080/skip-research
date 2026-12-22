# Master Map — `poc` workspace (iOS exploit & defense collection)

Workspace: `poc` · **8 repositories** · surveyed 2026-12-09 · companion to the parent `research/researcher-collections` collection (its docs at `../../research/researcher-collections/research-map/`)

## 1. What this collection is

A tighter, more operational collection than the parent workspace: **working exploit primitives, their defensive countermeasures, and supporting tooling** — centered on the `forcequitOS` (Taj C) container-query escape ecosystem and the CVE-2026-111497 (Brotli) family:

| Function | Repositories |
|---|---|
| **Sandbox-escape PoCs** (container-query primitives) | `worse_query`, `bad_query` |
| **Exploit PoCs** (multi-CVE device-tested suite + kernel UAF doc + Brotli measurement) | `iOS27-Research-Exploits`, `iOS-kernel-UAF`, `CVE-2026-111497-PoC` (dup) |
| **Defense & tooling** (audit app + CVE shields + artifact extraction) | `WQGuard`, `airlift`, `property-lister` |

## 2. Complete inventory

| # | Repository | Function | Lang | Key content | Detail doc |
|---|---|---|---|---|---|
| 1 | `worse_query-main` | Sandbox escape (successor) | Swift/ObjC | Symlink confused-deputy via `container_copy_sandbox_token` (class 7, part 3); `pathleak` inode enumeration; iOS 26.0–26.7.2/27.2; GPLv3 | [01](01-CONTAINER-QUERY-ESCAPES.md) |
| 2 | `bad_query-main` | Sandbox escape (predecessor) | Swift/C | Path traversal via `container_query_operation_set_part_domain` (8–9 `..` segments; class 13 MobileGestalt route); iOS 26.0–26.6.1/27.0b4; no license | [01](01-CONTAINER-QUERY-ESCAPES.md) |
| 3 | `iOS27-Research-Exploits-main` | Multi-CVE PoC suite | JS (JSBench) + C | CVE-2026-112705 (AVE2 NTL 20067 panic), CVE-2026-112611 (CoreGraphics ShadingType 5 OOB), CVE-2026-111497 (Brotli two-stage), +4 confirmed lines; iPhone 17 Pro / iOS 27.0.1 | [02](02-EXPLOIT-POCS.md) |
| 4 | `iOS-kernel-UAF-main` | Methods-only (no code) | none (stubs) | Prose research framework: Mach port UAF, allocator entropy, race windows, PAC; `c.*` files are 17-byte `// commented out` tombstones; CC0 + Telegram recruiting | [02](02-EXPLOIT-POCS.md) |
| 5 | `CVE-2026-111497-PoC-main` | Brotli measurement (dup) | C + Python | **Byte-identical copy** (SHA256SUMS match) of parent workspace repo → full doc at `../../research/researcher-collections/research-map/03-CVE-POCS.md` §3.3 | parent doc |
| 6 | `WQGuard-main` | Defense: audit + shields | Swift (zero deps) | Sideload security audit app + `wqguard-cli` + 5-client Brotli CVE shields; 140 files, 50 test suites/1,020 tests; MIT | [03](03-DEFENSE-AND-TOOLING.md) |
| 7 | `airlift-main` | Exploit PoC (Mac↔iOS) | ObjC + Python | AirTraffic/Books sync sandbox escape on iOS 27.0 — ZIP symlink + `ATAirlock` string-prefix bug; canary write to `/var/tmp`; MIT | [03](03-DEFENSE-AND-TOOLING.md) |
| 8 | `property-lister-main` | Artifact extraction | Python | SQLite→plist bulk decoder (`plistutil` + recursive nested-plist extraction); v3.3; MIT | [03](03-DEFENSE-AND-TOOLING.md) |

## 3. Cross-repo relationships

- **`bad_query` → `worse_query` → (WQToolkit/filza-wq in parent workspace):** explicit lineage. worse_query README: "direct successor to bad_query and essentially replaces it"; `pathleak.m`: "rewrite of bad_query_list"; `Console.swift`: "hello world (again)". The parent workspace's `WQToolkit` and `filza-wq` package the same worse_query primitive as products.
- **`WQGuard` is the defensive mirror of `worse_query`/`bad_query`:** its docs anatomize both exploits (Stage 1 `fsgetpath` inode brute-force, Stage 2 containermanagerd symlink confused-deputy `Class=7/Part=3/flags 0x80…`) while guaranteeing zero-exploit ("no `worse_query`, no `bad_query`, no `fsgetpath`"). Its signature catalog is a detector for those two repos' code. "WQ" = *worse_query*, not WQToolkit.
- **CVE-2026-111497 covered from three angles across both workspaces:** weaponized Node RCE (`research/researcher-collections`), Apple libcompression measurement (both workspaces, identical copy), SKVLENT C trigger variant (`iOS27-Research-Exploits`), plus the defensive shields (`WQGuard`) and advisory site (`../../research/researcher-collections/broccoli2shell-master`).
- **`iOS27-Research-Exploits` overlaps the parent workspace's AVETemporalPoC:** same CVE-2026-112705, different trigger values (20066/20067 vs 16463/16462 — different research campaigns/arrays) and delivery (JSBench JS vs native Swift app).
- **`airlift` ↔ WQGuard:** thematic only — WQGuard's radar tracks `PoC:BookRestore`/Books-sync primitives, the subsystem airlift abuses.
- **`property-lister` ↔ parent workspace:** same author (Ivan Sincek) as `ios-penetration-testing-cheat-sheet`.
- **Same-author ecosystem (forcequitOS/Taj C):** `bad_query`, `worse_query`, `WQToolkit` (parent), `filza-wq` (parent), with `WQGuard` (Kianuni) as the defensive counterparty.

## 4. Notable artifacts

| Artifact | Repo | Notes |
|---|---|---|
| `poc.png` (943 KiB) | iOS-kernel-UAF | Repo's only visual (crash/PoC screenshot) |
| `trigger_w13_first.bin` (22.5 MB) + `network_oob_read.sample.bin` | CVE-2026-111497-PoC | Duplicate of parent workspace copy |
| `Shields/` configs (5 proxy clients) + `brotli-guard.js` | WQGuard | Deployable defensive modules |
| `archive/original/` + `trollface.svg` | airlift | Original PoC implementation archived alongside cleanroom |

No compiled executables are committed anywhere (airlift/WQGuard build from source; `ipabuild.sh` produces the IPA).

## 5. Research threads

1. **Container-manager confused-deputy escapes** — two generations of the same primitive (path traversal → symlink substitution), plus inode-brute enumeration → [01](01-CONTAINER-QUERY-ESCAPES.md)
2. **Device-tested iOS 27 vulnerability research** — VideoToolbox, CoreGraphics PDF, Brotli — trigger → guarded execution → asm-level evidence → fixed-version attribution → [02](02-EXPLOIT-POCS.md)
3. **Defense in depth** — detection (read-only audit pipeline), mitigation (Brotli shields), artifact extraction (plist-lister) → [03](03-DEFENSE-AND-TOOLING.md)
4. **Cross-workspace synthesis for the stated research goal** → [04-ACTIVATION-LOCK-RESEARCH.md](04-ACTIVATION-LOCK-RESEARCH.md)

## 6. Document status — all complete

- [01 — Container-Query Sandbox Escapes](01-CONTAINER-QUERY-ESCAPES.md) — **complete** (source-level: worse_query.m, bad_query.c, pathleak, both UIs, pbxproj)
- [02 — Exploit PoCs](02-EXPLOIT-POCS.md) — **complete** (3 CVEs in SKVLENT suite + kernel-UAF stub analysis + duplicate cross-ref)
- [03 — Defense & Tooling](03-DEFENSE-AND-TOOLING.md) — **complete** (WQGuard engines/shields/brotli-guard.js, airlift 7-stage chain, property-lister utils)
- [04 — Activation Lock Research Map](04-ACTIVATION-LOCK-RESEARCH.md) — **complete** (combined with parent workspace)
