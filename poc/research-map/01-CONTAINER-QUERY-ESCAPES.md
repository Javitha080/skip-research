# 01 — Container-Query Sandbox Escapes: `worse_query` & `bad_query`

Two proof-of-concept iOS apps by the same author (Taj C / "forcequit", `forcequitOS`) abusing Apple's **private `containermanager` query API + sandbox extensions**. Both produce in-process sandbox-extension handles for arbitrary filesystem paths from an ordinary signed app — **no kernel bug, no jailbreak**.

---

## 1.1 `worse_query-main` — the successor (symlink technique)

**Files:** README (21 L), LICENSE (**GPLv3**), Xcode project, 10 source files · bundle `cc.forcequit.worse-query` · deployment target **iOS 26.0** · team `K976G5HK7K` (hardcoded)

### README claims
"A sandbox escape for iOS 26.0 - 26.7.2 / 27.2", "proof-of-concept for developers", **"the direct successor to bad_query and essentially replaces it"**, requires setting up an App Group. Reachable: `/var/containers/Data/System` (27), `/var/containers/Shared/SystemGroup/*` (27), `/var/mobile/Containers/Data/Application/*`, `.../InternalDaemon/*`, `.../PluginKitPlugin/*`, `/var/mobile/Containers/Shared/AppGroup/*`. Footnote: *"This is not relevant to a jailbreak and never will be."*

### Xcode settings (verified from `project.pbxproj`)
| Setting | Value |
|---|---|
| Entitlements | `com.apple.security.application-groups` = `[group.cc.forcequit.worse-query]` — **only** entitlement |
| Deployment target | 26.0 (target-level; project-level 27.0) |
| Team / style | `K976G5HK7K`, Automatic signing, `REGISTER_APP_GROUPS = YES` |
| Bridging header | `worse_query.h` + `pathleak.h` |
| Frameworks phase | **empty** — containermanager dylib opened at runtime |
| Sources | `PBXFileSystemSynchronizedRootGroup` (folder-synced; every file compiles) |

### Core mechanism — `worse_query.m` (148 L)

**Dynamic loading:**
```c
dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL)
```
From handle: `container_query_create`, `container_query_set_class`, `container_query_set_group_identifiers`, `container_query_operation_set_flags`, `container_query_operation_set_part`, `container_query_get_single_result`, `container_query_free`, `container_copy_sandbox_token`.
From `RTLD_DEFAULT`: `sandbox_extension_consume` (`int64_t (*)(const char*)`), `sandbox_extension_release`.
Missing symbols ⇒ `-2` ("unsupported OS").

**Query construction** (`int64_t worse_query(NSString *target, NSString *group, bool alt_flags, bool create_dir)`):
1. `query_set_class(query, 7)` — *"class 7 (appGroup), which goes to containermanagerd"*
2. identifier = `xpc_string_create(group.UTF8String)` → `container_query_set_group_identifiers` — the attacker's **own** App Group (`group.cc.forcequit.worse-query`)
3. `query_set_part(query, 3)` — *"part 3 is Library/Caches"*
4. Flags: `alt_flags ? 0x0000000800000000ULL : 0x0000008000000000ULL` — *"Accessing App Group containers on iOS 26.x needs different flags"*. Swift chooses: `path.contains("/var/mobile/Containers/Shared/AppGroup") && majorVersion == 26` ⇒ alt

**The symlink trick — the actual escape (lines 110–131):**
1. Pre-check: `create_dir == false` → `lstat(target)` must succeed, else `-255`
2. Resolve own App Group root via `[NSFileManager containerURLForSecurityApplicationGroupIdentifier:group]` (nil ⇒ `-1`); compute `.../Library/Caches`
3. `[files removeItemAtPath:caches]` → `createSymbolicLinkAtPath:caches withDestinationPath:target` (fail ⇒ `-4`)
4. `query_get_single_result(query)` — **containermanagerd resolves "part 3" (Library/Caches) through the attacker's symlink**, returning a result object for the *target* path (NULL ⇒ `-5` "Query rejected")
5. `token = container_copy_sandbox_token(result)` (kernel refuses ⇒ `-6`)
6. `handle = sandbox_extension_consume(token)` → live sandbox-extension handle for the arbitrary target
7. Cleanup: `query_free`, `free(token)`, `dlclose`, `clean_symlink()` (deletes symlink, recreates real `Library/Caches`)

`worse_query_release(handle)` → `sandbox_extension_release(handle)`.

**Error map (used verbatim by UI):** `-1` no group access · `-2` dlopen/dlsym fail · `-3` query create fail · `-4` symlink fail · `-5` query rejected · `-6` kernel refused token · `-255` target doesn't exist.

> **Key insight:** no kernel bug — abuse of `containermanagerd`'s path resolution (symlink planted in a container the app legitimately owns) to *mint* a sandbox extension for an arbitrary path, then consume it in-process.

### `pathleak.m` (72 L) — inode-brute-force enumeration
`NSArray<NSString*> *pathleak(NSString *path, uint64_t max_inode)` — *"The dumbest arbitrary path enumeration"*, faster NSString rewrite of `bad_query_list`:
1. `statfs(dir)` → `fsid_t`, capture directory prefix
2. For `inode = 1..max_inode`: `fsgetpath(buffer, PATH_MAX, &fsid, inode)`; keep results that start with the prefix **and** have exactly one further path component (immediate children only)
3. Comment: brute-forcing inodes is *"dramatically faster than brute-forcing UUIDs"*; derive `max_inode` from a new file's `st_ino`

`ContentView.leakPaths()` implements this: writes `.baseline_<UUID>` into tmp → `stat()` for `baselineInode` → delete → `pathleak(filter, baselineInode)` → for each path, `consumeExtension(path)` → if handle > 0, read xattr **`com.apple.containermanager.identifier`** (512-B `getxattr`) → print `bundleID: path` → `releaseExtension`. Comment: *"Reliable, but insanely slow"*, runs on main thread after `asyncAfter(+0.1)`.

`listPaths()` ("parentdir"): consumes an extension for the parent path → `contentsOfDirectory(at:…)` filtering directories → same xattr read. *"Only works on directories that can get a parent directory extension (AppGroup and System on 27.x)."*

### Other files
- **`ContentView.swift` (214 L):** target field (default `/private/var/mobile/Containers/Shared/AppGroup/`), Consume/Release buttons (single global `sandboxHandle`), `ShareLink` ("Share Contents" — share sheet on a file URL = read/exfil demo), two enumeration buttons, log pane. Hardcoded group **twice** (lines 181, 183); `create_dir` always `false`.
- **`Console.swift` (50 L):** `dup(STDOUT_FILENO)` → `dup2(pipe, …)` → `setvbuf(_IONBF)` → handler echoes + appends to `@Published output`; banner `"hello world (again)"` (callback to bad_query's `"hello world"`).
- **`worse_queryApp.swift`:** `@main`, `WindowGroup { ContentView() }`.

### Build/run
Xcode 27, change `DEVELOPMENT_TEAM` (hardcoded `K976G5HK7K`) and App Group (string in entitlements **+ twice in ContentView.swift** — all three must match). On-device run. No jailbreak, no extra entitlements.

### Security observations
- Hardcoded: group/bundle/team IDs, magic flags `0x800000000`/`0x80000000`, class `7`, part `3`, default target, xattr name.
- Symlink is live only between create and `clean_symlink` — the *token* survives cleanup, so the window only matters for the query itself.
- App **deletes/recreates its own `Library/Caches`** — destructive to its own group container contents.
- `xpc_string_create`'s object never `xpc_release`d (leak; bad_query does release).
- One active sandbox handle at a time in the UI.
- No version gating in exploit code — iOS differences handled only by the `alt_flags` heuristic (iOS 26 + AppGroup path) and dlsym/query failures elsewhere.
- README's "not relevant to a jailbreak" matches the code: yields only in-app read/write handles, no root/kernel execution.

---

## 1.2 `bad_query-main` — the predecessor (path-traversal technique)

**Files:** README (19 L), Xcode project, 7 source files · **no LICENSE** · bundle `cc.forcequit.bad-query` · deployment target **iOS 18.0** · same team `K976G5HK7K`

### README claims
"A sandbox escape for iOS 26.0 - 26.6.1 / 27.0b4", "proof-of-concept for developers and **not anything meaningfully usable at the moment**". Same path list as worse_query with `/var/mobile/Containers/Shared/AppGroup/*` annotated **"(Requires App Group sacrifice on iOS 26)"**. Footnote: *"This might also work on iOS 18 but I haven't tested literally at all so ymmv"* (aligns with the 18.0 deployment target).

### Core mechanism — `bad_query.c` (178 L)

**Dynamic loading:** same `dlopen` + 8 symbols **plus one extra worse_query no longer uses:**
`container_query_operation_set_part_domain` (`void (*)(void*, const char*)`).

**Two routes** (`int64_t bad_query(char *path, bool create, char *group_identifier, bool is_group)`):

**Route 1 — `group_identifier == NULL` (the route the shipped demo UI actually uses):**
1. `query_set_class(query, 13)` — *"Class 13 (MCMSharedSystemDataContainer) routes to containermanagerd_system"*
2. identifier = `xpc_string_create("systemgroup.com.apple.mobilegestaltcache")` — MobileGestalt's SystemGroup
3. `query_set_part(query, 3)` (Library/Caches base)
4. **Path traversal:** `asprintf(&part, "../../../../../../../..%s", path)` → `container_query_operation_set_part_domain(query, part)` — literal is **23 chars, 7 slashes ⇒ 8 `..` segments** (8 levels up from the SystemGroup's Library/Caches). Comment: *"Oldest trick in the book. Basic path traversal."*

**Route 2 — `group_identifier != NULL` (App Group route):**
1. `query_set_class(query, 7)` — *"Class 7 (MCMSharedDataContainer) routes to containermanagerd"*
2. identifier = supplied group id, part 3, then `asprintf(&part, "../../../../../../../../..%s", path)` — **26 chars, 8 slashes ⇒ 9 `..` segments**; *"We have to go one level higher to get to / from an App Group"*

**Flags:** `is_group ? 0x0000000800000000ULL : 0x0000008000000000ULL` — *"To access App Groups on iOS 26, you have to use different flags, this doesn't apply on 27"*.

**Then:** `query_get_single_result` (NULL ⇒ `-3` "Outside of sandbox") → `container_copy_sandbox_token` (NULL ⇒ `-4` "Kernel refused") → `sandbox_extension_consume` → handle. Cleanup: `free(part)`, `xpc_release(identifier)`, `query_free`, `dlclose`. Pre-checks: non-absolute ⇒ `-255`; `!create && lstat` fails ⇒ `-254`.

> **Key difference vs worse_query:** bad_query needs **no symlink** — it asks containermanagerd to resolve a relative `part_domain` (path traversal to `/`) so the query itself targets the arbitrary path.

**`bad_query_list(char *path, int64_t max_inode)` (lines 147–178):** ancestor of `pathleak`. *"This still works on 27.0b5… can't access parent directories (most of the time)… enumerates all directories in a given path, so you can get all container UUIDs, read their container metadata to get their bundle ID, and derive that entirely on-device without a computer."* Implementation: `statfs` → fsid → `fsgetpath` loop `ino=1..max_inode`, 1200-B buffer, strips leading `/private/` (`/private/var/…` → `/var/…`), keeps direct children, accumulates via `realloc` starting 65536 doubling, newline-separated.

### `ContentView.swift` (135 L) — demo UI
Header: *"This app is just a basic demo and doesn't show everything bad_query can do, I just threw it together for testing when I first figured out the exploit."*
- Default path: **`/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist`**
- `consumeExtension(path)` calls `bad_query(&pathC, false, nil, false)` — **always class-13 MobileGestalt route, group_identifier = nil**. So the App Group entitlement isn't exercised by the shipped demo — README's "App Group sacrifice" refers to library capability, not this UI.
- `replace(source:)`: imports a `.propertyList` via `fileImporter`, then **overwrites the MobileGestalt cache plist** — logs *"wrote replacement successfully, reboot to apply!"* (MobileGestalt cache poisoning → device config change after reboot). **However `showingImporter` is never set `true`** → the fileImporter never presents → `replace()` unreachable as shipped. Likewise **`remove()` (delete the plist) is dead code**. Error domain: `"sbhaxx"`. Log seed: `"it's sandbox time"`.

### Build/run
Xcode 27 project, deployment 18.0 (builds iOS 18+, claims 26.0–26.6.1/27.0b4 tested). Set own team; App Group needed only if passing a `group_identifier` (shipped demo doesn't). No LICENSE in repo (worse_query is GPLv3).

---

## 1.3 Head-to-head: predecessor vs successor

**Confirmed by code:** worse_query's README calls bad_query its "direct successor… essentially replaces it"; source says *"So, who's ready for round two?"*; `pathleak.m`: *"This is just a rewrite of bad_query_list"*; `Console.swift`: `"hello world (again)"`.

| Dimension | bad_query (earlier) | worse_query (successor) |
|---|---|---|
| Core language | plain C (`bad_query.c`) | Objective-C (`worse_query.m`, NSString/NSFileManager) |
| **Escape primitive** | **Path traversal** via `container_query_operation_set_part_domain` with `../../../../…` (8 or 9 levels) | **Symlink substitution** of own App Group `Library/Caches` → target; no `set_part_domain` at all |
| Own App Group required at runtime | Not for the demo (class 13 / MobileGestalt route) | **Yes** — hardcoded group, README mandates setup |
| Container classes | 13 (`MCMSharedSystemDataContainer` → `containermanagerd_system`) and 7 | only 7 (→ `containermanagerd`) |
| Enumeration | `bad_query_list()` → `char*` newline string, 1200-B buffer, `/private/` normalization | `pathleak()` → `NSArray`, PATH_MAX buffer + `listPaths()` parentdir method |
| iOS-specific flags | caller-supplied `is_group` bool | computed in Swift: iOS 26 + AppGroup path ⇒ alt |
| Version claim | 26.0–26.6.1 / 27.0b4 ("might work on 18", untested) | 26.0–26.7.2 / 27.2 |
| Deployment target | 18.0 | 26.0 |
| Demo extras | MobileGestalt overwrite (unreachable: `fileImporter` never presented; `remove()` dead) | inode enumeration + bundle-ID mapping via `com.apple.containermanager.identifier` xattr |
| License | **none** | GPLv3 |
| Bundle id | `cc.forcequit.bad-query` | `cc.forcequit.worse-query` |

## 1.4 README claims vs code reality

- **Reachable-path lists:** not enforced anywhere — empirical results of what `containermanagerd` accepts for class 7/13 with those flags; worse_query's iOS-27-only entries have no version check in code.
- **bad_query "App Group sacrifice on iOS 26":** capability exists (route 2) but shipped UI never passes a group → not demonstrated.
- **bad_query "not meaningfully usable":** true — write demo unreachable (`showingImporter` never toggled), `remove()` dead code.
- **worse_query "requires an App Group":** true and load-bearing (`containerURLForSecurityApplicationGroupIdentifier:` nil ⇒ `-1`); group id hardcoded in two places beyond the entitlements file.
- **"Not relevant to a jailbreak":** consistent — both only yield in-process sandbox-extension handles, no root/kernel execution.
- **README "27.0b4" vs code comment "still works on 27.0b5"** — minor one-beta inconsistency.
- **Version gating:** none except worse_query's `majorVersion == 26` flag heuristic; claimed ranges rely on dlsym/query behavior, not code checks.

## 1.5 Relationship to the wider collection

- **Origin of the `worse_query` primitive** packaged in the parent workspace's `WQToolkit` (open, far more capable: cross-app R/W, MobileGestalt patching, injection, backup) and `filza-wq` (Filza + `FilzaApplySandboxExt.dylib` — same class-7 symlink technique).
- **Class-13 MobileGestalt route** in bad_query = the direct ancestor of WQToolkit's MobileGestalt cache read/patch feature.
- Same author ecosystem (`forcequitOS` / Taj C), with `WQGuard` (defensive, in this workspace) as the counterpoint — see [03](03-DEFENSE-AND-TOOLING.md).
- **Activation Lock relevance:** these are the on-device *access* layer — stock-device read/write of system containers (config profiles, MobileGestalt cache, other apps' data) without jailbreak — Tier 2 in the research map ([04](04-ACTIVATION-LOCK-RESEARCH.md)).
