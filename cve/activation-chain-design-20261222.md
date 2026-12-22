# Activation Lock bypass chain design — 2026-12-22

Target: iPhone13,2 (A15), iOS 27.2.1 build 24B156, Unactivated, BrickState=true.
Question: out-of-the-box chain from the proven captive-portal foothold to a home screen,
using CVE-2026-145459 (backupd), CVE-2026-114015 (BoringSSL), the 10 new PoC drops, and
the workspace's existing activation research.

This document is the synthesis. It separates **proven** (evidence cited), **inferred**
(reasoning given), and **experiment** (must be measured).

---

## 1. The wall is one byte

Everything in `ACTIVATION-LOCK-RESEARCH.md` §L1–L6 (baseband ticket = the wall) applies only
to *forging a valid activation record*. The vphone control experiment (`docs/12-ios27-chain-plan.md`
§1.3, Chain H) proved the daemon never needs the record at all:

> `_dealwith_activation` writes DataArk `Activated` **and returns before record validation**
> when `-[DeviceType should_hactivate]` is true.

Fresh disasm of the shipped 24B156 `mobileactivationd` (`lab/disasm/hactivate_decide.asm`,
`devicetype_init.asm`, `syms-mad-24B156.txt`) reconstructs the full decision tree inside
`-[DeviceType init]` (ivar `_should_hactivate` at instance offset `0x15`):

**Enable (set 0x15 = 1):**
- device-model comparisons (`isEqualToNumber:` against two constants at `0x1003f9d90/0x1003f9da8`
  — internal/factory model IDs, unverified which) gated by ivar `0x16`
- fallback: **`GestaltHlpr getBoolAnswer:@"ShouldHactivate"`** — a MobileGestalt bool
  (`hactivate_decide.asm:90–96`)

**Disable (set 0x15 = 0):**
- boot-arg `disable-hactivation-ma=1` (boot-args parsed at `:98–148`)
- file **`/AppleInternal/Lockdown/.hactivateoff` exists** (`:157–164`)
- prefs `DisableHactivation` in domain `com.apple.mobileactivationd` (`:171–199`)

**Retail reality (measured offline):**
- `AppleInternal` appears **0 times** in the rootfs AEA mtree (`analysis/mtree_decoded.bin`,
  488,022 `# ./` headers) → `.hactivateoff` does not exist on 24B156 retail → that disable
  never fires; irrelevant either way.
- No `ShouldHactivate`-related file exists in the shipped template → the enable comes from
  the **MobileGestalt cache at runtime**, i.e. a writable plist.

So the whole activation bypass reduces to: **make `getBoolAnswer:@"ShouldHactivate"` return
true when `mobileactivationd` next initialises, then send one activation request.**

## 2. Who keeps each backing store (fresh evidence, 2026-12-22)

Extracted from the rootfs APFS image (`analysis/OS_141-10105-224.dmg`, 9.8 GB, volume
`RaveB24B156.D53gD53pOS`, opened with 7-Zip 26.06) — `System/Library/LaunchDaemons/*`,
664 plists → `D:\Pentesting\rea\tmp\opencode\ld_plists\`:

| Job | User (launchd plist, verbatim) | Consequence |
|---|---|---|
| `com.apple.mobileactivationd` | **`UserName = root`** | prefs domain + `mad/` writes are root's; mobile cannot touch them directly |
| `com.apple.backupd` | *(no UserName → launchd default **root**)* | confirms the blog's "highest permission" for 145459 |
| `com.apple.mobilebackup2` | `BackupAgent2 --lockdown --oneshot` | spawned only when lockdownd starts the service |
| `com.apple.mobilegestalt.xpc` (`MobileGestaltHelper`) | **`mobile`** (or `_mobilegestalthelper` under UserManagement flag) | the process that maintains the MG cache runs as **mobile** → the cache file is mobile-writable *(inference from helper uid; file itself unverified — experiment E1)* |
| `com.apple.nanobackupd` | `mobile` | irrelevant (watch backup) |

**mobileactivationd spawn semantics (same plist):** no `RunAtLoad`, no `KeepAlive`;
`MachServices = {com.apple.mobileactivationd, .lockdown}`; `POSIXSpawnType = Adaptive`;
`EnablePressuredExit = true`; `EnableTransactions = true`.
→ The daemon is **connection-scoped**: launchd spawns it on first mach connect and may
pressure-kill it when clients drop. **No root kill is needed to "restart" it — drop all
connections, let pressured exit reap it, and the next activation request spawns a fresh
process whose `DeviceType init` re-reads MobileGestalt.** (Live confirmation that it
actually exits when idle = experiment E2.)

**File ownership of the state store itself is still unverified:**
- `/private/var/mobile/Library/mad/` + `data_ark.plist` + `activation_records/` are
  **runtime-created** (0 hits in the shipped rootfs mtree; template only ships
  `Library/{AddressBook,Caches,Preferences,…}`) → almost surely root:wheel (root daemon
  creates them) but NOT proven.
- The AEA mtree carries only `type=/inode=/siblingid=` — **no uid/gid fields** (verified:
  entries like `Library type=dir inode=… nxattr=0`). 7-Zip's APFS reader exposes content,
  not catalog ownership. Live `stat` needs root → defer to post-stage-1.

## 3. Stage map — what is proven, open, and missing on 24B156

```
[0] captive sheet foothold .................. PROVEN  (AT1–AT5 live; AT6 live; AT7 = run-23
                                                       payload deployed, awaiting sheet reload)
[1] WebContent → sandbox escape ............. MISSING  (the one hard gap; see 3.1)
[2] exec as mobile .......................... depends on [1]
[3] flip ShouldHactivate + one request ...... routes A–D, see 3.2
[4] _dealwith_activation → Activated →
    lockdownd re-read → Setup exits → HOME .. PROVEN logic (vphone control experiment)
```

### 3.1 Stage 1 — WebContent → escape (the gap)

Survey result (2026-12-22, two independent passes):

- **No working iOS-27 WebContent→escape artifact exists in the workspace.**
- `CVE-2026-113897` (WebKit IPC/GPU validation) and `CVE-2026-112690` (WebContent break-out)
  — both fixed in **27.2**, i.e. NOT present on 24B156. Dead.
- DarkSword `sbx0_main_26.js` (WebContent→GPU, `iPhone_07.txt`) is the only real implementation
  of this exact link — **iOS 26.x only**, offsets placeholder, gated off for `_mmaj >= 26` →
  dead on 27 (`cve/darksword-assessment.md`).
- **The open set on 24B156 is the `web-sandbox-escape ×4` from APPLE-SA-150141** (all tagged
  `setup-web` in `cve/catalog.md`):
  | CVE | Component | Apple text |
  |---|---|---|
  | CVE-2026-132385 | App Store | remote leak of sensitive user information |
  | CVE-2026-132452 | WebKit Process Model | crafted web content discloses sensitive info |
  | CVE-2026-132520 | WebKit Storage | crafted web content → memory corruption |
  | CVE-2026-132521 | WebKit Storage | crafted web content → memory corruption |
  Advisory text only — **zero PoCs** (same state AT7 was in before `fix3b17ce.patch`).
- Stage-1 RCE input is in hand either way: **CVE-2026-145377** (AT7 primary, JIT-less paint-walk
  UAF, fix-site known) and **CVE-2026-145404** (workspace PoC: WebContent arb R/W + ASLR
  defeat + native call, JIT-dependent).

**Move:** run the proven patch-diff pipeline on 132520/132521 (and 132452) — commits.webkit.org
is reachable from this rig; that is exactly how AT7's fix site was obtained. 132520/132521
double as AT7 alternates.

### 3.2 Stage 3 — the four routes to the boolean

**Route A — MobileGestalt poison (preferred: no kernel, no root write to system paths)**
1. reach mobile exec (stage 1+2)
2. write `ShouldHactivate = true` into the MG cache plist
   (`/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/
   com.apple.MobileGestalt.plist` — exact path/ownership = E1) *(mobile-writable inferred
   from MobileGestaltHelper's uid)*
3. drop all mobileactivationd connections → pressured exit → dead daemon
4. fire one activation request over the existing USB RSD channel
   (`GetActivationStateRequest`/activate already answered pre-activation —
   `ACTIVATION-LOCK-RESEARCH.md` addendum, `rsd-sweep` evidence)
5. fresh spawn → `DeviceType init` → `getBoolAnswer:@"ShouldHactivate"` = true →
   `_dealwith_activation` writes `Activated`, skips L5/L6
6. lockdownd re-reads → Setup Assistant exits → home screen

Open questions = E1 (cache path/ownership/key presence), E3 (does MGd serve the key from
the file or compute it; does MGd itself need a restart), E2 (idle-exit behaviour).

**Route B — direct DataArk forge**
Write `ActivationState=Activated` into `/private/var/mobile/Library/mad/data_ark.plist`.
Cheap *if* mobile-writable (ownership unverified, §2), but `cve/activation-relevance.md` §9.3
records the caveat: *the vphone result needed a `should_hactivate` patch, not a DataArk write
alone* — the daemon may hold/rewrite state. Treat as a fallback or a Route A add-on
(write both: boolean + state file → survives reboot via the file).

**Route C — CVE-2026-145459 (backupd root RCE)**
Your pasted diff makes the bug precise: backupd compacted **untrusted files under
`Library/SMS/Attachments/` as SQLite** (`+ "Library/SMS/Attachments"`,
`+ "=scanning= Backing up file directly: %@"`, fixed 27.3.1 → live on 27.2.1;
backupd = root per launchd plist → "full-disk" claim confirmed).
Door status on THIS device, measured:
- `com.apple.mobilebackup2` → `InvalidServiceError: The device does not offer the requested
  service` on every pre-activation probe (`lab/snapshots/ld-startservice-matrix-20261214-145954.json:139`,
  `ld-services-20261210-224050.json`, `svc-backup-20261210-224141.json`) → **the USB
  "plug in at night" trigger is unreachable while Unactivated.**
- `backupd` itself IS running pre-activation (pid 282, `proc-enum-20261214-110350.json:317`).
- `com.apple.mobile.backup_proxy` also `offered: false`.

So Route C's realistic shapes:
- **C1 (post-stage-1):** mobile exec plants a crafted SQLite payload at
  `/var/mobile/Library/SMS/Attachments/…` (dir is mobile's home; runtime-created, ownership
  inferred), then finds backupd's *internal* trigger — its XPC/mach name is unknown because
  `backupd` is not pulled (ranged pull from the IPSW: `/System/Library/PrivateFrameworks/
  MobileBackup.framework/backupd`). If any internal caller can ask backupd to scan/compact
  on demand, that is root RCE without the lockdown door.
- **C2:** if the chain ever reaches a backup-able state, the nightly path applies as-is.
- Chicken-and-egg note: a *received* iMessage attachment is the blog's entry — unreachable
  pre-activation (no account/SIM); the plant direction (write the dir ourselves) is the only
  pre-activation-compatible input.

**Route D — kernel LPE → root → memory patch (the honest heavy route)**
Open kernel set on 24B156 (`cve/activation-relevance.md` §9.2/9.3): 132463 double free,
132460 int underflow (both remote/LAN), 132539 CoreIO OOB read (we are the USB host),
145399 AOP heap overflow, 132508 syslog. Zero PoCs — original research (ranged kernelcache
pull + patch-diff, the AT7 method at kernel scale).
Payoff mechanic worth noting: root does **not** need to touch the sealed system volume —
`task_for_pid` into the running `mobileactivationd` and patch `_should_hactivate` (ivar
`0x15`) or the `getBoolAnswer` return **in memory**. SSV stays intact, no file modification,
and combined with a DataArk write the state survives reboot.

### 3.3 CVE-2026-114015 — role: protocol oracle, not bypass

Mechanism (your source, matches the PoC in `CVE-2026-114015-main`):
`_boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs` skips a malformed leaf (index 0)
and accepts the rest of the chain — fix aborts (908 → 1084 bytes). Live on 27.2.1
(fixed 27.3.1). Present since ~2018.

What it is NOT: a validation bypass. `cve/activation-relevance.md` §5 already closed this —
the record must still pass L5/L6 *inside* `mobileactivationd`; transport control changes
nothing about signatures.

What it IS, concretely for this rig:
- We already own DNS for the phone; add ARP + the shipped Go proxy → **the device's own TLS
  to `albert.apple.com` etc. becomes readable/mutable** (its BoringSSL accepts our chain).
- That turns the activation protocol into a **live oracle**: watch exactly what
  `mobileactivationd` sends, what it fetches, and which local error code (L1–L6 table in
  `docs/12-ios27-chain-plan.md` §1.1) fires for each response we craft. Any *remote* config
  fetch that influences activation behaviour (unknown — nothing observed yet) becomes
  flipable; record-forging research stops being blind.
- Cost: one pcap + proxy run against a triggered activation attempt (daemon channel already
  live over USB/RSD, §3.2 Route A step 4).

## 4. Ranked experiments (puzzle hints, cheapest first)

| # | Experiment | Settles | Cost |
|---|---|---|---|
| E1 | Locate MG cache plist + `ShouldHactivate` key: search runtime paths from any mobile context (post-stage-1), or infer from `MobileGestaltHelper` sources/strings in the dyld shared cache pull | Route A step 2 viability | hours, offline (DSC already partially pulled: `analysis/dsc_hotd0g_hits2.txt` is a DSC string census) |
| E2 | Watch whether `mobileactivationd` exits when all clients disconnect (proc-enum before/after closing RSD) | "restart" without root | minutes, live, read-only |
| E3 | Does `getBoolAnswer:` serve `ShouldHactivate` from the plist file, and does `mobilegestaltd` cache it in memory (user of `mobilegestaltd`/MGd — find its launchd plist in the 664 already extracted)? | Whether file poison alone flips the answer | hours, offline first |
| E4 | Patch-diff **132520/132521** (WebKit Storage) on commits.webkit.org — same pipeline as `fix3b17ce.patch` | Stage-1 escape PoC | the main research line |
| E5 | Ranged-pull `MobileBackup.framework/backupd` + its `__text`/strings → internal XPC name + compact trigger | Route C1 door | hours |
| E6 | 114015 MITM run: proxy + ARP + trigger activation → pcap of the full exchange | Protocol oracle; any remote-config surprise | hours |
| E7 | APFS catalog uid for `private/var/mobile/Library` template (WSL apfs-fuse or a small python APFS walker) — `mad/` will still be unproven (runtime-created) | Route B viability | medium; low expected yield |
| E8 | Kernel: ranged-pull 24B156 kernelcache, diff 132463/132460/132460/132539 sites | Route D trigger | days — the heavy fallback |

## 5. Status of the parallel track (AT7)

Run-23 payload deployed and hash-verified (79,179 B, SHA-256 `419C6FFE…1AA28`); watcher B2
armed and waiting indefinitely. The phone has been silent since 14:49 (locked/off-network).
Next cycle: reload the sheet → read `arm1-st`/`arm-h2`/`frame2`/reentry rows → run-23
decision tree → death ⇒ crash-watch ⇒ AT7 verdict. AT7 remains **stage 0 RCE** for this
chain: its product is the WebContent exec that stage 1 must spring from.

## 6. One-paragraph summary

The baseband-ticket wall stands, but it is bypassed rather than climbed: one MobileGestalt
boolean makes `mobileactivationd` write `Activated` itself before it ever looks at a record.
The boolean's keeper runs as **mobile** (MobileGestaltHelper), the daemon that reads it is
**connection-scoped** (respawns fresh on the next request), and the request channel is
**already open** from the USB rig — so the chain reduces to *mobile exec → write one plist →
send one message*. Mobile exec is the only hard stage: no iOS-27 WebContent→escape artifact
exists yet, but the four `web-sandbox-escape` CVEs are open on 24B156 and their patches are
one commits.webkit.org diff away — the same move that produced AT7's fix site. 145459 is a
root-grade backup that needs an internal trigger (its USB door is measured shut), 114015 is
the microscope for the activation protocol, and the kernel set stays as the heavy fallback
whose payoff is a `task_for_pid` patch that never touches the sealed system volume.
