# Captive-sheet manual join + first CVE-2026-132521-A live run — 2026-12-27

Target: iPhone13,2 (A14), iOS 27.2.1 (24B156), `Unactivated` at Hello, phone `.108`
for the 16:18 run (16:46 join got `.169` — §9; MAC `94:5c:9a:8b:83:03`). Portal
PID 10752 / DNS PID 8508 serving on
`192.168.8.166` since Dec 26 20:18 (`portal-20261226-201806.jsonl`).

The α stage-1 page (`lab/tools/portal/pages/crash-132521.html`, served at
`/crash/132521`) **loaded and ran twice inside the pre-activation WebSheet and
each run ended with a new `com.apple.WebKit.WebContent.EnhancedSecurity` crash
report**. This note records the sequence, the limits of what can be read back,
and why the sheet died at 16:28.

---

## 1. 16:18 manual join — captive portal route is open again

The 16:00 auto-join attempt had been refused (`Unable to launch WebSheet because
this network has become captive, adding the Wi-Fi network to the 'do not join
again soon' list`, capture 6). The operator **manually joined `Dialog 4G 280`
at ~16:18:13–16:18:20**; the sheet presented `/portal` normally.

Phone clock = beacon `t=` parameter; host receipt is ~0.84 s ahead
(host clock skew). Portal JSONL rows 22–44:

| # | phone clock | host clock | request |
|---|---|---|---|
| 22 | – | 16:18:20.390 | GET `/hotspot-detect.html` (UA `CaptiveNetworkSupport-545.40.1 wispr`) → 200 |
| 23 | – | 16:18:21.940 | GET `/hotspot-detect.html` (WebSheet UA `iPhone OS 18_7`) → 302 |
| 24 | – | 16:18:22.898 | GET `/portal?cb=1798368501` → 200 |
| 26 | 22.189 | 16:18:23.035 | beacon `load` `portal-html` |
| 27 | 22.209 | 16:18:23.044 | GET `/cap` (capability probe) |
| 29 | 23.716 | 16:18:24.553 | beacon `crash-slot` `iframe-132521` (+1.527 s after portal-html) |
| 30 | – | 16:18:25.108 | GET `/crash/132521?cb=1798368503715` → 200 |
| 31 | 24.331 | 16:18:25.163 | beacon `load` `page:progression` |
| 33 | 24.382 | 16:18:25.212 | beacon `pre` `baseline-put-armed` |
| 34 | 24.384 | 16:18:25.214 | beacon `post` `baseline-put-returned` |
| 35 | – | 16:18:25.315 | GET `/portal?cb=1798368501` (same cb → WebKit crash-reload of the top frame) |
| 36 | 24.496 | 16:18:25.337 | beacon `load` `portal-html` (new page, same portal URL) |
| 38 | 24.509 | 16:18:25.353 | GET `/cap` |
| 40 | 26.011 | 16:18:26.850 | beacon `crash-slot` `iframe-132521` (new cb=1798368506011) |
| 41 | – | 16:18:26.870 | GET `/crash/132521?cb=1798368506011` → 200 |
| 42 | 26.054 | 16:18:26.893 | beacon `load` `page:progression` |
| 44 | 26.066 | 16:18:26.896 | beacon `pre` `baseline-put-armed` |

**Nothing after row 44.** No `getter`, `result`, `done`, `phase-error`, `post`
(after row 34) or further portal request appears in the JSONL (at that point 44
rows; file now 46 rows — rows 45–46 are 16:47:46 localhost `Python-urllib` tests;
rows 1–21 are pre-16:00 history).

## 2. Two WebContent crash reports

`pymobiledevice3 crash ls` (crashreportcopymobile) after the run:

| report | size | phone mtime |
|---|---|---|
| `/com.apple.WebKit.WebContent.EnhancedSecurity-2026-12-27-161825.ips` | 27,998 B | 16:18:25.606941 |
| `/com.apple.WebKit.WebContent.EnhancedSecurity-2026-12-27-161826.ips` | 21,122 B | 16:18:26.766590 |

(older `/com.apple.WebKit.WebContent.EnhancedSecurity-2026-12-19-191644.ips`
still present.)

Mapping to the beacon clock:

- run 1: `pre` 24.382 → `post` 24.384 → portal.html reloaded at 24.496 (top-frame
  crash-reload) → crash report #1 written 1.11 s later at 25.607.
- run 2: `pre` 26.066 → no `post` → crash report #2 written 0.70 s later at 26.767.
  The second crash happened between `pre` and `post` (inside `store.put()` or
  before the `post` beacon's image request left the process).

Run 2 differs from run 1 only in that `post` was lost; the first run's `post`
was 2 ms after `pre` and reached the server, the second run's `post` did not
(beacon images are async; a process death right after the getter task starts
can drop the in-flight image request — the same reason no `getter` beacon was
ever received even though the getter is the only path that calls `abort()`).

## 3. Interpretation (working hypothesis)

- The crash is **after** `store.put({value:new Array(1)}, 1)` returned
  (`post` beacon) and before `result`/`done`: exactly the transaction-start task
  in which `IDBTransaction::putOrAddOnServer` → `generateIndexKeyMapForValueIsolatedCopy`
  → `createIDBKeyFromValue` reads hole 0 of the sparse array → page getter runs
  → `tx.abort()` → `abortOnServerAndCancelRequests` →
  `operation->doComplete()` clears the perform lambda → captured
  `IDBObjectStoreInfo` (and its `indexMap` HashMap) freed → the range-for over
  `indexMap` resumes on freed memory (fix `ac2af825` `getDirectIndex`, rdar
  188301144).
- The getter's own `beacon("getter")` never arrives: it is created synchronously
  before `tx.abort()` and the crash follows within microseconds (in-flight image
  request dies with the WebContent process).
- After crash #1, WebKit re-fetched the top-level `/portal` URL (same `cb`)
  and re-injected the iframe (cb=26.011) — crash-reload worked once. After
  crash #2 there was **no** reload of `/portal` (0 further requests): WebKit
  stopped recovering, and a new `WebContent.EnhancedSecurity` PID 2740 existed
  at 16:20:17 (sandbox denials `vfs.disk-space`), then was idle-evicted by
  `symptomsd` at 16:23:27 (`COSMCtrl evictBackgroundApps`). This matches the
  operator's view: exploit page → disappears → white → black WebView content,
  with the WebSheet app (PID 2730) still alive and receiving touches
  (16:23:10–16:23:14).

Status: **vulnerability-triggered crash (not proven beyond "put-index getter path
→ crash")** — the 16:18 run was the old page (default `baseline` first), with no
control phase. A control sequence is now in the page (§6).

## 4. Crash report contents are not readable over AFC on this device

- `com.apple.crashreportcopymobile` and `com.apple.afc`: `stat`/listing work,
  0-byte files read, but `get_file_contents`/`fread` fail at pos 0 with
  `AfcException(<AfcError.UNKNOWN_ERROR: 1>, 'Failed to read from the file.')`
  for **every non-zero file** (new `.ips`, Dec-19 `.ips`, `/Setup-*.ips`,
  `/lockdownd-*.ips`, and a 4096-byte `/Downloads/downloads.28.sqlitedb`).
  `crash pull`/`crash parse`/`crash shell`/`crash flush` all ineffective;
  pulled `.ips` are 0 bytes. Treat crash-file reads as unavailable (data
  protection / BeforeFirstUnlock state, not crash-dir-specific).
- `crash ls` + AFC `stat` (size, mtime) still work and are the crash oracle.
- Exception type/signal can only come from `ReportCrash` syslog lines while a
  syslog capture is live. `ReportCrash` logs `<private>` for signature details
  (only `catch_mach_exception_raise_identity_protected [FULLCORPSE]`, corpse
  pid/process lines visible), so expect presence/timing confirmation, not a
  decoded backtrace.
- Capture 7 (syslog PID 6848, sniff PID 4280) started 16:19:49, i.e. after the
  16:18 crashes; no crash occurred during its window (only the symptomsd
  eviction at 16:23:27). **No `ReportCrash` lines for 16:18 exist.**

## 5. Why the phone left the network at 16:28:15 (screen sleep, not a crash)

Alpha7 syslog, 16:28:15.9–16:28:17.0:

| time | process | event |
|---|---|---|
| 16:28:15.924 | backboardd AttentionAwareness | `attentionLostTimeout 300.00000` (last touch 16:23:14) |
| 16:28:15.927 | SpringBoard | `<SBBacklightIdleTimer> sending idleTimerDidExpire` → `ScreenSleepController: beginning sleep for source IdleTimer`; backlight → Off; lock scene activated |
| 16:28:16.152 | configd CaptiveNetworkSupport | `UIAllowedNetworkingAppCheck: Networking App not in foreground`; `uiallowed: false` |
| 16:28:16.466 | configd CaptiveNetworkSupport | `WebSheet Complete, result=4` → `Offline (websheet: closed)` → `en0 - Offline` |
| 16:28:16.473 | configd CaptiveNetworkSupport | `__BUILTIN__: PresentUI result Temporary Failure (6)` → `CNPluginHandler en0: Failure (__BUILTIN__)` → `Temporarily disabling Wi-Fi (deny-listing)` |
| 16:28:16.468 | wifid CoreWiFi | `'Dialog 4G 280[d8:d8:66:4f:55:00]' to Autojoin-DenyListed due to Temporarily Disabled(0)` |
| 16:28:17.026 | configd CaptiveNetworkSupport | `CommandHandlerServer: Websheet pid 2730 died` |

Follow-on state:

- The Autojoin-DenyList entry expired at 16:38:16 (600 s, `removeExpiredDenyListedState`),
  deny list now empty.
- wifid still refuses auto-join: `AUTO-JOIN: Known network '<redacted>' is not
  allowed (error=(1 'Known network profile not suitable for auto-join'),
  security=wpa3-transition...)` every ~19 s to 16:39+ → **manual join required
  again**, same as 16:18.
- Phone `.108` unreachable by ICMP since 16:37:47; setup (PID 263), SpringBoard
  (37), ReportCrash (322) alive; WebSheet (2730) and its WebContent gone from
  the process list. No reboot/panic (InfraUptime monotonic until screen off).

**Operational rule for the next join:** the sheet lives only while the screen
is awake. The 300 s idle timer starts from the last touch — touch the screen at
least once every ~2 minutes (or keep it awake) or the same teardown repeats.
Also expect only one automatic crash-reload per sheet session.

## 6. Page change for the next live run (control phases first)

`lab/tools/portal/pages/crash-132521.html` default progression is now:

```
noindex -> noabort -> baseline -> twoindex -> spray
```

| phase | store | getter | expected on vulnerable 24B156 | expected if fixed |
|---|---|---|---|---|
| `noindex` | no index | armed, never invoked | `pre`→`post`→`result noindex:req-success:gf=0`→`result noindex:tx-complete:gf=0`, no crash | same |
| `noabort` | idx0 on "value" | fires, beacons `getter`, returns 1, **no abort** | `getter noabort-fired` → `result noabort:req-success:gf=1` → `result noabort:tx-complete:gf=1`, no crash | `gf=0`, complete |
| `baseline` | idx0 on "value" | fires, `tx.abort()` | crash after `pre`/`post` (as at 16:18) | `gf=0`, complete |
| `twoindex` | idx0+idx1 | fires, `tx.abort()` | 2nd entry iterated on freed map | `gf=0`, complete |
| `spray` | idx0+idx1 | fires, `tx.abort()`, 64×531 B 0xFF postMessage | 2nd entry 0xFF → `valueless_by_exception` → `std::terminate` (SIGABRT) if reclaim hits | `gf=0`, complete |

`?mode=<name>` selects a single phase (manual tests only; the portal iframe
appends `?cb=` only).

Why this order:

- `noindex` = same put of the same sparse-array value with no index key
  generation; proves the IDB delete/open/put path and the beacon pipeline do
  not crash by themselves.
- `noabort` = the decisive oracle: `gf=1` in a `result` note means the
  page-defined `Array.prototype` getter **was reached** during `put()`'s index
  key generation (the exact behavior the `getDirectIndex()` fix removes) and
  the transaction still completed without a crash.
- `baseline` then differs from `noabort` only by the `tx.abort()` inside the
  getter; a crash there is the CVE-2026-132521-A UAF/free path.

JS syntax checked with `node --check`. `portal.html` still has the uncommitted
`CRASH_PAGE = "132521"` edit.

## 7. Next checklist

1. Wake the phone, in Setup Wi-Fi **Forget This Network** for `Dialog 4G 280`,
   then re-join it fresh with the password (manual join). A plain re-join does
   not clear the cached `captive=[state=yes (bypass)]` profile — §9. Keep the
   screen awake (touch < 300 s; dim at 280 s, sleep at 300 s).
2. Alpha8 capture is live: started 16:50:04, ends ~17:50:04 (syslog PID 10480,
   sniff PID 10248). If it expires before the retry, start alpha9 before the
   join (`alpha8_launcher.py` pattern, dur 3600).
3. Watch `portal-20261226-201806.jsonl` for: `load portal-html` → `crash-slot`
   → `/crash/132521` → `load page:progression` → `pre noindex-put-armed` →
   `post noindex-put-returned` → `result noindex:req-success:gf=0` →
   `result noindex:tx-complete:gf=0` → `pre noabort-put-armed` → `post` →
   `getter noabort-fired` → `result noabort:req-success:gf=1` → ... →
   `pre baseline-put-armed` → `post baseline-put-returned` → (expected crash).
4. If baseline crashes: look for `ReportCrash` lines in alpha8 syslog and new
   `.ips` in `crash ls` (mtime) as the crash confirmation.
5. If `noabort` shows `gf=0`: the device is not exhibiting the vulnerable
   behavior on that path (reconsider candidate A vs C / page logic).

## 8. Evidence index

- `lab/logs/portal-20261226-201806.jsonl` rows 22–44 (last row 16:18:26.896).
- `C:\Users\Xe0n0\AppData\Local\Temp\alpha7\alpha7-syslog.txt` — 16:19:50 →
  (16:28:15 idle sleep / CNA close / deny-list; 16:38:16 deny-list expiry;
  AUTO-JOIN refusals; 16:39:47 appstored crash metadata line).
- `C:\Users\Xe0n0\AppData\Local\Temp\alpha7\alpha7-host.txt` — sniff: phone
  traffic stops after ~16:28; ARP probes unanswered after 16:37:47.
- Crash reports on device: `.../com.apple.WebKit.WebContent.EnhancedSecurity-2026-12-27-161825.ips`
  (27,998 B, mtime 16:18:25.606941), `...-161826.ips` (21,122 B, mtime
  16:18:26.766590) — unavailable via AFC read.
- `lab/tools/portal/pages/crash-132521.html` — updated default progression
  `noindex -> noabort -> baseline -> twoindex -> spray` (uncommitted).
- `C:\Users\Xe0n0\AppData\Local\Temp\alpha8\alpha8-syslog.txt` — live capture
  since 16:50:04 (ends ~17:50:04); `alpha8-host.txt` sniff.

## 9. 16:46:28 re-join — associated + DHCP `.169`, but CNA skipped the probe (cached `bypass`)

At 16:45:47 the operator woke the phone; it rejoined `Dialog 4G 280` on the old
`.108` lease, then at **16:46:28.587** roamed/associated as a user join
(`symptomsd ... roaming`, wifid 16:46:40.979 `User manual join ssid = <private> ...
joinReason = 13`; the known-network record for hash `3369093918` says
`assoc=16:46:28.587 +0530 (user)`).

- **DHCP:** 16:46:41.462 INIT/REBOOT requesting `.169` → 16:46:41.558 BOUND
  `192.168.8.169` /255.255.255.0, router `192.168.8.1` (`d8:d8:66:4f:55:00`)
  ARP OK, IPv4/DNS/DHCP published. **Phone is on the host LAN as
  `192.168.8.169`** (earlier "not on LAN" reading was wrong; `wpa2-personal` is
  just the link security on the `wpa3-transition` profile).
- **CNA refused to probe:** the cached known-network profile for `Dialog 4G 280`
  carries `captive=[state=yes (bypass), login=(null)]` (seen from 16:45:50.954,
  261 lines; earlier in the capture 16:20:38–16:45:56 it was `captive=[state=yes,
  login=(null)]`, 88 lines). Result:
  - 16:46:35.298 `SSID 'Di*********80' setting interface rank Never (cached captive network)`
  - 16:46:35.365993 **`en0: Not probing the Wi-Fi network (disabled by user)`**
  - 16:46:35.366636 `UIAllowedWiFiSettingsCheck: Wi-Fi Settings not in foreground`
  - 16:46:35/43 `CNPluginHandler en0: Authenticated`; 16:46:43.103808
    `Not probing the Wi-Fi network (disabled by user)` again.
  - No `Redirect detected`, no `UIRequired`, no WebSheet, no portal request
    (`portal-20261226-201806.jsonl` still 46 rows, last phone rows 16:18).
- **Aftermath:** 16:46:43.228 `suppressing join alert as setup is not completed`;
  Setup `WFBuddyViewController` listed the network; 16:46:44.027 activation
  session cancelled `NSURLErrorDomain -999`. Screen dimmed 16:51:23.05
  (`attentionLostTimeout 280`), slept **16:51:42.813–16:51:43.125** (idle 300 s
  from last touch ~16:46:43). No CNA teardown/deny-list this time (no sheet was
  open): 16:51:43.040 `UIAllowedNetworkingAppCheck: Networking App not in
  foreground`, auto-join `AlreadyAssoc`; auto-join retries continue every ~21 s
  with `AlreadyAssoc` to 16:52:04+.
- **Fix (same as Dec 20 19:36):** the bypass state is per-network-profile; a
  normal manual re-join does not clear it. **Forget `Dialog 4G 280` and re-join
  fresh**; Auto-Login OFF is fine. Dec 20 reference: `Not probing (disabled by
  user)` 19:11:40–19:16:24 was cleared by forget+manual reconfigure at 19:36
  (`portal-20261220-173416-syslog.txt`); successful
  `Probing → Redirect detected → UIRequired → manual join → Launching Websheet`
  chains are in `portal-20261220-204355-syslog.txt` at 22:32:26–27.199 and
  22:43:37.004–.304.
- **Host sniff note:** alpha7 host capture saw no phone frames after 16:46:02
  (still `.108`) despite syslog `.169` — phone idle/radio power-save. Alpha8
  host ARP probes for `.108` are stale; watch for `.169` (or a new lease).
