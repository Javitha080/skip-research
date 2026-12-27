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

---

## 10. 18:39–19:30 second session — Forget clears `bypass`, Redmi Note 12 (`10.228.27.155`), four SIGSEGV runs, beacon loss, single-phase `noabort`

Sources: alpha9 syslog (`C:\Users\Xe0n0\AppData\Local\Temp\alpha9\alpha9-syslog.txt`,
18:37:40 → 19:37+) and the same `portal-20261226-201806.jsonl` (rows 49–140).
Host JSONL timestamps run ~0.9–1.0 s ahead of phone syslog in this session
(e.g. CNA `Redirect detected` 19:26:53.165 ↔ JSONL row 115 19:26:54.022;
`Redirect` 19:28:14.299 ↔ row 117 19:28:15.310; crash 19:20:43.504 ↔ host
crash-slot 19:20:44.458), consistent with the 0.84 s skew in §1.

### 10.1 Forget at 18:59:47 clears `bypass`; a fresh join to the same SSID re-creates it

- wifid network-record dumps for `Dialog 4G 280` (hash `3369093918`,
  `wpa3-transition`) carry `captive=[state=yes (bypass), login=(null)]`
  continuously 18:39:21.874 → 18:59:47.788 (129 lines).
- 18:39–18:41 attempts without Forget did not clear it:
  `WFPrivateAddressModeOptionsViewController` 18:39:15, private address off
  18:39:22, DHCP `.108` 18:39:28.800, `User Preference(1008)` joins 18:40:22 /
  18:40:53; `kWFLocSettingForgetNetworkTitle` at 18:39 was label rendering only
  (no `Forgetting SSID`).
- 18:53:56.316 `en0: Not probing the Wi-Fi network (disabled by user)`;
  18:53:56.769 `ManagerClient["configd"] setNetworkProperty["WhitelistedCaptiveNetworkProbeDate"] = 2026-12-27 13:23:56 +0000`
  — the bypassed profile is re-whitelisted without any probe.
- **18:59:47 Forget:** .541 `Forgetting SSID 'Dialog 4G 280'`; .576
  `DHCP en0: removing 192.168.8.108` + `PRIVATE MAC: Successfully created private MAC`;
  .587 `[wifi-network-sharing] Removing known network (… 3369093918 …)`; .588
  contextstored `Forgetting wifi networks`; .785 `Forgetting IP configuration for removed known network`;
  .788 `Forgetting captive configuration for removed known network` + CNA
  `Forgetting SSID`.
- **19:00:31.397 manual re-join of the same SSID**
  (`__associate Manual Association Requestion from user`): the `captive=[…]`
  state goes `?` (19:00:31.647–19:00:35.407, 31 lines) → `yes` (35.45–39.56) →
  `yes (bypass)` again at 19:00:40.410, alternating through 19:00:47 and then
  bypass for 56 lines to 19:01:39.647. The bypass is therefore re-created by the
  probe-failure path on a fresh join, not only inherited from a stale
  known-network profile.

### 10.2 19:04:52 manual join to `Redmi Note 12` — DHCP `10.228.27.155`, WebSheet pid 414

| time | event |
|---|---|
| 19:04:52.169–.792 | `__associate Manual Association Requestion from user` → `DHCP en0: INACTIVE` .209 → `INIT` .792 (`User manual join …`) |
| 19:04:53.901–55.531 | `DHCP en0: BOUND` → `'Redmi Note 12' adding DHCP server IP 10.228.27.243` 55.530 → **`dhcp_bound(en0) 10.228.27.155`** 55.531 |
| 19:04:56.750–57.351 | `en0: Probing the Wi-Fi network` 56.750 → `en0: Redirect detected for the Wi-Fi network` 57.351 → `UIRequired` 57.351 |
| 19:04:57.535–.799 | `Authenticate 71990A0F-66E8-49F1-96EE-2187F941FCD6 UIRequired` 57.535 → `PresentUI 4C473945-1F5D-442D-AF8B-5C32BFA3F160` 57.536 → `It's a manual join so no further checks required` 57.542 → `Launching Websheet with URL "http://captive.apple.com/hotspot-detect.html"` 57.542 → `CommandHandlerServer: Websheet pid 414 registered` 57.799 |

- `captive=[…]` state: `?` 19:04:52.614–19:04:57.466 (32 lines), `yes`
  19:04:57.490–19:20:34.248 (6 lines), `?` 19:20:34.851 (1), `yes`
  19:20:34.960–19:37:21.044 (268 lines).
- The phone keeps the Redmi hotspot lease `10.228.27.155`; the portal sees every
  request from `192.168.8.191` (the Redmi NAT WAN address) — JSONL rows 49–139.
- JSONL rows 49–70 (19:05 run, host clock): 49 CNA probe 19:04:58.045 200 → 50
  WebSheet probe 59.362 302 → 51 `/portal` 59.567 → 53 portal-html 59.673 → 56
  `crash-slot iframe-132521` 19:05:01.139 → 57 `/crash/132521` 01.592 → 59
  `load page:progression` 01.642 → 60 `pre noindex-put-armed` 01.679 → 61
  `post noindex-put-returned` 01.694 → 62 `/portal` 01.838 (top-frame crash
  reload) → 63 portal-html 01.875 → 67 crash-slot 04.166 → 68 `/crash/132521`
  04.167 → 69 load 04.435 → 70 pre noindex 04.461 → nothing.

### 10.3 Four runs, one crash geometry: three versionchange commits, then Crash 1–2 ms later

`WebContent[pid] IDBTransaction::commitInternal: version change transaction <conn, txid>`
lines (one per phase upgrade; the page does `deleteDatabase` + `open(DB_NAME, 1)`
+ `onupgradeneeded` per phase) and the crash lines:

| run | WebSheet | first WebContent | second WebContent | `.ips` |
|---|---|---|---|---|
| 19:05 | pid 414, reg 19:04:57.799 | WC417: `<2,2>` 19:05:00.666, `<2,4>` .677, `<2,6>` .680 → `Corpse allowed 1 of 5` + `processDidTerminate … reason=Crash` 00.681 | WC427: `<5,8>` 03.420, `<5,10>` .427, `<5,12>` .434 → crash 03.435 | 190501, 190504 |
| 19:20 | pid 507, reg 19:20:41.295 | WC508: `<2,2>` 43.493, `<2,4>` .500, `<2,6>` .504 → crash 43.504 | WC513: `<5,8>` 45.353, `<5,10>` .359, `<5,12>` .363 → crash 45.364 | 192044, 192045 |
| 19:26 | pid 551, reg 19:26:19.375 | WC552: `<2,2>` 21.631, `<2,4>` .636, `<2,6>` .641 → crash 21.642 | WC557: `<5,8>` 23.623, `<5,10>` .629, `<5,12>` .634 → crash 23.635 | 192622, 192624 |
| 19:29 | pid 383, reg 19:29:24.332 | WC387: `<2,4>` 27.065, `<2,6>` .066 → `Corpse failure, too many 6` 27.066, `reason=Crash` .066 | WC401: `<5,8>` 28.769, `<5,10>` .771, `<5,12>` .772 → `Corpse allowed 2 of 5` .773, `[FULLCORPSE]` .776 | 192929 only |

- Three commits = phases `noindex`, `noabort`, `baseline` started; the crash
  lands in the **`baseline` put** (getter → `tx.abort()` → operation lambda /
  captured `IDBObjectStoreInfo.indexMap` freed during `putOrAddOnServer`'s
  range-for → SIGSEGV), matching the §3/§6 mapping. `noindex` (no index on the
  store) never reaches `createIDBKeyFromValue` and completes
  (`post noindex-put-returned` is sent in every run).
- WC552 (19:26) logged all three commits including `<2,2>`; WC387 (19:29) lacks
  the `<2,2>` line — one dropped syslog line, not a skipped phase (rows 129–130
  `pre`/`post noindex` belong to that same WebContent).
- **Why 19:29 lost the first crash report:** the kernel corpse quota had been
  spent at 19:29:02–19:29:04 by five non-WebKit processes — `MauiAUSP[300]`,
  `MacinTalkAUSP[301]`, `KonaSynthesizer[302]`, `SiriAUSP[303]` (allowed 1–4
  of 5, 19:29:02.322–.354) and `diagnosticd[316]` (5 of 5, 19:29:04.102) — so
  19:29:05.087 `biomed[55] Corpse failure, too many 6`, and at 19:29:27.066
  `com.apple.WebKit.WebContent.Enha[387] Corpse failure, too many 6`; the quota
  had reset for WC401 (`Corpse allowed 2 of 5` 28.773), so only
  `-192929.ips` exists.

### 10.4 Beacon loss: only the first synchronous turn of the first WebContent leaves the process

| run | JSONL rows | beacons that reached the server |
|---|---|---|
| 19:05 | 59–61 | `load page:progression`, `pre noindex-put-armed`, `post noindex-put-returned` |
| 19:20 | 81–82 | `load`, `pre noindex-put-armed` |
| 19:26 | 102–103 | `pre noindex-put-armed`, `load` (order swapped: image loads are async) |
| 19:29 | 127–130 | `load`, `pre noindex-put-armed`, `post noindex-put-returned` |

- No `result noindex:req-success/tx-complete`, `pre noabort-put-armed`,
  `getter noabort-fired`, `result noabort:*` or `done` row exists for any of the
  four runs (JSONL rows 49–139); each run's second WebContent likewise stops at
  `load` + `pre noindex`.
- The whole chain noindex upgrade → noindex put → noabort upgrade → noabort put
  → baseline upgrade → baseline put → crash spans **11–15 ms** of syslog
  (19:05:00.666→.681 = 15 ms; 19:26:21.631→.642 = 11 ms; 19:29:27.065→.066 =
  1 ms). `pre` is created synchronously before `put()`, `post` right after
  `put()` returns; `result` (from `tx.oncomplete`), the next phase's `pre
  noabort` and the getter's `getter noabort-fired` beacon all need later tasks
  / IDB round-trips, and the WebContent is dead before its Network-process load
  IPCs flush. A chained `noabort` placed after `baseline` therefore cannot
  report `gf=1`; the oracle must run as the only phase.

### 10.5 19:20–19:26: sheet close → auto-join loops back into the portal; 19:26 run

- **19:20:34 close:** `UIAllowedNetworkingAppCheck: Networking App not in foreground`
  19:20:34.244 → `WebSheet Complete, result=4` 34.768 → `Offline (websheet: closed)`
  → `en0 - Offline` 34.770; `WiFiDeviceManagerDisassociate: network=Redmi Note 12`
  34.776; `DHCP en0: removing 10.228.27.155` 35.013 → `INACTIVE` 35.015;
  `Total connection time to Redmi Note 12 942.132546` 35.016;
  `CommandHandlerServer: Websheet pid 414 died` 35.198.
- **19:20:36–41 auto-join → new sheet in 5 s:** `AUTO-JOIN: Triggered (trigger=19)`
  36.552 → Link UP 37.301 → `DHCP en0: BOUND` 38.637 → `dhcp_bound(en0) 10.228.27.155`
  40.223 → `Probing the Wi-Fi network` 40.453 → `Redirect detected` 41.018 →
  `UIRequired` → `CNPluginHandler en0: Authenticating (__BUILTIN__)` 41.023 →
  `PresentUI 36CEC61F…` 41.138 → `Launching Websheet` 41.140 → `Websheet pid
  507 registered` 41.295 → WC508/WC513 crashes 43.504 / 45.364 (JSONL rows
  79–92). No operator action was needed for this second sheet.
- **19:25:36 cancel:** `WebSheet Complete, result=1` 36.520 → `Offline
  (websheet: cancelled)` → `__BUILTIN__: PresentUI result Failure (1)` →
  `Disabling AutoJoin on Wi-Fi [Reason: PresentUI failure]`; `DHCP en0: removing
  10.228.27.155` 36.981 → `INACTIVE` 36.987; `Websheet pid 507 died` 37.233.
- **19:26:12 manual join:** `__associate Manual` 12.019 → assoc done 12.431 →
  DHCP INIT 12.644 → BOUND 14.108 → `dhcp_bound(en0) 10.228.27.155` 15.738 →
  Probing 18.005 → `Redirect detected` 19.112 → UIRequired → `Authenticate
  A3E3A930…` 19.216 → `PresentUI 973ECEF0…` 19.220 → manual join → `Launching
  Websheet` 19.222 → `Websheet pid 551 registered` 19.375 (`scheduling WebSheet
  dismissal after 600 seconds` 19.274) → WC552/WC557 crashes 21.642 / 23.635
  (JSONL rows 100–113).
- **19:26:44 cancel:** `WebSheet Complete, result=1` 44.492 → `Offline
  (websheet: cancelled)` → `PresentUI result Failure (1)`; `DHCP en0: removing
  10.228.27.155` 44.768 → `Websheet pid 551 died` 45.076.

### 10.6 19:26:46–19:29:58: `Temporary Failure (6)` deny-listing ×3, private-MAC rotation, a fourth sheet, then link down

| time | event |
|---|---|
| 19:26:46.993–52.456 | `__associate Manual Association Requestion from user` → `DHCP en0: BOUND` 50.825 → `dhcp_bound(en0) 10.228.27.155` 52.456 |
| 19:26:52.604–53.607 | Probing 52.604 → `Redirect detected` 53.165 → UIRequired → `Authenticate 30B55BD4…` 53.287 → `PresentUI 82452797…` 53.292 → `__BUILTIN__: PresentUI result Temporary Failure (6)` 53.292 → `Temporarily disabling Wi-Fi (deny-listing)` 53.296 → wifid `DenyListing and adding 'Redmi Note 12[96:57:9e:e0:03:4e]' to Autojoin-DenyListed` 53.296 (`DenyListStates: [0] Autojoin-DenyListed @ 19:26:53.291`, BSSID expiry timer 600 s) → `DHCP en0: removing 10.228.27.155` 53.594 → `INACTIVE` 53.607 |
| 19:27:12.445–20.799 | Manual join 12.445 → `DenyListed BSSIDSet expiry timer set to fire never` 12.958 → BOUND 17.486 → `dhcp_bound` 19.118 → Probing 19.405 → `Redirect detected` 20.366 → `PresentUI 3BE3D35F…` 20.478 → `Temporary Failure (6)` 20.480 → `DenyListing and adding 'Redmi Note 12[96:57:9e:e0:03:4e]'` 20.482 → DHCP removing 20.745 → `INACTIVE` 20.799 |
| 19:27:51.026–28:14.688 | Manual joins 19:27:51.026, 19:28:07.018, 19:28:10.601; `UIAllowedWiFiSettingsCheck: Wi-Fi Settings in foreground` 19:27:57.424; BOUND 28:12.211 → `dhcp_bound` 13.836 → Probing 14.025 → `Redirect detected` 14.299 → UIRequired 14.300 → `Authenticate F081E387…` 14.413 → `PresentUI B3AEB56B…` 14.424 → `Temporary Failure (6)` 14.424 → **`DenyListing and adding 'Redmi Note 12[2e:23:eb:91:be:13]' to Autojoin-DenyListed`** 14.425 → DHCP removing 14.679 → `INACTIVE` 14.688 |
| 19:29:02.240–13.279 | `DenyListed BSSIDSet expiry timer set to fire never` 02.240; corpse quota burn 02.322–05.087 (§10.3); `UIAllowedNetworkingAppCheck: Networking App in foreground` 02.857, not in foreground 06.955, in foreground 09.775; `UIAllowedWiFiSettingsCheck: Wi-Fi Settings in foreground` 13.279 |
| 19:29:14.889–24.332 | Manual join 14.889 → `DHCP en0: INACTIVE` 18.080 → `dhcp_bound(en0) 10.228.27.155` 22.112 → `Authenticate DFE18A86… UIRequired` 24.116 → `PresentUI C3CCDBAC…` 24.117 → manual join → `Launching Websheet` 24.117 → `Websheet pid 383 registered` 24.332 → WC387/WC401 crashes → JSONL rows 118–139 |
| 19:29:28.775 | `WebSheet[383] FAILED to get user-entered value, returned fatal error (Error Domain=WKErrorDomain Code=5 …)` — sheet page dead without a WebContent (white sheet) |
| 19:29:56.963–58.439 | WebSheet[383] sends terminate request for already-dead PID 387 (`No such process found`); `en0 link INACTIVE` 58.087; auto-join wake assertion DENIED 58.259; `AUTO-JOIN: Triggered (trigger=2)` 58.262; `Disassociated.` 58.266; `en0: no SSID` 58.275; `DHCP en0: removing 10.228.27.155` 58.366; `CommandHandlerServer: Websheet pid 383 died` 58.439 (no `WebSheet Complete` line) |

- The deny-list entry's BSSID changes from `96:57:9e:e0:03:4e` (the MAC in use
  since the 19:04 join, also shown by `__WiFiDeviceConditionallyUpdateStoreWithIPSignatures … Redmi Note 12(96:57:9e:e0:3:4e)`
  at 19:20:40.432) to `2e:23:eb:91:be:13` at 19:28:14: after being deny-listed
  the phone re-joins with a fresh private MAC, gets through association, DHCP
  and the probe, and fails only at `PresentUI` (`Temporary Failure (6)` →
  deny-list again).
- No portal request after JSONL row 139 (19:29:29.795). The screen slept at
  **19:34:58.507** (`attentionLostTimeout 384.41 s` 19:34:58.506 →
  `SBBacklightIdleTimer sending idleTimerDidExpire` 58.507); no WebSheet has run
  since.

### 10.7 Crash reports: `crash ls` and the AFC read attempt

- `pymobiledevice3 crash ls` now lists the day's `…EnhancedSecurity-2026-12-27-{190501,190504,192044,192045,192622,192624,192929}.ips`
  (only `192929` for the 19:29 run — §10.3).
- `pymobiledevice3 crash pull "…\alpha10\ips" "/com.apple.WebKit.WebContent.EnhancedSecurity-2026-12-27-192929.ips"`
  → `Failed to read from the file (AFC status UNKNOWN_ERROR)`, leaving a 0-byte
  local file — same `fread`/`pread` refusal as §4. (CLI order is
  `crash pull OUT [REMOTE_FILE]`; the first attempt had them swapped:
  `GET_FILE_INFO … OBJECT_NOT_FOUND`.)

### 10.8 Page change: single-phase `noabort` default (committed in `a40a813e`)

`lab/tools/portal/pages/crash-132521.html`:
- `var DEFAULT_MODES = ["noabort"];` (was the 5-phase chain);
  `phases = DEFAULT_MODES.slice()` when no valid `?mode=`; load-beacon note
  `"page:" + (modeParam || (phases.length === 1 ? phases[0] : "progression"))`;
  header comments document the chained-progression crash and the
  one-phase-per-load rule.
- The portal iframe only appends `?cb=<ms>` (`portal.html`), so `?mode=` cannot
  be injected through the sheet; phase selection = edit `DEFAULT_MODES` between
  loads.
- Localhost check: `http://127.0.0.1/crash/132521?cb=selftest` → HTTP 200,
  14,028 bytes, contains `var DEFAULT_MODES = ["noabort"];` (JSONL row 140,
  19:48:24, src `127.0.0.1`).

Expected next run (single-phase `noabort`, getter fires without `tx.abort()`):
`load page:noabort` → `pre noabort-put-armed` → `post noabort-put-returned` →
`getter noabort-fired` → `result noabort:req-success:gf=1:abortThrew=0` →
`result noabort:tx-complete:gf=1:abortThrew=0` → `done all-phases`, **one**
versionchange commit, **no** SIGSEGV; the sheet stays and shows
`phase noabort tx-complete` / `done`. Host Chrome reference (JSONL rows 1–17):
`req-success` + `tx-complete` with `gf=0`. If `gf=1` lands, next edit
`DEFAULT_MODES = ["spray"]` (getter → `tx.abort()` → 64× `postMessage` 531-byte
0xFF ArrayBuffer; expect SIGABRT vs SIGSEGV and watch for `getter` / `getter2`
/ `result` beacons); afterwards single-phase `baseline` / `twoindex` / `noindex`
confirmations are optional.

Capture for the next run: alpha10 (`C:\Users\Xe0n0\AppData\Local\Temp\alpha10\`:
launcher PID 11788, syslog PID 8980, sniff PID 6800; `alpha10-syslog.txt`,
`alpha10-watch.txt`, `alpha10-host.txt`, `ips\`) started 19:47:33, `dur=3600`
→ live to ~20:47:33. alpha10 expired with zero events (phone asleep through
20:47:33; syslog 114 MB, no CNA/join/WebSheet lines, JSONL still 140 rows).
alpha11 launched 20:48:58 (`dur=3600` → live to ~21:48:58; syslog PID 10444,
sniff PID 10148).

---

## 11. 20:55 single-phase `noabort` oracle — `gf=1`, `req-success` + `tx-complete`, no crash

Sources: alpha11 syslog (`C:\Users\Xe0n0\AppData\Local\Temp\alpha11\alpha11-syslog.txt`)
and JSONL rows 141–157. Phone syslog is ~1.0 s behind host JSONL again
(`Redirect detected` 20:55:52.749 ↔ JSONL row 141 CNA probe 20:55:53.834).

### 11.1 20:55:45 manual join — WebSheet pid 1012, WebContent pid 1014

| time (phone) | event |
|---|---|
| 20:55:45.573–45.580 | `AUTO-JOIN: Cancelling all auto-join requests` → `__associate Manual Association Requestion from user` |
| 20:55:47.999–51.344 | `DHCP en0: INIT` 47.999 → `BOUND` 49.714 → `dhcp_bound(en0) 10.228.27.155` 51.344 |
| 20:55:51.620–52.749 | `en0: Probing the Wi-Fi network` 51.620 → `en0: Redirect detected for the Wi-Fi network` 52.749 → `en0 - UIRequired` 52.749 |
| 20:55:52.916–52.977 | `en0 Authenticate F6B3741C-D21D-4E9B-82A2-FC048782B463 UIRequired` 52.916 → `PresentUI 94AB6715-3719-4A82-ABA0-05F920608796` 52.920 → `Launching Websheet with URL "http://captive.apple.com/hotspot-detect.html"` 52.923 → `scheduling WebSheet dismissal after 1200 seconds` 52.977 |
| 20:55:52.989–53.259 | first `WebSheet{UIKitCore}[1012]` line 52.989 → `CommandHandlerServer: Websheet pid 1012 registered` 53.122 → `WebProcessProxy … didFinishLaunching [PID=1014]` 53.247, WebContent pid 1014 |

- The sheet's dismissal timer is 1200 s (20 min, ~21:15:52), not the 600 s
  scheduled at 19:26; no `WebSheet Complete` / `Offline` has fired
  (WebSheet 1012 still logging at 20:59:17).
- JSONL rows 141–149 (host clock): 141 CNA probe `/hotspot-detect.html` 200
  20:55:53.834 → 142 WebSheet probe 302 54.707 → 143 `/portal` 55.045 → 144
  `load portal-html` 55.210 → 146 `/cap` 55.329 → 148 `crash-slot
  iframe-132521` 56.696 → 149 `/crash/132521` 56.778.

### 11.2 One upgrade commit, all beacons delivered, sheet stays on `done`

Syslog: exactly one IDB versionchange commit for this WebContent —
`WebContent[1014] IDBTransaction::commitInternal: version change transaction <2, 2>`
at 20:55:55.783. No `Corpse (allowed|failure)`, no `processDidTerminate`, no
`mach_exception`/`SIGSEGV`/`SIGABRT`, no `WebSheet Complete`; `WebContent[1014]`
is the only WebContent pid under `WebSheet[1012]` and the sheet remains open.

| JSONL row | host time | stage | note |
|---|---|---|---|
| 150 | 20:55:56.938 | load | `page:noabort` |
| 151 | 20:55:56.939 | pre | `noabort-put-armed` |
| 153 | 20:55:56.959 | getter | `noabort-fired` |
| 154 | 20:55:56.964 | post | `noabort-put-returned` |
| 155 | 20:55:56.966 | result | `noabort:req-success:gf=1:abortThrew=0` |
| 156 | 20:55:57.055 | result | `noabort:tx-complete:gf=1:abortThrew=0` |
| 157 | 20:55:57.060 | done | `all-phases` |

- Ordering: `getter` arrives before `post` — the page `Array.prototype[0]`
  getter fires synchronously inside `store.put({value:new Array(1)}, 1)`
  while `putOrAddOnServer` → `generateIndexKeyMapForValueIsolatedCopy` →
  `createIDBKeyFromValue` resolves the hole. `post` follows the `put()`
  return, `req-success` 2 ms later, `tx-complete` 89 ms later, `done` 5 ms
  after that.
- Phone screen: `phase start noabort`, `upgrade noabort indexes=1`,
  `noabort noabort:tx-complete:gf=1:abortThrew=0`, `all phases complete (no crash)`
  (operator report; state `done`).
- Interpretation: the pre-activation WebSheet WebKit (WebContent 1014) takes
  the vulnerable index-key path — the page-defined getter runs (`gf=1`) —
  and with the getter patched to skip `tx.abort()` the put succeeds and the
  transaction completes cleanly. Host Chrome reference (rows 1–17) had the
  same `req-success` + `tx-complete` with `gf=0`. Single-phase wrapping also
  fixes the beacon loss of the four chained runs (§10.4): one commit, seven
  beacons, no crash.

### 11.3 Next: single-phase `spray` reclaim test

The served page default is switched to `DEFAULT_MODES = ["spray"]` in
`lab/tools/portal/pages/crash-132521.html`; the next sheet load (close this
sheet and rejoin `Redmi Note 12`) runs 2 indexes + abort + the 64× postMessage
0xFF spray inside the getter. Expected beacons up to the crash point: `load
page:spray`, `pre spray-put-armed`, optionally `getter spray-fired` (created
before `tx.abort()`, may not flush before a same-task crash); `getter2
spray-count-64` only if the spray loop returns. Outcomes: SIGABRT
(`WTF::visit` on the 0xFF-filled reclaimed map → `bad_variant_access` →
`std::terminate`) = reclaim worked; SIGSEGV as in `baseline` = reclaim
missed; if neither, `result spray:…:gf=1:spray=64` + `tx-complete`/`tx-abort`
beacons. Capture: alpha11 live to ~21:48:58.

---

## 12. 21:02 single-phase `spray` — both WebContents die by arm64 `brk` triage (`foundation(19) code:1`), no SIGSEGV, 64 postMessages each, sheet closes `result=4`

Sources: alpha11 syslog (`C:\Users\Xe0n0\AppData\Local\Temp\alpha11\alpha11-syslog.txt`,
340 MB at 21:48) and JSONL rows 159–180. Alpha11 launcher PIDs 10444
(syslog) / 10148 (sniff) exited 21:49:24; alpha12 took over at that
moment (§12.7).

### 12.1 21:02:44 manual join — WebSheet 1063, WebContent 1064 (600 s timer)

| time (phone) | event |
|---|---|
| 21:02:40.487–41.038 | `WebSheet Complete, result=1` 40.487 → `__BUILTIN__: PresentUI result Failure (1)` 40.490 → `Websheet pid 1012 died` 41.038 (previous 20:55 sheet, 1200 s timer had not expired — closed by user/UI) |
| 21:02:44.101 | `[corewifi] __associate Manual Association Requestion from user` |
| 21:02:49.209–50.707 | `dhcp_bound(en0) 10.228.27.155` 49.209 → `Probing the Wi-Fi network` 49.413 → `Redirect detected` 50.706 → `UIRequired` 50.707 |
| 21:02:50.815–50.877 | `en0 Authenticate 998B5F3D-… UIRequired` 50.815 → `PresentUI F1883A1F-…` 50.822 → `Launching Websheet with URL "http://captive.apple.com/hotspot-detect.html"` 50.831 → `scheduling WebSheet dismissal after 600 seconds` 50.877 |
| 21:02:50.968–51.245 | `Websheet pid 1063 registered` 50.968 → WebSheet 1063 `Command PresentUI` 50.974 → `WebProcessProxy::didFinishLaunching [PID=1064]` 51.152 → GPUProcess 51.244 → NetworkProcess 51.245 |

- JSONL rows 159–169 (host time): probe 200 51.802 → CNA probe 302
  52.568 → `/portal` 52.804 → `load portal-html` 53.049 + `/cap` 53.066 →
  `crash-slot iframe-132521` 54.534 → `/crash/132521` 54.535 → `load
  page:spray` 54.662 → `pre spray-put-armed` 54.664. Phone syslog runs ~1.0 s
  behind host JSONL.
- No `getter`, `getter2`, `post`, `result`, or `done` beacon arrived for
  either WC1064 or WC1070: the Array.prototype[0] getter/abort/spray loop runs inside the
  `store.put()` task, and the crash kills the WebContent before any beacon
  created there can flush.

### 12.2 WC1064 first crash — commit, triage, `foundation(19) code:1`, reload

| time (phone) | event |
|---|---|
| 21:02:53.481941 | `WebContent[1064] IDBTransaction::commitInternal: version change transaction <2, 2>` |
| 21:02:53.483782 | `kernel[0] <ERROR>: maybe_unrecoverable_exception_triage: process com.apple.WebKit[1064] hit an unrecoverable exception` (+1.84 ms) |
| 21:02:53.483856 | `kernel[0] <NOTICE>: com.apple.WebKit.WebContent.Enha[1064] Corpse allowed 1 of 5` |
| 21:02:53.487889–53.487936 | `didClose: (web process 0 crash)` → `processDidTerminateOrFailedToLaunch: reason=Crash` |
| 21:02:53.494170 | `ReportCrash[319] catch_mach_exception_raise_identity_protected [FULLCORPSE]` |
| 21:02:53.505507 | `WebSheet{RunningBoardServices}[1063] Firing exit handlers for 1064 with context <RBSProcessExitContext| specific, status:<RBSProcessExitStatus| domain:foundation(19) code:1>>` |
| 21:02:53.506212–53.507096 | `WebPageProxy::processDidTerminate: reason=Crash` → `dispatchProcessDidTerminate` → `tryReloadAfterProcessTermination: … reloading the page` |
| 21:02:53.537152 | `[PID=1070] WebProcessProxy::didFinishLaunching` (fresh WebContent, page reloaded by the sheet) |
| 21:02:53.563934–54.045472 | ReportCrashService 1069: `Parsing corpse data for pid 1064` → `CORPSE: Parsing KCData` → `Extracting` → `Unable to extract info plist from binary` 53.675 → `CORPSE: Capture Complete` 54.030 → `Formulating <private> 309 report for <private>[1064]` 54.030 → `Skipping crash reporter extension for restrictive sandbox profile: com.apple.WebKit.WebContent` 54.038 → `CORPSE: Persisting` 54.045 |

### 12.3 WC1070 second crash — same signature, reload exhausted

| time (phone) | event |
|---|---|
| 21:02:55.589338 | `WebContent[1070] IDBTransaction::commitInternal: version change transaction <5, 4>` |
| 21:02:55.591168 | `maybe_unrecoverable_exception_triage: process com.apple.WebKit[1070] hit an unrecoverable exception` (+1.83 ms) |
| 21:02:55.591237 | `Corpse allowed 1 of 5` |
| 21:02:55.591897–55.591922 | `didClose: (web process 0 crash)` → `processDidTerminateOrFailedToLaunch: reason=Crash` |
| 21:02:55.595334 | `ReportCrash[319] … [FULLCORPSE]` |
| 21:02:55.613803 | `Firing exit handlers for 1070 … domain:foundation(19) code:1` |
| 21:02:55.614823–55.614838 | `tryReloadAfterProcessTermination: … not reloading the page because we reached the maximum number of attempts` |
| 21:02:55.652444–56.029479 | ReportCrashService 1071: parse → `Unable to extract info plist from binary` → `CORPSE: Capture Complete` 56.016 → `Formulating <private> 309 report for <private>[1070]` 56.016 → `Skipping crash reporter extension …` 56.023 → `CORPSE: Persisting` 56.029 |

- Device-side crash reports exist: `/com.apple.WebKit.WebContent.EnhancedSecurity-2026-12-27-210254.ips` (19,547 B) and `…-210256.ips` (21,653 B); contents unreadable via AFC (open/`stat` work, read returns `AfcError.UNKNOWN_ERROR`; §10.2).
- Counts in the whole alpha11 syslog: `maybe_unrecoverable_exception_triage` 2, `domain:foundation(19)` 2, `Corpse allowed` 2, `Corpse failure` 0, `domain:signal(2)` 0.

### 12.4 `postMessage` logs — 128 lines per WebContent = 64 calls × 2 overloads

The getter's 64-iteration spray loop executes after `tx.abort()`. Each
`globalThis.postMessage(sprayBuffer, "*")` hits two `RELEASE_LOG_DEBUG`
sites in `DOMWindow::postMessage`: line 642 in the `(…, String&&
targetOrigin, …)` overload, which delegates to the
`WindowPostMessageOptions&&` overload that logs at line 630
(`Source/WebCore/page/DOMWindow.cpp`). Alpha11 logs
`WebSheet{WebKit}[1063] … WebContent[pid] DOMWindow::postMessage
frameID=…` (relayed through UIProcess 1063): **128 lines, 128 distinct
timestamps** for WC1064 (53.483610 → 53.492008, frameID=8589934593) and
**128 lines** for WC1070 (55.591110 → 55.598311, frameID=21474836481) —
exactly 2 × `SPRAY_COUNT = 64`, so the loop issued all 64 calls and no
early exception cut it short. Only the first line (53.483610 /
55.591110) precedes the kernel triage line (53.483782 / 55.591168,
+0.17 / +0.06 ms); the remaining 127 lines drain through UIProcess until
53.492008 / 55.598311 (the relay log path outlives the WebContent).
Since `tx.abort()` runs before the loop and the whole 64-call loop is
logged, the fatal path is **after the getter returns** — in the
post-abort continuation of `putOrAddOnServer` (`generateIndexKeyMapForValueIsolatedCopy`)
walking the freed/reclaimed object state — not inside the getter's
postMessage loop.

### 12.5 Mechanism: arm64 user `brk` in `0xB000–0xBFFF` → `OS_REASON_FOUNDATION (19)`

- 21:02 crashed ~1.8 ms after the version-change commit line with **no**
  `signal(2)/SIGSEGV(11)` and no `SIGABRT`; instead the kernel logger
  printed `maybe_unrecoverable_exception_triage: process
  com.apple.WebKit[1064/1070] hit an unrecoverable exception`
  immediately followed by `Corpse allowed 1 of 5`, and RunningBoard got
  `domain:foundation(19) code:1`.
- XNU source (main): `maybe_unrecoverable_exception_triage`
  (`osfmk/kern/exception.c:855–903`) returns early if the process is
  being debugged, otherwise logs that exact string and calls
  `exit_with_mach_exception` with `os_reason = OS_REASON_FOUNDATION`
  (`= 19`, `bsd/sys/reason.h:107`). The arm64 breakpoint handler
  `handle_user_breakpoint` (`osfmk/arm64/sleh.c:1434–1474`) sets
  `EXC_MAY_BE_UNRECOVERABLE_BIT` for `brk` immediates in the user range
  `0xB000–0xBFFF` (`EXC_BREAKPOINT`/`EXC_ARM_BREAKPOINT`, `codes[1]=PC`;
  the other user range is `PTRAUTH_TRAP 0xC470–0xC473`). A non-debugged
  process exits without a signal handler and without the normal SIGSEGV
  path.
- WebKit ARM64 `CRASH()` in non-ASAN release (`NDEBUG && OS(DARWIN)`) is
  `WTFBreakpointTrap()` — inline asm `brk #0xbb08`, with
  `WTF_FATAL_CRASH_CODE 0xbb08` (`Source/WTF/wtf/Assertions.h:249–265,
  313–320`). `0xbb08` lies inside `0xB000–0xBFFF`, so any WebKit
  `CRASH()`/`RELEASE_ASSERT`/`RELEASE_ASSERT_NOT_REACHED` abort produces
  exactly this triage line and `foundation(19)` exit.
- Contrast with the four pre-spray runs (19:05/19:20/19:26 ×2, alpha9):
  every WebContent exited `domain:signal(2) code:SIGSEGV(11)` and alpha9
  has zero triage lines. The spray changed the failure mode from a
  natural SIGSEGV on the dangling iterator/`indexMap` to a deliberate
  WebKit fatal trap, i.e. the 0xFF spray is being consumed by a
  subsequent map/variant iteration or sanity check — the UAF is
  reclaimed but not yet steered to a controlled primitive.
- `code:1` in the `RBSProcessExitStatus` is the RunningBoard-side
  subcode (RBS is closed-source); the kernel `OS_REASON_FOUNDATION (19)`
  mapping is proven above, the exact subcode origin is unresolved.
- The exact assert/CRASH site (which `variant`/`HashMap`/`RELEASE_ASSERT`)
  remains unknown: the `.ips` files are on the phone and unreadable via
  AFC, and syslog contains no `WTFCrash`/assertion string in the window.

### 12.6 21:07:51 sheet closes — `result=4`, deny-list

| time (phone) | event |
|---|---|
| 21:07:51.685519 | `configd{CaptiveNetworkSupport}[48] WebSheet Complete, result=4, options: {` |
| 21:07:51.685557 | `Offline (websheet: closed)` |
| 21:07:51.760646–51.764975 | `Removing F1883A1F-3242-4A4F-9E3E-39442995E4BB` → `__BUILTIN__: PresentUI result Temporary Failure (6)` → `CNPluginHandler en0: Failure (__BUILTIN__)` → `Temporarily disabling Wi-Fi (deny-listing)` |

- Only one `scheduling WebSheet dismissal after 600 seconds` line exists in
  alpha11 (21:02:50.877742 → timer due ~21:12:50), yet the `result=4`
  close arrived 300.8 s after that scheduling line (21:07:51.685519), half
  the scheduled interval, with no second scheduling line and no `Websheet
  pid 1063 died` line. No operator/UI action is logged; the close is
  either WebSheet's own session timeout or a manual dismissal after the
  failed reloads (screen sleep only completed later, at 21:11:13).
  CNA treats the closed sheet as Offline → Temporary Failure (6) and
  deny-lists the `Redmi Note 12` network, so the next join needs the
  operator to re-select the network in Settings.
- WebSheet 1063 stayed alive through both WebContent crashes and the
  reload attempt, and did not crash itself.
- Screen sleep completed 21:11:13.596453; no further join/crash events
  after 21:07:51.

### 12.7 Alpha12 rollover and next discriminating runs

- Alpha11 syslog/sniff processes (PIDs 10444/10148) exited 21:49:24;
  alpha12 launcher (`C:\Users\Xe0n0\AppData\Local\Temp\alpha12\`,
  waiting on `[10444, 10148]`) logged `pids gone (elapsed 74.6s);
  starting alpha12 captures; started syslog pid=12712 sniff pid=12544
  dur=3600` at 21:49:24. Verified 21:52:34: both PIDs alive,
  `alpha12-syslog.txt` 2,144,178 B and growing, `alpha12-host.txt`
  created 21:50:19, `alpha12-pids.txt` = `12712 12544`. Live to
  ~22:49:24.
- Next runs (edit `DEFAULT_MODES` per load; operator closes sheet /
  re-selects `Redmi Note 12`):
  1. `["twoindex"]` (no spray, two indexes, abort in getter): expect
     `domain:signal(2)/SIGSEGV(11)` as in baseline; confirms the two-index
     abort alone does not produce `foundation(19)`.
  2. `["spray"]` again: determinism of the triage/foundation(19)
     signature across runs.
  3. Optionally `["baseline"]` in the same capture as a control for the
     exit-domain contrast; and a spray variant with different count/size
     (e.g. 16/256) to see whether the triage line depends on reclaim
     volume.
- A synchronous XHR beacon inside the getter would not help: a same-task
  trap kills WebContent before the request can be emitted; keep
  `pre`/`load` as the last reliable beacons.
- Alpha12 expired 22:50:19 with zero phone events (JSONL stayed at 180
  rows; syslog 136.7 MB; host sniff 12.6 KB, router RAs only). Alpha13
  started 23:12:41 (`C:\Users\Xe0n0\AppData\Local\Temp\alpha13\`:
  launcher PID 9576, syslog 10248→4832, sniff 14192→12896, watch 12320;
  `dur=3600` → live to ~00:12:41). Rig re-verified 23:11: `portal.py`
  PID 10752 (child of WindowsApps launcher stub 7868) owns TCP :80 only
  (`--mode B` without `--iface` → portal does not start its own
  DNS/ARP); `dns_spoof.py` PID 8508 (child of stub 13276) owns UDP :53
  only; `nslookup captive.apple.com 192.168.8.166` → `192.168.8.166`.
  Do not run `portal.py --mode A` alongside `dns_spoof.py`: mode A
  starts its own `DnsUdpServer` on 0.0.0.0:53 (`portal.py:315–318`).
- `DEFAULT_MODES` switched to `["twoindex"]` at 23:17 (next sheet load);
  after the `twoindex` run the page goes back to `["spray"]` for the
  determinism repeat.  The portal reads the page from disk per request
  (`http_server.py:169–184`), so no restart is needed.
