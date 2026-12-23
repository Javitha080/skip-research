# Portal Harness / AT7 Follow-up Audit — 2026-12-24

Baseline: `cve/portal-audit-20261221.md` (F1–F8 fixed, I1–I9 informational).
This follow-up reports **only new / unfixed issues** on top of that baseline,
plus the current AT7 run-27 status. Read-only: no harness file was edited
during the audit. Crash pages untouched (operator directive).

Capture window: 2026-12-24 00:16–00:26 IST. Live probes from localhost only
(DNS to the running `dns_spoof.py` on `127.0.0.1:53`, HTTP to `127.0.0.1:80`).

---

## 1. Live state at capture

| Component | PID(s) | Started | State / notes |
|---|---|---|---|
| `portal.py --mode B --our-ip 192.168.8.166` (HTTP :80) | 13884 (shim 13400) | Dec 21 12:33 | **No `--phone`, no `--iface`** → TierMonitor credits any non-local client (N3); Mode-B DNS/ARP not started by portal (expected: DNS served by standalone `dns_spoof --mode A`) |
| `at6_watch.py --phone 192.168.8.191` | 14044 (shim 6204) | Dec 21 12:40 | Verdict live: `PARTIAL - pre=[...67x frame-trigger...] post=[...]` — **frozen** (N-state at6_watch) |
| `dns_spoof.py --mode A --our-ip 192.168.8.166 --duration 0` UDP :53 | 14348 (shim 12360) | Dec 22 22:58 | self-probe: all 4 names (captive.apple.com / www.apple.com / example.com / random-xyz.invalid) → 192.168.8.166, TTL 1 |
| `mitmdump -p 8080 --set boringfail=true ...` | 12632 (shim 5048, venv 5716) | Dec 23 17:29 | **Still listening** — conflicts with run-27 gate "phone Wi-Fi proxy OFF" |
| `run27_monitor.py 180` | 12476 (shim 11480) | Dec 23 23:56 | Wall-clock monitor; deadline ≈ 02:56 Dec 24 → will exit with 0 attempts unless sheet re-raised |
| `arp_spoof.py` / `crash_watch.py` / `dns_redirect.py` | — | — | Not running (ARP not needed with manual DNS .166 on same L2; crash_watch optional) |
| `at6_watch` verdict source | `lab/logs/portal-20261221-123353.jsonl` | — | 13,006,482 B at 00:21, 33,446 rows, last phone row `2026-12-23T20:56:52.465` |

Phone link: ICMP echo to 192.168.8.191 replies (host up). usbmux:
`NoDeviceConnectedError` (USB/tether detached → **SyslogWatcher cannot see AT6 crashes right now** either, and it will not reconnect — N4).

`exploit.html` integrity: disk 90,389 B = served 90,389 B,
SHA-256 `A79C56979CF1A420A45229DA915DA8775FE68E1052A97564FBFED196ED1E946F`
== run-27 commit `1517c444` (2026-12-23 22:23:14, parent run-26 `ed987bab`).

## 2. AT7 status verdict

**OPEN. Run-27 is deployed but has executed 0 attempts.**

Evidence:
- The last phone burst is `2026-12-23T20:56:45–20:56:52` (32 rows, `att=1`
  from the crash-page exploit slot, `kind=arm0-st=unloaded`, `kind=mutated&removed=46&held=5438&blobs=2614`,
  `kind=arm1-skip`, `stage=post&note=survived`, `kind=arm1-st=loaded`).
  Those `arm0-st` / `arm1-st` beacons are **run-26 payload kinds** (`ed987bab`),
  because run-27 (`1517c444`) was committed at 22:23:14 — **1h27m later**.
  The sheet died during the Settings/proxy excursion right after that burst.
- Since deploy: 0 phone rows, 0 `/exploit` GETs, 0 `arm=` beacon lines
  (`arm=` is emitted only by run-27). `run27_monitor.py` has had nothing
  to observe.
- Salesforce of the run-27 gate: phone Wi-Fi **proxy must be OFF** — `mitmdump`
  is still up on :8080; even if the phone proxy was cleared during the
  excursion, confirm before re-raising, and stop mitmdump to remove the
  ambiguity.
- `portal.py` TierMonitor is currently **not a trustworthy AT7 oracle** (N1):
  the very first `/exploit` GET from a non-loopback client flips `AT7 PASS`.
  For run-27 the death oracle is: attempt with `kind=mutated` (tagged with
  `&arm=N`) and **no** `stage=post` within the loop window → sheet death;
  `stage=post&note=survived` = survived.

Re-raise checklist (in order):
1. Stop `mitmdump` (PID 12632) and confirm phone Wi-Fi proxy OFF (and DNS
   manual 192.168.8.166 kept — the manual DNS is what feeds Mode-A dns_spoof).
2. Attach/verify USB if syslog AT6 telemetry is wanted (optional for AT7).
3. Unlock phone → join network / re-trigger captive sheet (Settings → Wi-Fi
   airplance cycle or browser to `captive.apple.com`).
4. Verify `/exploit` GET with `att=1` lands in the live JSONL, then arm/restart
   `run27_monitor.py` for the new window (old PID 12476 exits ~02:56).
5. After ≥1 full attempt, check `kind=mutated` + `&arm=` vs `stage=post` per
   attempt; AT7 = death (`mutated` without `post`) or hit-test misreport.

---

## 3. New findings (on top of `portal-audit-20261221.md`)

Severity: **P0** breaks the current run/oracle, **P1** silently corrupts
results, **P2** robustness/hygiene.

### N1 — TierMonitor marks AT7 PASS on a bare `/exploit` GET; AT6 on any keyword line — **P0**
`lab/tools/portal/portal.py:268-269`:
```python
elif path == "/exploit":
    self.mark("AT7", f"exploit slot requested by {src}")
```
Docstring (line 25) says AT7 = "C1's exploit slot runs and its oracle fires".
A GET proves neither — run-27 reloads `/exploit` every attempt, so AT7
will show PASS even if every attempt survives. Likewise AT6
(`portal.py:181-184` + `358-360`): `SYSLOG_CRASH` includes `reportcrash`
and `SYSLOG_PROCS` includes `reportcrash`, so **any** ReportCrash line
(any app crash) marks AT6. `summarize()` then returns 0 ("all tiers passed").
Fix (spec-compatible): AT7 = a verified death signal from the JSONL
(`stage=oracle` + `kind=mutated` + `cve=CVE-2026-145377`, no `post` for that
attempt) or explicit hit-test misreport; AT6 = WebContent crash signature
(require `webcontent` in image AND a crash token, or ReportCrash naming
WebContent) and `--phone` match.

### N2 — TierMonitor drops straddled JSONL lines — **P1**
`lab/tools/portal/portal.py:244-257`: `chunk = fh.read()` then
`for line in chunk.splitlines()` — if the writer is mid-line at the 0.5 s
poll boundary, the fragment fails `json.loads` and is discarded; the next
read starts after it. `at6_watch.py` already got the `buf` tail fix (F4);
TierMonitor did not. Fix: carry trailing partial bytes in a `buf` across
polls (same pattern as `at6_watch.py:127-128`).

### N3 — Live portal runs without `--phone` → any LAN client is "the phone" — **P1**
Live cmdline is `portal.py --mode B --our-ip 192.168.8.166` (no `--phone`).
`_is_phone` (`portal.py:227-237`) returns True for every non-`127.*`,
non-`our_ip` source when `phone_ip` is None (line 235-236). Any other LAN
device that hits :80 credits AT2/AT4/AT5/AT7. Fix: require `--phone` when
the monitor is enabled (or warn loudly in `run()` when `args.phone` is None
and fall back to deny-all-external). Note `at6_watch` is passed `.191` —
only portal's own monitor is unfiltered.

### N4 — SyslogWatcher never reconnects — **P1**
`portal.py:152-199`: single `create_using_usbmux()` inside `asyncio.run`;
if usbmux drops (as right now, `NoDeviceConnectedError`) or `svc.syslog()`
raises, the thread prints once and **returns** — AT6 syslog stays dead for
the rest of portal's lifetime (which is unbounded, started Dec 21).
Fix: wrap `pump()` in a `while not self._stop.is_set()` reconnect loop with
backoff, and periodically check `_stop` (e.g. `asyncio.wait_for` on
`__anext__`).

### N5 — `summarize()` prints a stale gate note — **P2**
`portal.py:434-436`: `[gate] AT6/AT7 need a C1 JIT-less WebKit candidate;
the 27.3 set is extracted but not yet JIT-classified.` Contradicts run-27
reality (AT1–AT6 proven live; crash page exists; run-27 testing allocator
reclaim). Misleads anyone reading the summary; update/remove.

### N6 — `--verify` / `--selftest` create a newer `portal-*.jsonl` that hijacks `at6_watch` — **P1 (live trap)**
`portal.py:282` allocates `C.log_file("portal", "jsonl")` **before** the
`--verify` branch (lines 289-303). `http_server.selftest()` →
`make_server()` with defaults (`http_server.py:328-329`) also allocates
`C.log_file("portal", "jsonl")` + `portal-*.log`. `at6_watch.newest_jsonl()`
(`at6_watch.py:37-42`) picks the file with the newest mtime and, on switch
(line 114-115) resets offset/buffer but **not** accumulated state. Result:
running any selftest/verify while `at6_watch` is up silently points it at a
dead file; real phone rows go to the older live file and are never counted.
Fix: `at6_watch --source` explicit path, or select the *growing* file; and
name selftest/verify outputs `selftest-*.jsonl` / `verify-*.jsonl`.

### N7 — `_respond()` logs after writing the body → beacons lost on client abort — **P1**
`lab/tools/portal/http_server.py:144-156`: `self.wfile.write(body)` (line
155) runs before `self._log(...)` (line 156). On a page that reloads or
dies while the 1×1 is in flight, `BrokenPipeError`/`ConnectionResetError`
propagates to `handle()` (`http_server.py:90-95`, swallows `OSError` and
closes) → `_log` never runs → the beacon is missing from the JSONL.
For the AT7 oracle a missing `stage=post` beacon is a **false death**. Fix:
log before writing the body (or wrap write in `try/finally` around `_log`).
No header change; spec §12 untouched.

### N8 — Server-side `cb=` cache-bust is 1-second resolution — **P2**
`http_server.py:228, 238, 310, 314`: `app_redirect`/portal URLs use
`cb={int(time.time())}` (seconds), while the client beacon uses
`Date.now()` ms. Two redirects within the same second produce the same URL;
with no Cache-Control (spec), WebKit's revalidation is heuristic. Fix:
`int(time.time() * 1000)`.

### N9 — Mode-B DNS relay: blocking 3 s `recvfrom`, no txid/question/source validation — **P1**
`dns_spoof.py:259-292`: `_handle` runs inside scapy `sniff(prn=...)`;
`self._up.recvfrom(4096)` (line 287) blocks the sniffer for up to 3 s per
relayed query; the returned datagram is neither checked for `SOURCE ==
self.resolver` nor for matching txid/question (`answer[:2]` vs `txid`) —
a stray/stale/spoofed reply is relayed verbatim to the phone. Fix: verify
`addr[0] == self.resolver`, `answer[:2] == data[:2]`, question echo
(case-insensitive), else drop; consider `connect()` on `_up` or per-query
socket; cap wait to <1 s.

### N10 — `decode_name` lowercases and `build_response` re-encodes the question — **P2**
`dns_spoof.py:108` (`return ".".join(labels).lower(), end`) and
`:136,156` (`encode_name(qname)` from the lowercased name). For **captive**
answers iOS queries are lowercase (`captive.apple.com`), so live risk is
low, but: a DNS-0x20 stub sees a mismatched question and may reject the
answer; a label containing `.` is split on re-encode (label `a.b` → two
labels); non-ASCII label → `idna` can raise. Fix: keep the raw question
bytes from the query and echo them verbatim in the answer (compare
case-insensitively for matching only), like the relay path already does
by sending the original `data`.

### N11 — `parse_query` ignores QR/opcode; malformed guard missing in Mode A — **P2**
`dns_spoof.py:111-122`: no `QR` check (`flags & 0x8000`) and no opcode
check — a reply packet hitting Mode A :53 gets answered like a query.
`DnsUdpServer.serve_forever` (`:178-197`) has no per-packet `try/except`
(unlike `dhcp_server.py:167-169` after F6): one malformed packet raising
in `parse_query`/`encode_name` kills the daemon thread silently. Fix:
`if flags & 0x8000 or (flags >> 11) & 0xF: return None`; wrap the loop body
in `try/except Exception: continue` with a log line.

### N12 — `ArpSpoofer.run()` still raises `SystemExit` in a daemon thread; `resolve_ok()` ignores `resolver_mac` — **P1 (Mode-B latent)**
`arp_spoof.py:212-214`:
```python
if not self.resolve_ok():
    raise SystemExit("[!] could not resolve MACs; ...")
```
`portal.py:347` starts it via `threading.Thread(target=arp.run, ...)`:
`SystemExit` in a non-main thread is **silently swallowed** (no message) —
the earlier `enable_forwarding()` failure path was already fixed to
print+return with the comment at `:221-224`; this path was missed. Portal
prints "ARP poisoner running" (`portal.py:349`) unconditionally before the
probe even runs. Also `resolve_ok()` (`:110-111`) only checks `phone_mac`/
`gateway_mac`: if `resolver` is a distinct host and `getmacbyip` returned
None (`resolver_mac is None`, `:102-104`), poisoning still proceeds without
the resolver ARP entry → phone's DNS bypasses the mode-B sniffer while
`describe()` prints `(on-path via gateway)` (`:127`). Fix: make
`resolve_ok` require `resolver_mac` when `resolver` ∉ {gateway, our_ip};
replace `SystemExit` with print+return; resolve/check before printing
"running".

### N13 — `ArpSpoofer.restore()` ignores `set_forwarding()` failure — **P2**
`arp_spoof.py:208-210`: return value of `set_forwarding(self.iface,
self._original_fwd or "Disabled")` is discarded and the next line always
prints "forwarding restored to ...". A failed restore leaves the host's
IPv4 forwarding on. Fix: check bool, print `[!] forwarding restore FAILED`
and keep the failure visible in teardown.

### N14 — Stale phone-IP defaults / docstrings (`.108`, `.102`) — **P2**
- `at6_watch.py:32`: `PHONE = "192.168.8.108"` — live is `.191`; the live
  process passes `--phone .191`, but any relaunch without it repeats the
  F4 dead-watcher bug silently.
- `dns_redirect.py:59, 401`: default `PHONE_IP = "192.168.8.102"`; the
  auto-update only learns the phone from ARP/IPv4 traffic (`:233-258`), so
  before that it ARP-poisons the wrong host `.102`.
- `revert.py:13-14`, `dns_spoof.py:27` docstring examples still `.108`.
Fix: no silent stale default for a phone-identifying flag; require it, or
derive from `_common`/lease.

### N15 — `crash_watch.py`: no reconnect, deadline unreachable while idle, handles leak — **P2**
`crash_watch.py:57-88`: one `create_using_usbmux(serial=...)` (no retry);
`t_end` is only tested inside `async for entry in svc.syslog()` (`:65`),
so with a quiet syslog the `--duration` deadline is never reached (loop
waits forever); `finally` closes only `handle` (`:86`) — `svc`/`ld` are
never closed. Fix: reconnect loop; `asyncio.wait_for(svc.syslog().__anext__(),
timeout=…)` to enforce `t_end`; close `svc`/`ld` in `finally`.

### N16 — `dhcp_server.py`: `hlen` unvalidated, no lease expiry, pool-exhaust duplicate IPs, double-silent send — **P2 (Mode-A path)**
- `:149-150`: `hlen = data[2]` used as slice length for `chaddr` with no
  bounds (`hlen=0` → empty MAC string shared by all such clients;
  `hlen>16` reads into client-id bytes). Validate `1 <= hlen <= 16`.
- `:123-134`: leases never expire (the advertised lease at `:65,87` is not
  enforced) and on pool exhaustion `_alloc` returns `self.pool[0]` for a
  **new** MAC while the old lease on it stays → duplicate IP. Add lease
  timestamps and release/evict oldest.
- `:171-180`: if broadcast and unicast both raise `OSError`, `_send`
  returns silently with no log line.

### N17 — `_common.log_file()` second-resolution stamps; portal's three stamp reads can diverge — **P2**
`_common.py:27-37`: `stamp()` = `%Y%m%d-%H%M%S`; two processes/selftests
started in the same second with the same prefix open the same file in
append mode. `portal.py:282-284` calls the clock **three** times
(`log_file("portal","jsonl")`, `log_file("portal")`,
`f"portal-{C.stamp()}-syslog.txt"`) so a second boundary between them
yields mismatched `<stamp>` filenames for one run. Fix: one
`stamp = C.stamp()` per run passed through, or add ms/pid to `stamp()`.

### N18 — Operational: usbmux currently detached → AT6 syslog blind — **info**
`NoDeviceConnectedError` at capture. AT7 (JSONL-only) does not need USB;
AT6 syslog confirmation does. Not a code bug but affects what can be
claimed during the next burst.

---

## 4. Upgrades (recommended, spec-compatible)

- **U1 — Event-defined oracle instead of boolean tiers.** Replace the
  GET-based AT7/AT6 checks with per-attempt state machine: for each `att`,
  record `arm = att % 4`, `load`, `mutated` (removed/held/blobs), `post`,
  `hit-test`, `arm-st`; verdict per arm = deaths / attempts; AT7 death =
  `mutated` present AND `post` absent. (run-27 is the first run where this
  matters — a per-arm table is what `cve/fixsites-at7.md` will want.)
- **U2 — Supervisor / heartbeat.** Each daemon thread writes a heartbeat
  with last-error to `lab/logs/components.json`; portal exposes `/status`
  (localhost-only) or prints periodic health; any thread death is loud.
  This eliminates the whole class of silent-daemon-death bugs (N4, N11,
  N12, N16).
- **U3 — Startup preflight in `portal.py`:** refuse Mode B without
  `--phone`; warn if `mitmdump`/proxy listening (gate check); detect bind
  conflicts; print the resolved phone/our-ip/iface/gateway/resolver.
- **U4 — DNS hardening (all spec-safe):** echo raw question bytes (fixes
  DNS-0x20 and label-dot), check txid/question/source on relayed answers
  (N9), lag <1 s, QR/opcode guard + per-packet try/except (N11), keep
  TTL=1 and never-NXDOMAIN invariants (both currently correct).
- **U5 — `at6_watch` chain generations:** reset per-chain state on a new
  `stage=pre` (or a `--reset` on new attempt), cap `pres`/`posts` lists,
  explicit `--source` path (no mtime guessing). Fixes the currently frozen
  `PARTIAL` verdict and lets `AT6-CANDIDATE` fire again.
- **U6 — `http_server`:** log-before-body (N7), ms cache-bust (N8), and
  write selftest/verify logs to separate names (N6).
- **U7 — Reconnect everywhere:** SyslogWatcher (N4), crash_watch (N15);
  `create_using_usbmux` retry with backoff on `NoDeviceConnectedError`.
- **U8 — DHCP lease table** with expiry + proper exhaustion (N16);
  ARP restore error checking (N13) + resolver_mac in `resolve_ok` (N12).
- **U9 — Doc/default hygiene:** replace stale `.108`/`.102` defaults
  (N14), update `summarize()` gate note (N5), single stamp per run (N17).

---

## 5. Baseline regression check (F1–F8)

Verified present in current source: `_gif_headers()` → `[]`; client `&t=`
`Date.now()`; POST `Content-Length` guard (413); `our_ip` exclusion in
`_is_phone`; `at6_watch` `buf` tail + `--phone` argparse; DHCP option-53
guard + packet try/except; `arp.stop()` before `arp.restore()` in
`portal.py:395-400`; `dns_spoof.py` TTL=1; `http_server` 5 s socket timeout
+ `handle()` `OSError` swallow. No regressions found in those eight.
