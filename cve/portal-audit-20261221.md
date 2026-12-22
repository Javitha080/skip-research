# Portal Harness Security Audit — 2026-12-21

Scope: every file under `lab/tools/portal/` (16 files: `portal.py`, `http_server.py`,
`dns_spoof.py`, `dns_redirect.py` (lab/tools), `arp_spoof.py`, `dhcp_server.py`,
`revert.py`, `crash_watch.py`, `at6_watch.py`, `_common.py`, `README.md`, and
`pages/{portal,beacon,capability,crash-TEMPLATE,crash-132515,exploit}.html`),
source-first against the spec (§8 JSONL logging, §12 header/prohibition rules,
§7 deterministic crash pages), then verified by compile + selftest + live restart.
Crash pages were **not** modified (operator directive: "The crash page needs no
change").

Status: all fixes applied, compiled, selftested, deployed; portal + at6_watch
restarted in the required order; run-12 armed.

---

## Findings fixed

### F1 — `Cache-Control` on beacon responses (spec §12 violation, oracle risk) — FIXED

`http_server.py::_gif_headers()` returned
`Cache-Control: no-store, no-cache, must-revalidate` on `/beacon` and `/cap`.
Spec §12 bars `Cache-Control` on **any** response (session transcript L151 /
L4201 / L4513: "Do NOT set Cache-Control"). The header was a misguided fix for
a real concern: a cached 1x1 means no request reaches the log.

Correct fix, applied:
- `_gif_headers()` now returns `[]` (kept as a function so call sites document
  that beacon responses are deliberately bare).
- The real protection is client-side unique-URL: `beacon()` in `portal.html`
  and `beacon(stage, q)` in `exploit.html` now append `&t=Date.now()`. Repeated
  beacon URLs (`kind=mutated`, `post`, `hit-test` recur every attempt) can
  therefore never be answered from WebKit's cache — without this, a cache hit
  would corrupt the AT7 death oracle (mutated missing = false negative;
  post missing = false positive). Run-7 font/freshness forensics support the
  underlying model: with no freshness info and no validators,
  `determineRevalidationPolicy` computes `freshnessLifetime()==0` and
  `canUseCacheValidator()==false` → Reload, so beacons re-request anyway;
  the unique query makes it airtight.
- Selftest now asserts **no** `Cache-Control`/`Content-Security-Policy` on the
  detect response and on `/beacon`.

Risk if wrong: a beacon swallowed from cache would lose an oracle event.
Mitigation already in place: unique `&t=` per fire.
Rollback (requires operator approval — it is a spec violation): restore the
`_gif_headers()` line and drop the `&t=` appends, restart portal.

### F2 — `do_POST` unbounded/invalid `Content-Length` — FIXED

`int(Content-Length)` could raise `ValueError` (traceback per request), and a
huge value pinned the handler thread on `rfile.read()` or allocated arbitrarily.
Now: parse failure → `-1`; `length < 0 || length > 65536` → `413` +
`close_connection = True` (the harness never receives a real POST body).

### F3 — TierMonitor could credit LAN self-tests as the phone — FIXED

The live portal is launched **without** `--phone`, so `_is_phone()` counted any
non-loopback client — including our own `192.168.8.166` self-test curls — toward
AT2/AT4/AT5/AT6/AT7. Added `our_ip` constructor parameter (passed at both call
sites); `_is_phone()` now excludes `127.*` **and** our own IP. Verified live:
post-restart verdict shows `phone: lines=0` while `127.0.0.1` lines exist.

### F4 — `at6_watch.py` stale phone IP + chunk-boundary event loss — FIXED

- `PHONE = "192.168.8.108"` was hardcoded and stale (live phone is
  `192.168.8.191`) — the chain watcher was dead: it watched the wrong IP.
  Added `--phone` argparse (default preserved); restarted with
  `--phone 192.168.8.191`. Verdict now: `source: portal-20261221-123353.jsonl`.
- Poll reads could split a JSONL record across the 2 s boundary; both halves
  failed `json.loads` and the event was silently dropped (an AT6 stage event
  lost = chain stalls). Fixed with a carried `buf` tail: only complete lines are
  parsed; the incomplete tail is prepended to the next chunk; buffer resets on
  source switch and on truncation (`size < off`).

### F5 — DHCP thread death on malformed packet — FIXED

Zero-length option 53 raised `IndexError` at `mt[0]`; any dispatch exception
killed the daemon thread **silently** (daemon=True), leaving the phone without
a lease path. Fixed: `mtype = mt[0] if mt else 0`, and the whole
parse/alloc/dispatch is wrapped in per-packet `try/except` (logged, packet
ignored). Also covers `_alloc` raising on an exhausted pool.

### F6 — ARP teardown race — FIXED

`portal.py` teardown called `arp.restore()` while the 2 s poison loop was still
running: the loop re-poisoned once more after the restore, leaving poisoned
mappings behind at exit. Added `ArpSpoof.stop()`; teardown now does
`arp.stop()` **then** `arp.restore()`.

### F7 — `dns_redirect.py` TTL 30 vs spec TTL 1 — FIXED (source only)

`craft_answer()` packed TTL **30**; spec requires TTL 1 everywhere (same
invariant as `dns_spoof.py`): a spoofed answer must never outlive a revert.
Changed to 1.

**Deliberately not restarted**: the live `dns_redirect` (PID 10348) is on the
phone's connectivity path mid-campaign; restarting it risks the phone losing
DNS. Consequence while stale: probe-name answers from the *running* process
still carry TTL 30. Teardown caveat: after `dns_redirect.py --restore-only`,
wait ≥30 s (or set the phone's DNS back to Automatic and toggle Wi-Fi) before
assuming captive-name cache entries are gone.

### F8 — keep-alive ≤5 s unenforced (spec) — FIXED

`httpd.timeout = 5` does **not** propagate to accepted sockets in
`socketserver`, so an idle keep-alive client parked a handler thread forever —
the spec's "keep-alive ≤5 s" was unenforced. Added `Handler.setup()` calling
`self.connection.settimeout(5.0)` (per socket *operation*, so active transfers
— the 47 KB exploit page — are unaffected) and `Handler.handle()` swallowing
`OSError` → quiet `close_connection = True` instead of a traceback per
connection. (`finish()` already swallowed `socket.error`.)

### Dead code — removed

`portal.py`: `if args.http_port == 80: pass` (no-op block) deleted.

---

## Informational (reviewed, unfixed by choice)

| # | Item | Rationale |
|---|------|-----------|
| I1 | Dual DNS responders race: `dns_spoof` (mode A, TTL 1, suffix names incl. `apple.com`, `captive-cdn.apple.com`) vs `dns_redirect` (TTL 30 live / 1 fixed, exact `{captive.apple.com, www.apple.com, hsm.apple.com}`), both answering from `192.168.8.166` → nondeterministic cached TTL | `dns_spoof` is authoritative for the phone; touching `dns_redirect` mid-campaign risks connectivity. Documented at teardown (see F7). |
| I2 | Name-set divergence between the two DNS responders (exact set vs suffix set) | Same as I1; divergence is harmless while dns_spoof answers all names. |
| I3 | `beacon.html` / `capability.html` have no route (402 → redirect) | README documents them as standalone pages; unreachable by design. |
| I4 | `Server: PortalHarness/1.0 Python/3.14.7` banner | Local isolated lab; changing it risks nothing but is unnecessary. |
| I5 | `portal.py` `dns_query` parses only the last 4 answer bytes | Local-only diagnostics, A records only, accepted. |
| I6 | `/trig.ttf` carries `Expires: +365d` | `Expires` is explicitly permitted (spec bars only `Cache-Control`/CSP); the long life is deliberate — the font must load reliably for the AT7 trigger pump. |
| I7 | Crash pages contain beacon `<img>` only (no timers/network beyond beacons) | §7 compliance verified earlier; untouched per operator. |
| I8 | Detect body `<HTML><BODY>Captive</BODY></HTML>` contains no `Success` | Compliant; asserted in selftest. |
| I9 | `exploit.html`/`portal.html` contain the literal `Success` inside state-machine comments (font `source-Success`) | Not a detect body; grep-only false positive. |

---

## Verification evidence (2026-12-21)

1. **Compile**: `py_compile` OK on all six touched `.py` files
   (`http_server`, `portal`, `arp_spoof`, `dhcp_server`, `at6_watch`,
   `dns_redirect`).
2. **JS syntax**: extract + `node --check` OK for both pages
   (`exploit.html` 47,197 B JS post-edit; `portal.html` 5,078 B JS).
3. **Selftest PASS** (`http_server.py --selftest`, port 8080, run *before* the
   portal restart for log-ordering): detect → 200 captive body, `Connection:
   no Cache-Control/CSP` on detect **and** `/beacon`, `/portal` → 200 never
   redirect, beacon → 42 B gif, unknown → 302, crash-missing → 404.
4. **Portal restart** (killed 13084+2960 after confirming both command lines;
   relaunched `portal.py --mode B --our-ip 192.168.8.166`):
   - port 80 LISTENING;
   - detect: `HTTP/1.1 200`, `Connection: close`, body
     `<HTML><BODY>Captive</BODY></HTML>`, no `Success`;
   - `/beacon` and `/cap`: headers = `Server/Date/Content-Type/Content-Length`
     only — **no Cache-Control, no CSP**;
   - `/exploit` served SHA == disk SHA
     `115D4881BC44A20F2318C109196169C2E186DEB289ED7CEA151A3B432F810BCD`;
   - `/portal` served SHA == disk SHA
     `AF78924BA54AE5F2212A16BDED0527BF5964E3A20770CB767F7F51C1622B55D3`;
   - new JSONL created: `portal-20261221-123353.jsonl` (§8 schema verified).
5. **at6_watch restart LAST** (killed 776, relaunched `--phone 192.168.8.191`):
   verdict `source: portal-20261221-123353.jsonl` (the live file — restart
   ordering invariant held: selftest JSONL 12:32:49 < portal JSONL 12:33:53 <
   at6 start), `phone: lines=0` with only `127.0.0.1` traffic present → F3/F4
   live.
6. **Untouched**: `dns_spoof` (10784), `dns_redirect` (10348),
   `crash_watch` (4784) — never restarted mid-campaign.

## Post-reload regression check (operator step)

When the sheet is reloaded for run-12, confirm
`stage=load&note=portal-html` still appears in the new JSONL (proves the
`&t=` cache-busting didn't break slot injection and F1 didn't drop the load
event). If it is missing: rollback F1's header removal (restore
`_gif_headers()` no-store line + restart portal) and re-test.

## Deployment / rollback summary

| Fix | Files | Rollback |
|-----|-------|----------|
| F1 | `http_server.py`, `pages/portal.html`, `pages/exploit.html` | restore no-store header + drop `&t=` (spec violation — needs operator approval) |
| F2 | `http_server.py` | revert `do_POST` guard |
| F3 | `portal.py` | drop `our_ip` param |
| F4 | `at6_watch.py` | revert argparse + buffer tail (not advised) |
| F5 | `dhcp_server.py` | revert guard (not advised) |
| F6 | `arp_spoof.py`, `portal.py` | drop `stop()` call (not advised) |
| F7 | `dns_redirect.py` | TTL 30 (not advised) |
| F8 | `http_server.py` | drop `settimeout`/`handle` guard (not advised) |
