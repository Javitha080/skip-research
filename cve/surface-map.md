# Pre-activation attack surface — measured

Everything here is what the connected device actually exposes while `ActivationState=Unactivated`,
`BrickState=true`, no SIM, no iCloud account, at the hello screen. The device is an `iPhone13,2`
(A14 `t8101`) on `27.2.1 (24B156)`.

## 1. Measured inventory

| Surface | State | Evidence |
|---|---|---|
| USB host link | Attached, `TrustedHostAttached=true`, pair record protection class 4 | `lab/snapshots/lockdown-20261207-214413.json` |
| Lockdown services (8) | `mobileactivationd`, `afc`, `heartbeat`, `diagnostics_relay`, `pcapd`, `syslog_relay`, `crashreportmover`, `crashreportcopymobile` | `lab/snapshots/service-surface-20261207-213025.json` |
| Lockdown services (12 refused) | `installation_proxy`, `springboardservices`, `mobilegestalt`, `afc2`, `mobilebackup2`, `mobilesync`, `file_relay`, and 5 more | same |
| Wi-Fi | Hardware present; setup requires network selection; host PC has no Wi-Fi adapter | `lab/device-info.json` (EthernetAddress present) |
| Bluetooth | On for proximity setup; address `<BLUETOOTH_ADDRESS>` | `lab/device-info.json` |
| Baseband | Powered, `BBInfoAvailable`, `BasebandVersion=8.10.01`, no SIM (`MobileSubscriberCountryCode=""`), ticket V2, `SKeyStatus=0` | `lab/device-info.json` |
| Cellular data / calls | Not provisioned; no SIM | measured |
| Setup captive-portal web sheet | **Process exists; content path UNVERIFIED** — `/WebSheet-2026-12-07-054949.ips` is listed in the device crash directory, so WebSheet ran on this build; rendering attacker content needs an external AP | `lab/snapshots/diag-type-20261207-222618.json`, crash-dir listing (AFC read denied pre-unlock) |
| Crash-report directory | Listable, read denied (`AFC UNKNOWN_ERROR`, data protection before first unlock) | `diag-type` probe; crash listing |
| Root filesystem / SSV | Not mounted, not writable | `afc-gate` snapshot: content writes denied |
| AFC root | `/var/mobile/Media` only; 0-byte create and `SET_FILE_TIME` succeed; write/truncate/rename/symlink denied | `lab/snapshots/afc-gate-20261207-185315.json` |
| Activation state | `Unactivated`; lockdown flag writes read back unchanged | `lab/snapshots/ack-flag-afc-20261207-211827.json` |

"Refused" means lockdownd returned an activation-gate error before starting the service; it is
not a missing binary. The service exists in the build and is gated by activation state.

## 2. What "reachable" means here

A CVE is **pre-activation reachable** only if attacker-controlled bytes arrive at code that is
running before activation, with no tap beyond what the hello screen already requires:

- USB: the host can send lockdown plists and, at a lower level, USB requests.
- Wi-Fi: beacons, probe responses, association and EAPOL frames, DHCP, captive-portal HTTP.
- Bluetooth: advertisements, scan responses, pairing frames, proximity-setup payloads.
- Baseband: cell broadcast / paging / NAS frames, only with radio coverage and a SIM profile.
- Setup web sheet: HTML/JS/media fetched over the joined Wi-Fi network.

An app-context bug ("An app may be able to…") is **not** reachable: there is no app, and
installing one requires activation or a signed profile, both unavailable.

## 3. Component → surface map (counts from catalog.json)

| Surface tag | Entries | Components | Can attacker bytes arrive pre-activation? |
|---|---|---|---|
| `wifi-frame` | 8 | Wi-Fi (7), Wi-Fi Connectivity (1) | Yes, with an AP in range. 4 fixed in 27.0, 3 in 27.2, **1 open (27.3)**. |
| `bt-radio` | 11 | Bluetooth (7), Core Bluetooth (2), AccessorySetupKit (1), AirPlay (1) | Yes, with a Bluetooth radio in range. 5 fixed in 27.0, 3 in 27.2, 2 in 27.2.1, **1 open (27.3)**. |
| `baseband-radio` | 6 | Baseband (3), Telephony (3) | Only with cellular coverage and a SIM profile; no SIM installed. **1 open (27.3)**. |
| `lan` | 9 | Always-On Processor (2), mDNSResponder (2), NetworkExtension (2), rapportd (2), AirPlay (1) | Only after joining a network; the hello screen's Wi-Fi join is the precondition. **4 open (27.3)**. |
| `thread-radio` | 1 | Thread | No Thread network joined. |
| `usb-host` | 4 | IOKit (2), CoreIO (1), USB (1) | Yes, the host is attached and trusted. **1 open (27.3, CoreIO `CVE-2026-132539`)**. |
| `setup-web` | 71 | WebKit (55), App Store (5), WebKit Process Model (3), WebRTC (3), WebKit Canvas (2), WebKit Storage (2), libxslt (1) | **Yes — proven live, manual join only** (AT1–AT6; 2026-12-27 manual join loaded `/crash/132521` and crashed WebContent.EnhancedSecurity twice): the captive sheet loads attacker HTML and runs JS, but only after a manual Wi-Fi join — CNA auto-join is refused in setup-assistant mode, and the sheet closes when the screen sleeps. **32 open (27.3/27.3.1)**. |
| `kernel-interface` | 57 | Kernel (50), Secure Exclaves (3), APFS (2), IOKit (2) | Only from a process that already runs and can call the interface. **13 open (27.3)**. |
| `cert-validation` | 6 | Security (6) | Only from a process evaluating a certificate; `mobileactivationd` does, but the bugs are fixed and require code in that process to exploit (plus `CVE-2026-114015` transport MITM, unmapped — see mechanisms.md). |
| `lockdown-daemon` | 6 | Security (6) | The daemons are reachable; no catalog entry names their parsers. |
| `sandbox-kernel` | 3 | Sandbox (1), Sandbox Profiles (2) | Only after code execution. |
| `usb-host` / `kernel-interface` overlap | — | IOKit (2) | IOKit drivers are reachable from userland, not directly from USB descriptors. |
| `app-only` | 162 | ImageIO 21, Model I/O 20, AVEVideoEncoder 14, SceneKit 14, CoreMedia 10, CoreAudio 8, Apple Neural Engine 7, and more | No delivery path pre-activation. |
| `unmapped` | 149 | Components not in the surface table (Accounts, Siri, Mail, etc.) | No delivery path unless a specific service is proven reachable. |

Counts are catalog entries, not unique CVEs across tags: a component can map to two surfaces
(for example AirPlay → `bt-radio` and `lan`), and the 484 advisory entries are unique.

## 4. Surface-by-surface assessment

### USB lockdown link
The trusted host can reach eight services. Published CVEs that apply:

- `CVE-2026-112479` (USB, 27.2) — "malicious USB device may cause unexpected system termination
  or read kernel memory", OOB read, fixed before 24B156.
- `CVE-2026-132539` (CoreIO, 27.3) — OOB read, **open on 24B156** (fixed only in 27.3+); we are
  the USB host, so this one is reachable from our side of the cable.
- `CVE-2026-84598` (MobileBackup, 27.0) and `CVE-2026-112612` (Accounts, 27.2) — arbitrary file
  read/write by a *trust-paired* host; the device is trust-paired, but the services that carry
  those paths are refused pre-activation.
- `CVE-2026-112652` / `CVE-2026-86881` (Security) — certificate validation logic, app context.

The eight reachable services have **no matching published CVE**. They are parser surfaces where
published coverage is zero, which makes them the only USB route that is not already closed by an
advisory — and the only way to test them is original fuzzing against the live daemons.

### Wi-Fi
Eight entries (seven fixed by 27.2; `CVE-2026-132526` added in 27.3 and **open on 24B156**).
The 27.0 set includes two radio-proximity memory-safety bugs
(`CVE-2026-86953` OOB write, `CVE-2026-86957` OOB read); the 27.2 set includes `CVE-2026-113909`
("corrupt process memory", input validation) and `CVE-2026-112622` (OOB read, radio range).
Any of these would run in a pre-activation network daemon. All but `CVE-2026-132526` are fixed
on 24B156 as published.
Testing the fix requires an AP and a crafted frame set; this host has no Wi-Fi adapter.

### Bluetooth
Eleven entries (ten through 27.2.1; `CVE-2026-113925` added in 27.3 and **open on 24B156**).
The strongest are `CVE-2026-65414` (27.0, OOB write → arbitrary code execution,
remote), `CVE-2026-86919` (27.0, stack overflow from a *paired* Bluetooth device → arbitrary
code execution), `CVE-2026-113970` (27.2.1, UAF, "attacker in Bluetooth range may corrupt
process memory", NVD 8.8), and the 27.2.1 pairing-logic set (`CVE-2026-113964/113965/113968/113969`).

The pairing set is interesting because it is the newest work in the catalog: all four are
credited to Apple, all fixed in 27.2.1, all reachable by radio. On 27.2 a Bluetooth device could
pair without user interaction; 27.2.1 restores the rate limit and the checks. On 24B156 the
bypass is closed. Even if it were open, pairing is not lockdown trust: it gives a Bluetooth
relationship, not a USB service or activation state.

### Baseband
Six entries (five fixed in 27.0; `CVE-2026-132471` Telephony added in 27.3, **open on 24B156**),
all denial-of-service or validation issues. No SIM is present,
so no carrier profile, no NAS/MM context. `SKeyStatus=0` and zero `SKeyHash` mean no ticket
material exists to attack locally.

### Setup web sheet
The only pre-activation surface that could run WebKit. 71 catalog entries map to `setup-web`
(55 WebKit, 5 App Store, 3 WebKit Process Model, 3 WebRTC, 2 WebKit Canvas, 2 WebKit Storage,
1 libxslt) after the 27.3/27.3.1 additions — 32 of them postdate 24B156 and are **open as
published**, including AT7's `CVE-2026-145377`, AT6's `CVE-2026-132515`, the JIT arb R/W
`CVE-2026-145404`, and the `web-sandbox-escape ×4` (`132385`, `132452`, `132520`, `132521`).

Status: **PROVEN live 2026-12-19/20 and 2026-12-27** (superseding the earlier unverified
verdict): the sheet exists at hello, resolves `captive.apple.com` through attacker DNS, loads
attacker HTML over HTTP, executes JavaScript in WebContent, and has been crashed on demand
(AT1–AT6 live, `cve/fixsites-at7.md`; CVE-2026-132521-A `/crash/132521` ran twice in the
16:18 sheet and produced two WebContent.EnhancedSecurity crash reports,
`cve/captive-join-gating-20261227.md`).

Gating (corrected 2026-12-27): after 16:00 the CNA **auto-join is refused in setup-assistant
mode** (`Unable to launch WebSheet because this network has become captive, adding the Wi-Fi
network to the 'do not join again soon' list`; `WebSheet cannot be used in setup assistant
mode anymore`); the sheet is reached only via a **manual Wi-Fi join** (`It's a manual join so
no further checks required`, Dec 20 22:32/22:43 and Dec 27 16:18). The sheet also closes when
the screen sleeps: the 300 s idle timer → `WebSheet Complete, result=4` → `Offline (websheet:
closed)` → network deny-listed for 600 s → WebSheet dies (Dec 27 16:28:16). The 27.3 open set
is therefore not hypothetical — it is the campaign's active target, and the escape-stage gap
beyond WebContent RCE is tracked in `activation-chain-design-20261222.md` §3.1.

### Radios in general
Wi-Fi and Bluetooth are up before activation by design (setup needs them). That is the only
reason any of the 484 entries are reachable at all. It also means the reachable set is small
and radio-specific; through 27.2.1 it was fully patched on 24B156, and the 27.3 additions
(above) re-opened one Wi-Fi, one Bluetooth, one Telephony and one CoreIO entry.

## 5. What the surface map proves

1. The published-CVE route is **gated by fix versions**: every entry mapped to a
   pre-activation surface was fixed in 27.0, 27.2 or 27.2.1 — until 27.3. The 27.3/27.3.1
   advisories (140 entries, fixed only after 24B156) are open on the device as published; that
   open set, not the older window, is where the live campaign works.
2. The activation stack itself (`mobileactivationd`, `lockdownd`, DataArk, ticket validation)
   has **zero** published CVEs across the full 484 — it has never been the subject of an Apple
   security note in this window (full-text re-verified 2026-12-22).
3. The only surfaces with no published coverage are the eight reachable lockdown services and
   the setup web sheet. Those are where a new bug would have to be, and both are testable only
   with the device in hand (USB) or an external AP (web sheet/Wi-Fi).

## 6. Live verification status of the reachable surfaces

| Surface | Test already run | Result |
|---|---|---|
| `mobileactivationd` | 7 valid commands, 88 `drmHandshake` mutations, 33 record shapes, 256-deep plist | No crash, no state change (`ma-hactivation` and parser snapshots) |
| Lockdown flags | `ActivationState=Activated`, `BrickState=false`, ack flag | Accepted, read back unchanged; services still refused |
| AFC | 45-op matrix incl. write, truncate, rename, symlink, hardlink | Content writes denied; only 0-byte create and `SET_FILE_TIME` |
| Diagnostics relay | 15 command variants incl. `All`, `MobileGestalt`, `IORegistry` | Success on legacy keys, `UnknownRequest` on the rest; no fault |
| Heartbeat | Marco/Polo | First message received, second receive timed out; no state change |
| `crashreport*`, `syslog_relay`, `pcapd` | inventory only | `pcapd` starts but streams 0 packets on an idle, network-less device (140 B pcapng); crash dir lists `WebSheet-2026-12-07-054949.ips`, reads denied pre-unlock |
| `diagnostics_relay` type corpus | 19 type/size cases, one fresh connection each, liveness + state after each | **Correction:** array/dict/data `Request` values each abort the relay (`-[__NSDictionaryM length]: unrecognized selector`), three `mobile_diagnostics_relay-*.ips` written; DoS, no primitive (`syslog-crash-20261208-004913.json`, `diag-crash-oracle-20261208-004124.json`) |
| AFC read gate | legacy `READ_FILE`, modern `FILE_OPEN`+`READ`, crash-dir `.ips` | Gate is opcode-level: owned file opens (status 0) but `READ` returns status 1; legacy `READ_FILE` status 6; `.ips` remains unreadable (`afc-read-gate-20261208-004854.json`) |
| `mobileactivationd` record surface | fresh session per case, correct `ActivationRandomness`, 26 structural mutations of `AccountToken`, `AccountTokenXML`, signature, cert, scalars | One deepest error stays `Invalid IMEI/MEID`; `token:empty`/`token:rand256` shift to `Failed to serialize data`; one non-actionable type-385 resource report sampled (pid 146 stayed alive); zero crashes (`ma-record-fuzz-20261208-010929.json`) |

## 7. Online re-run (2026-12-08, device on Wi-Fi)

The device was confirmed online before re-testing: `en0[802.11]`, IPv4, DNS, TLS flows
to `:443` from `trustd`/`fitcored`, mDNS responses. Re-running the full activation ladder
produced the same shapes as the offline runs:

| Measurement | Offline (2026-12-07) | Online (2026-12-08) |
|---|---|---|
| `CollectionBlob` | 33548 / 33554 B | 33570 B |
| `drmHandshake` | 1344 / 1352 B | 1348 B |
| `ActivationInfoXML` | 17580 / 17576 B | 17576 B |
| Baseband flags | ticket V2, no SIM, postponement false | identical |
| Deepest record error | `Invalid IMEI/MEID.` | `Invalid IMEI/MEID.` |

Full error chain measured on the online run:

```
Code=-2 "Failed to activate device."
  └─ Code=-1 "Failed to validate activation record with factory certificates."
       └─ Code=-1 "Invalid IMEI/MEID."
```

`HandleActivationInfoWithSessionRequest` fed the same record answers
`Request missing required key: Value`, so that command does not accept the record dict;
it expects a different `Value` shape and was not exercised further.

The only fault observed during the 26-case record run was a **type-385 non-actionable
report** sampled from `mobileactivationd[146]` (`Parsing corpse data for pid 146`,
`ReportCrashService` -> `ReportMemoryException`, `report not saved because it is
non-actionable`). The daemon kept the same pid and answered the next case, so this is a
transient resource sample, not a crash. A size ladder (4 KiB -> 1 MiB attribute) could
not reproduce it: latency rose 391 -> 556 ms, pid stable, zero reports.

Net: the online state changes nothing in the activation protocol. The wall remains the
Apple-signed V2 baseband ticket, and the only daemon-level faults found on 24B156 are
clean aborts (ObjC selector/type errors) or discarded resource samples - no memory
corruption and no controllable primitive.

## 8. Catalog extraction gaps (batch-2/3 triage, 2026-12-22/23)

Two CVEs referenced by triaged PoC repos are absent from `cve/catalog.json` (484 records,
5 advisories). Neither affects the component counts above - both are `needs exec`, outside
the pre-activation surface - but the gaps are recorded so the catalog's coverage claims
stay honest:

- **CVE-2026-132412** - decmpfs decompressor missing chunk-size validation ("Missed a
  Spot"). Its README says "Fixed: iOS 27.2 (24B115)" and links advisory 149230, whose
  other lines ARE in the catalog -> **extraction gap** (the record should exist with
  `fixed_in: 27.2`; patched on 24B156 either way, so surface status is unaffected).
- **CVE-2026-112520** - decmpfs page-in integer underflow in
  `AppleFSCompressionTypeZlib.kext` ("Bytes from the Abyss"). README claims a
  **26.6.1** fix; absent from all five 27.x advisories -> **status unknown** (almost
  certainly fixed before 27.0 GM, but nothing in the corpus proves it; its own PoC would
  settle it). Until then treat as unknown-but-probably-patched.

Also noted while cross-checking: **CVE-2026-145459** (MobileBackup, advisory 150281,
in-the-wild, fixed 27.3.1) IS present and correct - `fixed_in: 27.3.1`, `app-only`,
`file-rw`, `code-exec` -> open on 24B156 but requires exec + a backup flow, off this
surface (see `docs/notes/repo-triage.md` batch 3, Q4).
