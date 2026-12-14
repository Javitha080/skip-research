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
| `wifi-frame` | 7 | Wi-Fi (6), Wi-Fi Connectivity (1) | Yes, with an AP in range. 3 bugs fixed in 27.0, 3 in 27.2. |
| `bt-radio` | 10 | Bluetooth (6), Core Bluetooth (2), AccessorySetupKit (1), AirPlay (1) | Yes, with a Bluetooth radio in range. 5 fixed in 27.0, 3 in 27.2, 2 in 27.2.1. |
| `baseband-radio` | 5 | Baseband (3), Telephony (2) | Only with cellular coverage and a SIM profile; no SIM installed. |
| `lan` | 4 | NetworkExtension (2), rapportd (1), AirPlay (1) | Only after joining a network; the hello screen's Wi-Fi join is the precondition. |
| `thread-radio` | 1 | Thread | No Thread network joined. |
| `usb-host` | 3 | USB (1), IOKit (2) | Yes, the host is attached and trusted. |
| `setup-web` | 37 | WebKit (30), WebKit Canvas (2), WebKit Process Model (2), App Store (3) | **Conditional** on the captive-portal sheet existing and rendering attacker content. |
| `kernel-interface` | 43 | Kernel (41), IOKit (2) | Only from a process that already runs and can call the interface. |
| `cert-validation` | 6 | Security (6) | Only from a process evaluating a certificate; `mobileactivationd` does, but the bug is fixed and requires code in that process to exploit. |
| `lockdown-daemon` | 6 | Security (6) | The daemons are reachable; no catalog entry names their parsers. |
| `sandbox-kernel` | 3 | Sandbox (1), Sandbox Profiles (2) | Only after code execution. |
| `usb-host` / `kernel-interface` overlap | — | IOKit (2) | IOKit drivers are reachable from userland, not directly from USB descriptors. |
| `app-only` | 86 | ImageIO 17, AVEVideoEncoder 11, SceneKit 10, CoreMedia 8, Model I/O 8, FontParser 7, and 25 more | No delivery path pre-activation. |
| `unmapped` | 142 | Components not in the surface table (Accounts, Siri, Mail, etc.) | No delivery path unless a specific service is proven reachable. |

Counts are catalog entries, not unique CVEs across tags: a component can map to two surfaces
(for example AirPlay → `bt-radio` and `lan`), and the 344 advisory entries are unique.

## 4. Surface-by-surface assessment

### USB lockdown link
The trusted host can reach eight services. Published CVEs that apply:

- `CVE-2026-112479` (USB, 27.2) — "malicious USB device may cause unexpected system termination
  or read kernel memory", OOB read, fixed before 24B156.
- `CVE-2026-84598` (MobileBackup, 27.0) and `CVE-2026-112612` (Accounts, 27.2) — arbitrary file
  read/write by a *trust-paired* host; the device is trust-paired, but the services that carry
  those paths are refused pre-activation.
- `CVE-2026-112652` / `CVE-2026-86881` (Security) — certificate validation logic, app context.

The eight reachable services have **no matching published CVE**. They are parser surfaces where
published coverage is zero, which makes them the only USB route that is not already closed by an
advisory — and the only way to test them is original fuzzing against the live daemons.

### Wi-Fi
Seven entries, all fixed by 27.2. The 27.0 set includes two radio-proximity memory-safety bugs
(`CVE-2026-86953` OOB write, `CVE-2026-86957` OOB read); the 27.2 set includes `CVE-2026-113909`
("corrupt process memory", input validation) and `CVE-2026-112622` (OOB read, radio range).
Any of these would run in a pre-activation network daemon. All are fixed on 24B156 as published.
Testing the fix requires an AP and a crafted frame set; this host has no Wi-Fi adapter.

### Bluetooth
Ten entries. The strongest are `CVE-2026-65414` (27.0, OOB write → arbitrary code execution,
remote), `CVE-2026-86919` (27.0, stack overflow from a *paired* Bluetooth device → arbitrary
code execution), `CVE-2026-113970` (27.2.1, UAF, "attacker in Bluetooth range may corrupt
process memory", NVD 8.8), and the 27.2.1 pairing-logic set (`CVE-2026-113964/113965/113968/113969`).

The pairing set is interesting because it is the newest work in the catalog: all four are
credited to Apple, all fixed in 27.2.1, all reachable by radio. On 27.2 a Bluetooth device could
pair without user interaction; 27.2.1 restores the rate limit and the checks. On 24B156 the
bypass is closed. Even if it were open, pairing is not lockdown trust: it gives a Bluetooth
relationship, not a USB service or activation state.

### Baseband
Five entries, all fixed in 27.0, all denial-of-service or validation issues. No SIM is present,
so no carrier profile, no NAS/MM context. `SKeyStatus=0` and zero `SKeyHash` mean no ticket
material exists to attack locally.

### Setup web sheet
The only pre-activation surface that could run WebKit. 37 catalog entries map to `setup-web`
(30 WebKit, 2 WebKit Canvas, 2 WebKit Process Model, 3 App Store). If the sheet exists, it is
the single richest remote surface on the device: HTML/JS is attacker-controlled from any AP the
user joins. If it does not exist (or if setup only shows a native Wi-Fi picker), these 37 are
app-only and dead.

Status: **unverified**. Verifying needs an external AP with a captive portal and a way to
observe whether the device opens a web view (DNS/HTTP logs on the AP). This host has Ethernet
only, so the test cannot run from this PC.

### Radios in general
Wi-Fi and Bluetooth are up before activation by design (setup needs them). That is the only
reason any of the 344 entries are reachable at all. It also means the reachable set is small,
radio-specific, and fully patched on 24B156.

## 5. What the surface map proves

1. The published-CVE route is **fully gated by fix versions**: every entry mapped to a
   pre-activation surface is fixed in 27.0, 27.2 or 27.2.1, and the device runs 27.2.1.
2. The activation stack itself (`mobileactivationd`, `lockdownd`, DataArk, ticket validation)
   has **zero** published CVEs in the 344 — it has never been the subject of an Apple security
   note in this window.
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
