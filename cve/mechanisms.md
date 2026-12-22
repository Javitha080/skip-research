# Mechanisms — what each bug class in the catalog can and cannot do

Apple's advisory text is one or two sentences per CVE. It names the class ("out-of-bounds
write", "use after free", "logic issue") and the impact ("arbitrary code execution", "unexpected
termination"). It never names the function, the object, or the fix. This file explains what each
class means mechanically, what it needs to become a primitive, and how many catalog entries
carry it.

Counts come from `catalog.json → counts.by_impact_class`. A record can match more than one
class (for example "unexpected termination or corrupt kernel memory" counts as both `dos` and
`kernel-memory`), so the column does not sum to 484. (Counts refreshed 2026-12-22 after the
27.3 and 27.3.1 advisories were folded into the catalog.)

| Class | Catalog entries | Apple's phrasing | Mechanical meaning | Convert to a primitive needs |
|---|---|---|---|---|
| `dos` | 197 | "unexpected system termination", "denial-of-service" | Fault in a parser or state machine: null deref, assertion, watchdog, panic. | Nothing — a crash is the result. Only useful as a liveness/coverage signal in fuzzing. |
| `info-disclosure` | 74 | "access sensitive user data", "read kernel memory", "fingerprint" | Logic/authorization leak or OOB read returning data to the attacker. | A channel to return the data, plus the data being useful (addresses, keys, tokens). |
| `memory-corruption` | 69 | "corrupt process memory", "memory corruption" | Heap/stack corruption in a userland process. | Precise heap layout, a write primitive, ASLR/PAC defeat, and a target worth hijacking (a root daemon). |
| `kernel-memory` | 55 | "corrupt kernel memory", "read kernel memory", "kernel memory layout" | Kernel OOB/UAF/infoleak. | An existing kernel attack surface reachable from the compromised process; then a separate control-flow step. |
| `code-exec` | 19 | "arbitrary code execution" | The vendor states the bug is exploitable to code execution in some context. | The stated context is the whole problem: app, WebContent, paired-device daemon, etc. |
| `sandbox-escape` | 8 | "break out of its sandbox" | Crosses a sandbox boundary from a compromised process. | An initial compromised process inside that sandbox. |
| `pairing-bypass` | 7 | "pair without user interaction", "bypass rate limit" | Authentication/state logic in pairing. | A paired peer is not code execution; it is an authorization position. Only useful if the paired role carries a service. |
| `root` | 4 | "gain root privileges" | Local privilege escalation to uid 0. | Code execution as a non-root user first. |
| `arbitrary-file-rw` | 2 | "read and write arbitrary files" | Path handling bug in a host-facing service. | A trust-paired host connection **and** the service being allowed pre-activation. |
| `kernel-code-exec` | 2 | "execute arbitrary code with kernel privileges" | Kernel LPE stated by Apple. | A kernel attack surface reachable from userland. |
| `trust-bypass` | 1 | "bypass certificate validation" | X.509 chain/EKU logic flaw. | Code execution in the process that evaluates the certificate, or control of the certificate input. |

## Class-by-class notes

### Out-of-bounds write (heap/stack)
The dominant memory-safety class in the catalog (ImageIO, FontParser, CoreMedia, WebKit, USB,
Bluetooth, Kernel). An OOB write gives corruption adjacent to the object; converting it to
control flow requires the adjacent object to be attacker-controlled and the write value to be
useful. Modern iOS adds PAC on arm64e and heap randomization, so most public PoCs stop at a
crash. In a **pre-activation radio daemon** the value is different: the daemon runs before any
user interaction, so even a crash is a measurable oracle (`crashreportcopymobile` can retrieve
the panic/crash log). A stable corruption primitive there is the only no-interaction start of a
chain.

### Out-of-bounds read / infoleak
Returns memory past a buffer. On its own it discloses; chained, it defeats ASLR or leaks keys.
The catalog's `kernel-memory` entries are mostly this class. Pre-activation, the only surfaces
that return data to an unauthenticated peer are the radio stacks and USB; userland parsers
return data to an app that does not exist yet.

### Use-after-free / double free / type confusion
Object lifetime or type-tag errors. They convert to a write/control primitive when the freed
slot can be reallocated with attacker data (UAF) or when a type check is skipped (confusion).
`CVE-2026-113970` (Bluetooth, 27.2.1) is a UAF reachable "in Bluetooth range" — the highest
severity radio bug of the 27.2.1 set (NVD 8.8, CWE-416). It is fixed in the installed build.

### Race conditions
Two threads disagree about state (often a refcount or a lock). Exploiting requires winning a
window; on iOS the window is usually widened by CPU load or by repeated attempts. The catalog's
Kernel race entries are app-context LPEs; they need a kernel call interface and many attempts.

### Path handling / traversal
A trusted service accepts a path and normalizes it incorrectly. The only catalog bugs of this
class (`CVE-2026-84598` MobileBackup, `CVE-2026-112612` Accounts) are explicitly conditioned on
"physical access to a trust-paired device". The lab device is trust-paired
(`TrustedHostAttached=true`, measured in `lockdown-20261207-214413.json`), but the services that
carry those paths (`mobilebackup2`, `file_relay`, `mobilesync`) are refused pre-activation
(measured, service-surface snapshot). So the pair of conditions cannot be met on 24B156.

### Authorization / authentication logic
Missing entitlement check, missing rate limit, state machine confusion. These yield data access
or a pairing position, not memory control. The four 27.2.1 pairing CVEs are this class: on 27.2
a Bluetooth device could pair without user interaction and bypass the code-attempt rate limit;
27.2.1 restores the checks. The value to this project would be a *paired position* — but iOS
pairing does not grant lockdown trust, so it still does not reach activation state.

### Certificate validation
`CVE-2026-112652` ("malicious app may bypass certificate validation") and `CVE-2026-86881`
("compromised intermediate CA may issue certificates with arbitrary EKUs") are the two entries
that touch trust evaluation. The activation record is validated by `mobileactivationd` against
Apple factory certificates; a trust bypass *in that process* would be the cleanest MITM
primitive. Both are logic-level and both are fixed before 24B156. More importantly, both are
described in app context: triggering them requires running code that calls the validation API,
which the hello screen does not offer.

The 27.3.1 advisory adds a third, and it is **open on 24B156**: `CVE-2026-114015` (boringssl,
fixed only in 27.3.1) — `_boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs` continues
past an unparsable leaf, so a privileged-network-position attacker serves a chain the device
accepts. It is a transport-position bug, not a validation bypass *inside* `mobileactivationd`
(see `activation-relevance.md` §5): the record still has to pass L5/L6 locally. Its value is
as a live oracle — the device's own activation TLS becomes readable/mutable on a hijacked path
(`CVE-2026-114015-main/` ships a working MITM proxy).

### Sandbox escape
Only useful after code execution inside a sandbox. `CVE-2026-112690` (App Store → WebContent
sandbox escape) and `CVE-2026-113897` (WebKit Process Model) are the relevant entries for a
web-sheet chain: WebContent RCE first, then the sandbox escape, then a kernel LPE. Both are
fixed before 24B156 — **but the 27.3 advisory re-opens the stage**: `web-sandbox-escape ×4`
(`CVE-2026-132385`, `CVE-2026-132452`, `CVE-2026-132520`, `CVE-2026-132521`) are fixed only
in 27.3+, therefore live on 24B156, advisory-text only (no PoCs anywhere — the same state AT7's
`CVE-2026-145377` was in before its fix site was recovered). This is the chain's stage-1
candidate set; see `activation-chain-design-20261222.md` §3.1.

### Kernel LPE
`CVE-2026-86916` (27.0, UAF → kernel code execution) and `CVE-2026-43689` (27.0, permissions →
root) are the two explicit escalations. Both require an app or process already running. On a
hello-locked device there is no app. A radio/USB bug must first give that process.

## The delivery problem

The catalog's 484 entries sort into three delivery buckets:

| Delivery | Count (by surface tag) | Requires |
|---|---|---|
| App / unlocked UI / file open | 162 (`app-only`) | An installed app or user interaction — unavailable pre-activation |
| Kernel interface | 57 (`kernel-interface`) | An existing process with a kernel attack surface |
| Network/radio/USB | ~39 (`wifi-frame` 8, `bt-radio` 11, `baseband-radio` 6, `lan` 9, `usb-host` 4, `thread-radio` 1) | Only proximity or a cable |
| Setup web sheet | 71 (`setup-web`) | The captive-portal web view must exist and accept attacker content |

Only the last two buckets can start a chain on this device. Through the 27.2.1 advisory both
were fully patched as published; the 27.3/27.3.1 additions (140 entries) re-open them: **32
new `setup-web` entries** — including AT7's `CVE-2026-145377`, the JIT arb R/W
`CVE-2026-145404`, AT6's `CVE-2026-132515` and the `web-sandbox-escape ×4` — plus new radio
and USB entries (`CVE-2026-132526` Wi-Fi, `CVE-2026-113925` Bluetooth, `CVE-2026-132471`
Telephony, `CVE-2026-132539` CoreIO, `CVE-2026-145399`/`132547` AOP). That live set is the
open question this project now tests empirically, per bug, in `activation-relevance.md` and
`fixsites-at7.md`.
