# Activation relevance — which CVEs can move this device, and why none of them do

Target state: `iPhone13,2`, A14 `t8101`, iOS `27.2.1 (24B156)`, `Unactivated`,
`BrickState=true`, `BasebandActivationTicketVersion=V2`, `SKeyStatus=0`, zero `SKeyHash`,
no SIM, no iCloud account, USB attached and trusted. Desired end state: a home screen usable
on Wi-Fi only, without SIM or iCloud login.

## 1. The boundary as measured

`mobileactivationd` validates in six layers:

| Layer | Requirement | Measured behavior on 24B156 |
|---|---|---|
| L1 identity | Device identity present | Passes; device responds to `CreateActivationInfoRequest` |
| L2 session | Session info / nonce | `CreateTunnel1SessionInfoRequest` returns a blob; `drmHandshake` returns HTTP 200 |
| L3 tunnel | Activation info from Apple | `CreateTunnel1ActivationInfoRequest` returns plist; Albert stage 3 succeeds |
| L4 record | A structurally valid record | Missing `Value` → `Request missing required key: Value`; dict without token → `-1 Invalid activation nonce` |
| L5 signature | Record signed by Apple factory certificates | Token/XML/signature → `-2 Failed to validate activation record with factory certificates` |
| L6 baseband | V2 ticket bound to IMEI/MEID | No ticket material: `SKeyStatus=0`, zero `SKeyHash`; correct randomness/structure lands at `-1 Invalid IMEI/MEID` |

Nothing partial commits. Lockdown flag writes (`ActivationState=Activated`,
`BrickState=false`, `ActivationStateAcknowledged=true`) are accepted and read back unchanged.
AFC has no content-write path. The Albert session ends with a 43 KB `application/x-buddyml`
activation-lock document, not a record.

Consequently there are exactly four ways across the boundary:

| Way | Requirement | Published-CVE support |
|---|---|---|
| **W1** Code execution in `mobileactivationd`, `lockdownd` or `Setup.app` | A memory-safety or logic bug in those binaries, reachable pre-activation | **Zero** of the 484 entries name them |
| **W2** Root + write activation state (DataArk / protected files) | A root daemon compromise or a rootfs/SSV bypass | Reachable root primitives are all fixed; SSV not writable |
| **W3** Real baseband/SEP/bootchain primitive (ticket forgery, `should_hactivate` patch) | Bootchain or SEP compromise | No public A14 BootROM/SEP exploit; checkm8 ends at A11 |
| **W4** Server-side lock removal | Apple-side change | Out of local scope |

## 2. The closest CVEs, ranked by distance to W1/W2

Status legend: `FIXED` = advisory says fixed at or before 24B156; `PATCH-CHECK` = fix exists but
completeness not verified on the binary; `BLOCKED` = precondition cannot be met on this device.

| Rank | CVE | Release | Class | Impact (Apple) | Pre-activation reach | Status |
|---|---|---|---|---|---|---|
| 1 | CVE-2026-112652 | 27.2 | trust logic | malicious app may bypass certificate validation | only inside a process that validates certs | FIXED / app context |
| 2 | CVE-2026-86881 | 27.0 | cert validation | compromised intermediate CA may issue arbitrary-EKU certs | only inside a validating process | FIXED |
| 3 | CVE-2026-84598 | 27.0 | path traversal | trust-paired host can read/write arbitrary files | services refused pre-activation | FIXED / BLOCKED |
| 4 | CVE-2026-112612 | 27.2 | path handling | trust-paired host can read/write arbitrary files | services refused pre-activation | FIXED / BLOCKED |
| 5 | CVE-2026-112479 | 27.2 | USB OOB read | malicious USB device → termination or kernel memory read | USB host attached | FIXED / PATCH-CHECK |
| 6 | CVE-2026-65414 | 27.0 | BT OOB write | remote → termination or arbitrary code execution | Bluetooth range | FIXED / no BT adapter |
| 7 | CVE-2026-86919 | 27.0 | CoreBT stack overflow | paired BT device → arbitrary code execution | requires pairing first | FIXED / no BT adapter |
| 8 | CVE-2026-113970 | 27.2.1 | BT UAF | BT range → corrupt process memory (NVD 8.8) | Bluetooth range | FIXED in 24B156 / PATCH-CHECK |
| 9 | CVE-2026-113909 | 27.2 | Wi-Fi memory corruption | physical proximity → corrupt process memory | Wi-Fi range | FIXED / no Wi-Fi adapter |
| 10 | CVE-2026-112622 | 27.2 | Wi-Fi OOB read | radio range → termination | Wi-Fi range | FIXED / no Wi-Fi adapter |
| 11 | CVE-2026-86953 / 86957 | 27.0 | Wi-Fi OOB write/read | proximity → DoS / termination | Wi-Fi range | FIXED / no Wi-Fi adapter |
| 12 | CVE-2026-111497 | 27.2.1 | brotli OOB write | malicious input → memory corruption (NVD 9.2) | any brotli decode path (web sheet / HTTP) | FIXED in 24B156 / PATCH-CHECK |
| 13 | CVE-2026-86916 | 27.0 | Kernel UAF | app → kernel code execution | needs an app/kernel interface | FIXED |
| 14 | CVE-2026-43689 | 27.0 | Kernel permissions | malicious app → root | needs an app | FIXED |
| 15 | CVE-2026-112487 | 27.2 | Storage path | app → root | needs an app | FIXED |
| 16 | CVE-2026-112690 | 27.2 | WebContent escape | remote → break out of WebContent sandbox | setup web sheet only | FIXED / conditional |
| 17 | CVE-2026-113897 | 27.2 | WebKit process model | remote → break out of Web Content sandbox | setup web sheet only | FIXED / conditional |
| 18 | CVE-2026-86974 | 27.2 | WebKit type confusion | web content → memory corruption (public PoC exists) | setup web sheet only | FIXED / PoC on 27.0.1 |
| 19 | CVE-2026-113964 / 113965 / 113968 / 113969 | 27.2.1 | pairing logic | BT/AirPlay pairing without interaction, rate-limit bypass | radio range | FIXED in 24B156 |
| 20 | CVE-2026-86885 / 86879 / 86963 | 27.0 | Baseband validation | radio/network → DoS | needs cell coverage + SIM profile | FIXED / no SIM |

## 3. Deep dives

### 3.1 CVE-2026-112652 — certificate validation bypass (27.2)

Apple: "An malicious app may be able to bypass certificate validation. A logic issue was
addressed with improved state management." NVD: CWE-863-class authorization logic, app context.
This is the single most relevant published bug for a MITM of the activation exchange, because
`mobileactivationd` validates the record against Apple factory certificates at L5. If the bug
could be triggered inside `mobileactivationd`, an attacker-controlled record could pass L5.

Why it does not apply:

- The trigger is an app calling the certificate-validation API. There is no app.
- The bug is fixed in 27.2; 24B156 contains the fix.
- `mobileactivationd` does not accept a caller-supplied trust anchor; the record must be signed
  by Apple-issued factory certs, and the daemon's validation path is not exposed as a service.
- Even a successful L5 bypass would still need L4 (structurally valid record) and L6 (baseband
  ticket bound to IMEI), both of which are separate walls.

What would make it usable: code execution in `mobileactivationd` plus a validation-path bug
*not* fixed on 24B156. Neither exists in the catalog.

### 3.2 CVE-2026-86881 — EKU validation (27.0)

"An attacker with a compromised intermediate certificate authority may be able to issue
certificates with arbitrary extended key usages." This is the precise primitive an activation
MITM would want: a certificate that chains to a trusted intermediate but carries an arbitrary
EKU, potentially satisfying the factory-cert check. Two problems: it needs a compromised
intermediate CA (an attacker position we do not have), and it is fixed in 27.0, three releases
before the installed build. It is listed for completeness, not as a route.

### 3.3 CVE-2026-84598 / CVE-2026-112612 — arbitrary file read/write by a trust-paired host

Both entries are explicitly conditioned on "physical access to a trust-paired device". The lab
device is trust-paired (`TrustedHostAttached=true`, pair record class 4). On an older build this
is the class that would let a host write into protected paths without a kernel exploit.

Why it does not apply:

- `mobilebackup2`, `mobilesync` and `file_relay` are **refused** pre-activation; the path-carrying
  services never start (measured, service-surface snapshot).
- `CVE-2026-84598` is fixed in 27.0, `CVE-2026-112612` in 27.2; both are before 24B156.
- AFC, the one file service that is allowed, clamps to `/var/mobile/Media` and denies content
  writes; the 45-op matrix produced only 0-byte create and `SET_FILE_TIME`.

This is the closest published class to W2 (write protected files), and it is closed twice: by
fix version and by the activation gate on the service.

### 3.4 CVE-2026-112479 — USB OOB read (27.2)

"A malicious USB device may be able to cause unexpected system termination or read kernel
memory." The device is the USB *peripheral*; the host is the one sending requests. On this link
the host controls descriptors' requests, class requests and the lockdown byte stream, so this
bug is directionally interesting: it is one of the few entries whose attacker is a USB host.

Why it does not apply:

- Fixed in 27.2. The installed build is 27.2.1.
- It is an OOB *read*: at best an infoleak or panic, not a write primitive; an infoleak is useful
  only after a corruption bug exists.
- Reproducing it needs raw USB control transfers. The device's vendor interface is claimed by
  the Apple USB driver on Windows; binding WinUSB/libusb would break usbmux and the pairing
  channel, and the bug is fixed anyway.

### 3.5 CVE-2026-65414 / CVE-2026-86919 / CVE-2026-113970 — Bluetooth

- `65414` (27.0): OOB write, remote, "unexpected app termination or arbitrary code execution".
- `86919` (27.0): stack overflow, "an attacker with a paired Bluetooth device may be able to
  execute arbitrary code".
- `113970` (27.2.1): UAF, "an attacker in Bluetooth range may be able to corrupt process memory",
  NVD 8.8 / CWE-416.

`113970` is the newest and the most severe pre-auth radio bug in the catalog. It was fixed in the
installed build, credited to Apple (internal finding), which means the class was under active
review at 27.2.1 time.

Why it does not apply:

- 24B156 contains the fix.
- Even a working BT RCE lands in a Bluetooth daemon (`bluetoothd` / `BlueTool` context). It does
  not have activation authority. The chain would still need a sandbox escape and a kernel/root
  step.
- This host has no Bluetooth adapter (measured: `Get-PnpDevice -Class Bluetooth` empty), so the
  bug cannot be reproduced or fuzzed from this machine.

### 3.6 CVE-2026-113909 / 112622 / 86953 / 86957 — Wi-Fi

Four memory-safety bugs reachable by radio, two of them OOB writes. Wi-Fi is up pre-activation
because setup needs a network. This is the best *remote* start of a chain in theory.

Why it does not apply:

- All fixed before 24B156 (27.0 and 27.2).
- This host has no Wi-Fi adapter (Ethernet only), so no frame injection and no AP control.
- The payoff is code execution in a Wi-Fi daemon; activation authority is still elsewhere.

### 3.7 CVE-2026-111497 — brotli (27.2.1)

The only 27.2.1 entry that is both remotely triggerable in principle and a memory-corruption
write: "Processing maliciously crafted input may lead to memory corruption. An out-of-bounds
write issue was addressed with improved input validation." NVD scores it 9.2 (CWE-252 in NVD,
which conflicts with Apple's OOB-write description — a data-quality flag worth noting).

Reachability pre-activation depends entirely on whether a brotli decode path is exposed to
attacker bytes:

- If the setup captive-portal web sheet exists, HTTP `Content-Encoding: br` from a malicious AP
  is attacker-controlled input. That would make this the single most attractive 27.2.1 bug for
  this scenario.
- If the sheet does not exist, no pre-activation brotli consumer is reachable and the bug is
  app-only.

Status on 24B156: fixed by advisory. Fix completeness cannot be tested without a live decode
path, and the decode path itself is unverified. This is the top item for the AP test.

### 3.8 Kernel / root entries (86916, 43689, 112487, 28968, and 41 Kernel entries)

Every one is phrased "An app may be able to…". They require a userland process with a kernel
attack surface. On a hello-locked device there is no app. A radio or USB bug must first give
that process; then one of these bugs must still be present. All are fixed on 24B156, so the
second stage would have to be a new kernel bug. There is no public A14 kernel LPE for 27.2.1 in
the catalog or in the public repositories reviewed.

### 3.9 Sandbox / WebKit entries (112690, 113897, 86974, 112655, 112623, 112697)

These are the pivot stages of a web-sheet chain: WebContent RCE → sandbox escape → kernel LPE.
All fixed on 24B156; `86974` has a public PoC that was demonstrated on 27.0.1 (pre-fix), not on
27.2.1. Without the captive-portal sheet, there is no WebContent process to attack at all.

### 3.10 27.2.1 pairing set (113964, 113965, 113968, 113969) and Messages (113960, 113961)

The pairing CVEs restore rate limits and user-interaction checks for Bluetooth/AirPlay pairing.
On 27.2 an attacker in range could pair without interaction; 27.2.1 fixes it. The value of a
paired position is authorization, not memory control, and a Bluetooth pairing is not a lockdown
trust relationship. The Messages CVEs are account-based and need an iCloud identity. None touch
activation.

## 4. Chain math

To reach W2 (root + activation-state write) through published CVEs on a pre-fix build, the
minimum chain is:

1. **Initial access** — one radio or USB memory-corruption bug (e.g., 113970, 112479, 113909).
2. **Exploit development** — turn the crash into a controlled primitive: heap grooming, PAC/ASLR
   defeat, a call target in a daemon that runs as root or can reach one.
3. **Sandbox/privilege pivot** — if the daemon is sandboxed, a sandbox escape (112690/113897
   class) and a kernel LPE (86916/43689 class).
4. **Activation write** — root write to DataArk (`ActivationState=Activated`, `BrickState=false`)
   or into a protected activation path, then reboot and hope `mobileactivationd` accepts the
   state without a record.

Each stage is a separate published bug, all fixed on 24B156, and stage 4 is unproven on physical
hardware (the vphone result required an offline patch of `mobileactivationd`'s
`should_hactivate`, not a DataArk write alone). On the installed build the chain has **zero**
stages available from the catalog.

The alternative W1 chain is shorter in concept: a bug in one of the eight reachable lockdown
daemons. It has no published CVE, which is exactly why it is the only unexhausted route.

## 5. The MITM question, answered directly

The Albert exchange (device → Apple `/drmHandshake` and `/deviceActivation`) is the only place
where an attacker sits between the device and the activation authority. Three facts close it:

1. The device validates the returned record against Apple factory certificates inside
   `mobileactivationd` (L5). Apple's advisory lists no CVE in that daemon; the two certificate
   logic bugs in the catalog are app-context and fixed.
2. Installing a custom trust anchor pre-activation is not possible: profiles require setup or
   an unlocked UI, and the trust store is on the signed system volume.
3. Interception of TLS does not help without a validation bypass; the session is pinned to
   Apple's certificates and the device aborts at `-2` on any record it cannot chain.

A MITM is therefore not a bypass; it is a transport for a record that still has to pass L5 and
L6. The measured Albert run already shows the server returning an activation-lock document for
this device — the server-side state (Find My lock) is the authority, not the transport.

## 6. What "run the CVE" can and cannot mean here

The requested protocol — take the CVE, run it, see whether the patch holds — has three possible
execution environments, and only one exists:

| Environment | Available? | Why |
|---|---|---|
| The installed build (24B156) | Yes, but the CVE is fixed there by definition | Running a pre-fix PoC on a post-fix build only proves the fix, if it runs at all without the trigger context |
| A pre-fix build (27.0/27.0.1/27.2) on this device | **No** | Only 24B156 is signed; 27.2 and older cannot be installed (`api.ipsw.me`: signed=false) |
| A second device on a pre-fix build | No | Not in the lab |

So for the 27.0/27.2 entries, a live reproduction on this hardware is impossible. What remains:

- **Binary verification**: extract the shipped 24B156 artifacts and diff the vulnerable function
  against the 27.2/27.0 build. The kernelcache is encrypted; the dyld shared cache and rootfs
  are readable but require an 11.5 GB IPSW fetch and multi-GB extraction. Disk budget is the
  constraint (C: 11.5 GB free, D: 19.7 GB free at last measure).
- **Live verification on 24B156** for the surfaces that are reachable and have no published CVE:
  the eight lockdown services (USB) and, with an external AP/adapter, Wi-Fi/BT.
- **Crash-log feedback**: `crashreportcopymobile` is available pre-activation, so a daemon crash
  caused by a malformed input can be retrieved and used as an oracle even without symbols.

The catalog's verdict is therefore: **no published CVE is a route to a home screen on 24B156.**
The only measurable path left is original research on the reachable services. The next section
lists the tests that can actually produce a new result rather than re-confirm a fixed bug.

## 7. Next tests that can change the answer

| Test | Surface | Why it is the best remaining move | Blocker |
|---|---|---|---|
| Fuzz `pcapd` control protocol and packet-writer | USB, root daemon | Root daemon, binary protocol, no published coverage, reachable now | protocol undocumented; need client implementation |
| Fuzz `diagnostics_relay` with structured/oversized plists | USB, root daemon | Root daemon, 15 commands mapped, `UnknownRequest` paths untested for memory safety | none — can run now |
| Fuzz `crashreportmover` / `crashreportcopymobile` request paths | USB | File-path handling in a pre-activation service; read-only crash-log oracle | none — can run now |
| Capture device traffic during setup Wi-Fi join | `pcapd` → AP | Confirms whether the setup web sheet opens and what it fetches | no Wi-Fi adapter on host |
| Serve a captive portal with brotli/WebKit test content | AP + device | Tests 111497 fix completeness and web sheet existence | no Wi-Fi adapter |
| BT proximity-setup fuzzing on 24B156 | Bluetooth | The 27.2.1 pairing fixes show this path is actively reviewed; new logic bugs are plausible | no Bluetooth adapter |
| USB control-transfer fuzzing | USB | 112479 class; host-side code path | WinUSB rebinding would break usbmux |

The USB tests are executable from this machine today. The radio tests require hardware this
host does not have; they stay `UNVERIFIED` until an adapter or an external AP is attached.

## 8. Verdict

| Question | Answer |
|---|---|
| How many iOS 27 → 27.2.1 CVEs are there? | 344 (163 + 172 + 9, no overlap). |
| How many name the activation stack? | 0. |
| How many are reachable pre-activation? | ~30 candidate entries (radio/USB/web sheet); 0 verified exploitable on 24B156. |
| How many are unfixed on 24B156? | 0 by advisory. |
| Can any published CVE produce a home screen? | No, not alone and not as a published chain: every stage is fixed, and no stage reaches activation authority. |
| What is left? | New bugs in the eight reachable lockdown services (USB, testable now); radio bugs on the pre-activation radios (needs adapters); fix-completeness testing of 112479/113970/111497 (needs binary diff or a live decode/frame path). |
| Is the MITM plan viable? | No. The record still has to pass L5/L6 inside `mobileactivationd`; no published trust bug is present or reachable there. |

## 9. iOS 27.3 (APPLE-SA-150141, released 2026-12-14) — the first OPEN-on-24B156 set

**This section amends §4, §6 and §8.** iOS 27.3 (build 24C69) shipped one day before this
analysis pass. The device runs 24B156 (27.2.1), so **all 137 entries of APPLE-SA-150141 are
OPEN on this device** — the catalog's "0 unfixed" verdict (§6, §8) no longer holds. 24C69 is
signed (`api.ipsw.me`: signed=true, released 2026-12-14), so the build is also *installable*;
we stay on 24B156 deliberately because the open bugs are the research surface.

Zero of the 137 entries name mobileactivationd, lockdownd, or anything in the activation
stack — the third consecutive advisory with no activation CVE. The value of 27.3 is not a
direct activation bug; it is the first set of **unfixed, reachable primitives** on this build.

### 9.1 Attacker-position classification (Apple's own Impact text, not a heuristic)

| Impact prefix (verbatim) | Count | Position |
|---|---|---|
| "An app may be able to…" | 48 | app context — dead until a spawn channel exists |
| "Processing maliciously crafted…" / "Parsing…" / "Extracting…" | 64 | file/content parsing — needs an app to open the file |
| "A remote attacker may be able to…" | **9** | network-reachable — our LAN/baseband position |
| "An attacker in/on … (network / proximity / physical)" | 4 | proximity — LAN, BT, USB, radio |
| "A malicious USB device…" | **1** | USB host — **we are the host, connected now** |
| "A malicious website…" / "Maliciously crafted web content…" | 2 | web — captive-portal channel during Hello Wi-Fi setup |
| "An attacker (may / that has already…)" | 4 | position unspecified or post-LPE (Secure Exclaves ×2 need kernel exec first) |

### 9.2 The reachable set — every entry this rig can touch today

Live daemon confirmation (proc-enum-20261214-110350.json, 480 procs): **rapportd, mDNSResponder,
bluetoothd, symptomsd, mobileactivationd are all running pre-activation.** wirelessproxd,
WiFiAnalytics, kernelmanagerd are not.

| CVE | Component | Bug (Apple) | Impact | Our position |
|---|---|---|---|---|
| CVE-2026-132463 | Kernel | double free | **corrupt kernel memory** + system termination | remote — LAN |
| CVE-2026-132460 | Kernel | integer underflow | **corrupt kernel memory** + system termination | remote — LAN |
| CVE-2026-132534 | Kernel | race condition | system termination | remote — LAN |
| CVE-2026-132447 | rapportd | integer overflow | corrupt process memory / DoS | LAN — daemon confirmed running |
| CVE-2026-145399 | Always-On Processor | buffer overflow | heap corruption / termination | remote |
| CVE-2026-132547 | Always-On Processor | auth missing | intercept+alter network traffic | privileged network position (we can MITM the device's LAN traffic) |
| CVE-2026-132539 | CoreIO | OOB read | **read kernel memory** + system termination | **malicious USB device — we are the USB host** |
| CVE-2026-132508 | Logging | (unspecified) | **read kernel memory** + system termination | position unspecified — syslog reachable pre-activation |
| CVE-2026-145421 | Secure Exclaves | permissions | **privilege escalation** | position unspecified |
| CVE-2026-145402 / 145396 | Secure Exclaves | memcorrupt / int overflow | bypass kernel memory protections | **post-LPE only** ("already achieved kernel code execution") |
| CVE-2026-132526 | Wi-Fi | OOB write | corrupt process memory | physical proximity — same WLAN |
| CVE-2026-113925 | Bluetooth | type confusion | app termination | local network (BT radio) |
| CVE-2026-132385 | App Store | (unspecified) | leak sensitive user information | remote |
| CVE-2026-132546 / 132551 / 132552 | ImageIO / Model I/O ×2 | parsing | app termination / DoS | remote |
| CVE-2026-132471 | Telephony | input validation | baseband DoS | remote (cellular) |
| CVE-2026-145416 / 145424 | WebKit | iframe sandbox / cross-origin | sandbox policy violation / data exfiltrate | malicious web content — captive portal on Hello-screen Wi-Fi join |
| CVE-2026-132385 + 132452 + 132520/132521 | App Store / WebKit | web-sandbox-escape ×4 | sandbox escape | web channel, pairs with the WebKit RCE set (24 entries, setup-web) |

App-context set that a spawn channel would revive (the payoff list): Storage rootfs-write ×2
(114016, 132402), AMFI priv-escalation (132369), Siri/Software-Update protected-fs-write
(132382, 132430), CoreMedia/FaceTime/TCC sandbox-escape ×4, BackBoardServices keylog (145401),
Accounts auth-state (145419), kernel LPE set (113926 PAC-bypass, 132409 UAF, 132439/132534
races, 145403 UAF).

### 9.3 Chain math, updated (amends §4)

A candidate chain whose every stage is **OPEN on 24B156 and reachable from this rig's exact
position** (USB host + same LAN):

1. **Leak** — CVE-2026-132539 (CoreIO OOB read): malicious USB device reads kernel memory →
   KASLR/heap defeat. We are the connected USB host.
2. **Kernel corruption** — CVE-2026-132463 (double free) or CVE-2026-132460 (int underflow):
   remote, corrupt kernel memory → controlled kernel R/W.
3. **Post-LPE hardening bypass** — CVE-2026-145402/145396 (Secure Exclaves, kernel-memory-
   protection bypass) — only if the SE blocks the write path.
4. **Activation write** — root → DataArk (`ActivationState=Activated`, `BrickState=false`) →
   reboot → UI skip. (Stage 4 unchanged from §4; still unproven on physical hardware — the
   vphone result needed a `should_hactivate` patch, not a DataArk write alone.)

Secondary openings: rapportd LAN memory corruption (userland foothold, daemon confirmed
running); WebKit ×24 + web-sandbox-escape ×4 via a captive portal served during Hello-screen
Wi-Fi join (the setup-web channel); AOP heap corruption (145399) from the network.

**Honest status:** every line above is advisory text + live daemon presence — **zero PoCs,
zero live triggers, zero exploits.** Apple's one-line descriptions ("a double free was
addressed with improved memory management") identify the bug class, not the site. Stage 1–2
development requires the kernelcache, which ranged IPSW extraction now makes pullable per-
entry (§6's "11.5 GB fetch" constraint is lifted — only named entries are downloaded). This
is original-vulnerability-research territory: a plausible, fully-unfixed path, not a turnkey
one.

### 9.4 What would change the answer next

| Test | Cost | Why |
|---|---|---|
| Ranged-pull `kernelcache.release.*` from 24B156 + 24C69 IPSWs, diff the remote-kernel sites (132463/132460/132534) | ~0.5–1 GB, hours of RE | turns one-line advisory text into the exact patched function — the standard patch-diff route to a trigger |
| Ranged-pull rootfs entries: `/System/Library/Lockdown/Services.plist`, launchd plists, rapportd, mobile_storage_proxy, amfid | ~7 GB (rootfs dmg), selective extraction | answers the DevMode/amfi.lockdown gate (is the service name-unknown or policy-gated?) and unlocks RE of the foothold daemons |
| Serve a captive portal on the lab AP during Hello-screen Wi-Fi join, watch for the WebKit sheet | minutes, needs AP control | confirms the setup-web channel exists pre-activation; 24 WebKit RCE entries sit behind it |
| rapportd LAN fuzzing (integer-overflow site unknown) | hours | daemon is running now; a crash is an oracle even without symbols |

