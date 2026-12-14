# Sandbox Map — iOS 27.2.1 (24B156), iPhone13,2/iPhone13,3

Sources: `analysis\sandbox_profiles\com.apple.doorsd.sb` (extracted from
rootfs), `rootfs_listing.txt` (Sandbox/ContainerManager inventory),
`analysis\maps\ld_all.txt` + lockdownd disasm (§7 of FINDINGS.md),
FINDINGS §7.3 entitlements, DSC container-class plists, and live device log
`C:\3uTools\RealtimeLog\iPhone.log` (69 MB, 2026-12-08, Unactivated device).

## 1. Profile storage & architecture

- On-device profile files are sparse: `/System/Library/Sandbox/Profiles/`
  ships exactly **one** `.sb` file — `com.apple.doorsd.sb` (5,011 B, 160 lines).
  The remaining profiles are compiled into the sandbox policy in the DSC; one
  more profile file exists in the SystemOS cryptex:
  `/System/Library/Frameworks/JavaScriptCore.framework/framework.sb`.
- `doorsd.sb` (new iOS-27 "Doors" service — IntelligenceFlow/ModelCatalog
  gating) is a canonical modern profile: `(deny default)`, imports
  `system.sb` + `com.apple.corefoundation.sb`, denies
  `file-map-executable`, `process-info*` (except self), `nvram*`,
  `dynamic-code-generation`, `mach-priv-host-port`.
- Daemon sandboxes are enforced by the kernel (`Sandbox:` messages in the
  device log) with per-process policies; XPC reachability is separately
  gated by mach-lookup allow-lists inside each profile.

## 2. Container & extension-token model (the machinery worse_query abuses)

- **containermanagerd** (+ `containermanagerd.system`) issues sandbox
  extension tokens; live log shows the flow repeatedly:
  `Issuing token to pid … for identifier … extension class …`,
  `Consumed sandbox extension; path = …, handle = 1`,
  `Requesting container lookup; class = 13, … euid = 501`.
- Token/extension classes used in profiles: `com.apple.app-sandbox.read`,
  `com.apple.app-sandbox.read-write`, `com.apple.sandbox.application-group`,
  `com.apple.assets.read` (see doorsd.sb lines 69–72, 141–160).
- Container class definitions ship as plists in
  `ContainerManagerCommon.framework`: `Container.Class.{app,appData,daemon,
  framework,plugin,pluginData,systemData,systemGroup,tempDir,vpn,vpnData,
  xpcService,protectedSystem,perUserApp}` + `Container.Global{,.System,.Bundle}`,
  `Base/System/User/Platform/SingleDaemon/Containers.plist`.
  Supporting daemons: `com.apple.containermanagerd{,.system}.plist`,
  feature flag `FeatureFlags/Domain/containermanagerd.plist`.
- Frameworks: `ContainerManager{System,Common,User}.framework`,
  `MobileContainerManager.framework` (MCM APIs incl. the symlink family).

## 3. Sandbox-escape primitives assessed on this build

| # | Primitive | Status on 27.2.1 | Evidence |
|---|---|---|---|
| 1 | **hotd0g** — `resolveBookmarkData` missing `allowFileBookmarksAccess` gate | **Confirmed vulnerable** (instruction-level) | IMP @0x243e25010 has 0 `bl` to gate getters (0x248042e80/0x2480432a0); gated sibling `resolveFilePath` @0x243e249b4 does call them (deny `mov w2,#0x3f3`); 5 gate callers, resolveBookmarkData absent; live un-sandboxed `com.apple.siri.VoiceShortcuts.xpc` MachService (siriactionsd plist, no SandboxProfile) + `PhotosFileProvider.appex` with `/Containers/` R/W entitlements = both chain endpoints present |
| 2 | **worse_query** — container-manager symlink (WQGuard) | **Strong-indicator vulnerable** (fix matrix: exposed 27.0–27.2.1, fixed 27.3 beta 2+) | components present: containermanagerd, MCM symlink APIs, `container_copy_sandbox_token` trampoline (DSC `.28`, vm 0x200400000 region); exact gate trace not completed |
| 3 | Extension-token confusion (issue-extension with mismatched class) | Mitigated in profile layer (`require-all` + `with-filter extension …`, doorsd.sb 148–160); no bypass found | doorsd.sb |
| 4 | Safari `SandboxBroker` XPC | Present (`MobileSafari.app/XPCServices/com.apple.Safari.SandboxBroker.xpc` + AppPlaceholders copy) — normal, entitled design; not traced further | rootfs listing |

## 4. Gates protecting privileged daemons (sandbox-adjacent)

- **lockdownd** `spawn_and_handle_checkin` @0x10001fd04: AllowUnactivatedService
  allowlist (18/41 services) → brick-state deny → DeveloperMode deny →
  internal-client deny (state==4) → USBOnly → InstanceLimit → spawn
  (FINDINGS §8.3). Session/pair-record + `MKBDeviceUnlockedSinceBoot` gates in
  `handle_start_service_with_socket` @0x1000206b8.
- **lockdownd SCV/`lockdown_query`** fine-grained entitlement gate
  (`enforce_fine_grained_entitlements` @0x10001e3f8, host fn @0x100028840):
  requires `com.apple.private.lockdown.lockdown_query` only when the
  `SecureCopyValue` store key == `SCVEnabled`; default-unset = not tested
  (FINDINGS §8.8, Strong-indicator hardening gap).
- **mobileactivationd**: all 18 XPC ops gated by
  `com.apple.mobileactivationd.spi` via `isEntitled:` @0x100329058; inner gates
  add `com.apple.mobileactivationd.device-identifiers` (FINDINGS §8.4).
- **Entitlement surface** (FINDINGS §7.3): full entitlement lists per binary;
  the `/Containers/` R/W entitlement on PhotosFileProvider.appex is the
  noteworthy over-privileged edge feeding finding #1.

## 5. Live sandbox telemetry (Unactivated device, 2026-12-08)

Kernel `Sandbox:` denials sampled from `iPhone.log` (503 matches total):

- `IDSBlastDoorService deny(1) sysctl-read kern.bootargs`,
  `deny(1) mach-task-special-port-set self task-special-port:10`,
  `deny(1) system-fcntl 2`, `deny(1) syscall-unix 494` — BlastDoor hardening
  working as designed.
- `runningboardd deny(1) file-write-create /private/var/tmp/com.apple.runningboard`,
  `callservicesd deny(1) mach-lookup com.apple.managedconfiguration.profiled`,
  `sharingd deny(1) mach-lookup com.apple.findmy.findmylocate.fenceservice`,
  `siriactionsd deny(1) user-preference-read com.apple.assistant.*`,
  `CommCenterMobileHelper deny(1) file-write-create …/NSIRD_…`.
- Pre-activation visibility (FINDINGS §8.3): syslog_relay returned 22,493 B /
  172 messages in 3 s — process topology and state transitions readable while
  Unactivated; `containermanagerd_system` token issuance and
  `deviceaccessd` container paths (`/private/var/containers/Shared/SystemGroup/…`)
  fully visible in the same capture.
- Related: `DiagnosticExtensions.Sandbox.appex` ships as a sandbox-diagnostics
  extension; `/private/var/db/Sandbox` present (policy state dir).

## 6. Verdict

The sandbox layer on 27.2.1 is intact for token/class enforcement and
privileged-daemon gating, with **two real escape-relevant findings**:
hotd0g (Confirmed — missing bookmark-access gate + reachable un-sandboxed XPC
path) and worse_query (Strong-indicator — inside the unfixed window). No
additional escape candidate surfaced from the profile inventory or live denial
telemetry.
