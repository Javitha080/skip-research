# m2scaler-rw — assessment (2026-12-20)

Repo: `m2scaler-rw-main/` (downloaded zip, no `.git`, no license — "published
for reading and for reproduction on hardware you own"). Produced by an
agentic system, per its own README ("Expect slop").

## What it claims (and demonstrates)

One app-controlled field, one hardware row walk:

1. **Parser trusts the pitch.** `IOSurfaceCreate` accepts a hand-built
   plane dictionary whose `IOSurfacePlaneBytesPerRow` (pitch) is far above
   the natural value, while `IOSurfaceAllocSize` stays where the compressed
   tile geometry (compression type 3 / address format 5) put it. The pitch
   is *not* part of the allocation decision.
2. **Driver programs it.** `AppleM2ScalerCSCDriver` (IOSurfaceAccelerator /
   MSR scaler) writes that pitch into SRC MSR 0x258/0x25c/0x260 and DST MSR
   0x3c0/0x3c4/0x3c8 without reconciling it against plane size.
3. **Hardware walks with no length register.** Rows are fetched as
   `base + k * pitch`, k = 0..rows-1; nothing says "stop after N bytes".
4. **One guard page.** Each surface's DMA mapping in the shared dart-scaler
   IOVA space (mapper 0) is followed by a single DART guard page. Crossing
   it faults/panics; landing in the neighbouring mapping does not.

Two arms (both observed per the README's claim table):
- **Read** — inflated pitch on the *source*: neighbour rows are read into a
  normal app-readable destination = OOB read returned to userspace.
- **Write** — inflated pitch on the *destination*: decoded source rows land
  at `base + k * pitch` in neighbouring DMA mappings. Payload constrained to
  what the scaler decodes (not arbitrary bytes).

Claim table limits, quoted: kernel memory reachable = **"Not claimed, not
observed"**; cross-process = **not demonstrated**; CVE/advisory mapping =
**"Not confirmed — no attribution"**. The primitive is confined to surface
DMA mappings in the dart-scaler IOVA space.

## Files

- Host probes (Mac only, `xcrun clang` + macOS SDK; `m2s_accel_probe` links
  the private `IOSurfaceAccelerator` framework): `m2s_probe.c`,
  `m2s_parser_probe.c`, `m2s_pitch_probe.c`, `m2s_offset_probe.c`,
  `m2s_accel_probe.c`, `run.sh`.
- Device PoCs (`.m`, one cell at a time, fsync-logged before each risky
  transform so the last line survives a panic): `poc_m2s_dev`,
  `poc_m2s_pitch_dev` (both arms), `poc_m2s_offset_jump` (victim spray),
  `poc_m2s_write_content` (does the OOB write carry source content?),
  `poc_m2s_offset_readback`, `poc_m2s_crossproc` (XPC-assisted
  cross-process landing attempt — not demonstrated).

## Requirements vs. this workspace

- **DirtySlide harness is NOT in the repo** — device PoCs are sources only.
  Harness must be built with Xcode for `iphoneos`, self-signed, installed
  on the owner's device.
- This workspace is Windows; no Mac/Xcode here. Host probes can't run here;
  device PoCs can't run at all without the harness + a signing toolchain.
- README safety: never run an inflated-pitch transform on the Mac; a
  guard-page hit is expected to panic the device (treat as result).

## Advisory cross-reference (Ravel, 24B156 → 24C69)

The 27.3 build diff shows component **`IOSurfaceAccelerator — 1 changed`**
(`/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/`,
5 exact record changes: tier +12, functions +10, undefined imports +10,
C strings +8, match +20) mapped to:

> **CVE-2026-132377, CVE-2026-145423** — "An app may be able to cause
> unexpected system termination or corrupt kernel memory. An out-of-bounds
> write issue was addressed with improved bounds checking."
> CVE-2026-132377: Apple, greenbynox, Franco Belman at Blackwing
> Intelligence, Vladislav Shevchenko (Positive Technologies);
> CVE-2026-145423: Apple. (Acknowledged: Josh Maine of Calif.io.)

Assessment:

- **Class, component, and timing all line up** with the m2scaler mechanism
  (sandboxed app, IOSurfaceAccelerator prepare path, OOB write, kernel
  memory corruption). The fix living in the *framework* is consistent:
  bounds-checking the plane fields before TransferSurface ever reaches the
  driver is exactly where a pitch/allocation reconciliation check would go.
- **Not proof of identity.** The repo has no attribution, Apple credits
  different researchers, and the scaler/pitch class is generic enough that
  this may be an independent finding of the same family. Treat the mapping
  as *strong circumstantial, unconfirmed* — the repo itself defers the
  mapping to the vendor ("If a vendor maps this to an advisory later, that
  mapping is theirs to make").
- **Phone status: UNFIXED.** The fix ships in iOS 27.3 (24C69, 14 Dec
  2026); the target iPhone13,2 runs 27.2.1 (24B156). Same build diff
  confirms WebKit 625.2.8.10.7 and xnu-13432.42.3~28 are unchanged
  24B119 → 24B156, so nothing else about the phone changed either.

## Bottom line

- A **sandboxed, no-entitlement IOSurface OOB read/write primitive against
  hardware the user owns**, unfixed on the target build, with an advisory
  (CVE-2026-132377/145423) that very likely covers this class.
- **Not directly runnable here**: missing DirtySlide harness, no Mac/Xcode
  in this workspace, and the repo ships no KRW payload — it is crash
  oracles and probes by design. Read arm (neighbour data into userspace)
  is the interesting half for a leak; write arm is content-constrained.
- Verdict for the exploit-collection triage: **keep — highest-value native
  item so far after DarkSword's dismissal**, but it needs a harness +
  toolchain it does not ship before anything can be observed on the phone.

## Related status notes (same intake, 2026-12-20)

- **CVE-2026-86990 (CMCapture camera permission bypass, dbg.re)** —
  **patched on the phone.** Fixed 26 Oct 2026 in iOS 27.2 (24B119);
  target runs 27.2.1 (24B156). The writeup's own fix section: the 27.2
  lookup also compares the sending app's audit token. Dead for this device.
- **iOS 27.3 advisory (150141, 24B156 → 24C69)** confirms all four tracked
  WebKit CVEs on the phone's unfixed list: CVE-2026-145377 (AT7, bz328382),
  CVE-2026-132515 (C1, bz328534), CVE-2026-132509 (SMIL OOB read),
  CVE-2026-132520 (IndexedDB UAF); plus CVE-2026-132519 (FTL OOB write,
  excluded). 9 kernel CVEs in 27.3 (incl. CVE-2026-132409 UAF → root,
  CVSS 7.8) are also all unfixed on 24B156.
