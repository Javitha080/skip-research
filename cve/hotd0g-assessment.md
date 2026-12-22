# hotd0g — assessment (iOS 15.0–27.3 RC sandbox escape, public 0-day)

Source: `research/ios-27-sandbox/hotd0g-main/hotd0g-main/` (README + `poc/`
Xcode project) + prior DSC presence scan of the target's own dyld shared
cache (`analysis/dsc_hotd0g_hits.txt`, `analysis/dsc_hotd0g_extra.txt`,
scripts `scripts/dsc_hotd0g_{scan,scan2,extra}.py`).

## What it is

A **sandbox escape** (not a kernel exploit) reported to Apple 2026-07-24
and released publicly as a 0-day after a five-month stalled report
(README "Notes to Apple": Fall 2026 fix estimate silently disappeared;
at least two other parties hold a copy). Claimed range iOS 15.0 → 27.3
(RC), i.e. **it should work on the target's 27.2.1 (24B156)** unless
Apple hotfixed late — no corresponding fix appears in the tracked 27.3
advisory (Ravel 150141 covers kernel + WebKit, not siriactionsd).

Result when successful: read/write of everything **mobile-owned** under

- `/private/var/mobile/Containers` (all apps' data containers),
- `/private/var/mobile/Media`,
- `/private/var/mobile/Library`

explicitly **excluding** Keychain, TCC, and live Health.

## Mechanism (two bugs + one escalation)

1. **Missing access check.** `siriactionsd` vends mach service
   `com.apple.siri.VoiceShortcuts.xpc` exposing
   `VCVoiceShortcutManagerXPCInterface` (~70 methods).
   `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]`
   takes caller-supplied bookmark data, resolves it with
   `NSURL URLByResolvingBookmarkData:`, and returns an
   `FPSandboxingURLWrapper` — **without** testing
   `accessSpecifier.allowFileBookmarksAccess`. Its sibling
   `resolveFilePath:workflowID:completion:` performs exactly that check
   first (source-diffed in the README; Apple simply forgot it here).

2. **Blob not bound to the resolved path.** siriactionsd resolves the
   identifier on a path that never re-validates the per-app HMAC blob,
   so an attacker keeps a *real* blob and swaps the `<provider>` and
   `<item>` fields to arbitrary values.

3. **Escalation via provider swap.**
   - `provider = PhotosFileProvider`, `item = ../../../../Data/Application`
     → path traversal out of PhotosFileProvider's own tree (its sandbox
     grants are the only limit) → **read/write other apps' containers**.
   - `provider = LocalStorage`, `item = fid=<inode>` (inode obtained
     with `fsgetpath`) → resolves to arbitrary paths →
     **`/private/var/mobile/Library`**.

## Target status (27.2.1 / 24B156) — DSC evidence

The target's own dyld shared cache was scanned earlier; every symbol the
exploit needs is present:

| symbol | hits |
|---|---|
| `com.apple.siri.VoiceShortcuts.xpc` | 3 |
| `VCVoiceShortcutManagerAccessWrapper` | 22 |
| `resolveBookmarkData` | 5 |
| `resolveFilePath` (gated sibling) | 2 |
| `PhotosFileProvider` | 29 |
| `startAccessingSecurityScopedResource` | 5 |
| `allowFileBookmarksAccess` | 1 (co-located with `resolveBookmarkData` ×3 in the `.26.dyldreadonly` slice) |

Presence proves the attack surface exists; it does not by itself prove
the check is still *absent* from `resolveBookmarkData:completion:` (that
needs the method's IMP disassembled out of the DSC). Combined with the
README's "works through 27.3 RC" and the absence of any siriactionsd fix
in the 27.3 advisory, **working assumption: unfixed on 24B156.**

## Blockers on this engagement

- **No prebuilt binary.** The repo ships source only
  (`poc/hotd0g`: SwiftUI app + `Hotd0gShim.m`, xcodeproj) — identical
  toolchain blocker as m2scaler: no Mac/Xcode in the workspace, so no
  signing, no sideload onto the unactivated phone.
- **Needs a client app.** The XPC call must originate from a normal app
  process; WebContent/sheet cannot reach the mach service (sandbox).
  The phone has no installed third-party apps until one is sideloaded.
- Does not reach Keychain/TCC/activation state (lives outside mobile's
  tree), so hotd0g alone does **not** imply activation bypass.

## Verdict

Real, serious, likely-still-open sandbox escape with a public PoC and
confirmed-on-target attack surface. Exploitation here is blocked purely
by the app-signing toolchain — the same gap that blocks m2scaler and
every other device PoC in this workspace. If a Mac/toolchain appears,
this is the cheapest high-impact item to validate first: one XPC call
buys mobile-wide file R/W with no kernel interaction at all.
