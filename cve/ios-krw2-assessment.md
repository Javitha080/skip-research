# ios-krw2 — assessment (local kernel R/W research app)

Source: `ios-krw2-main/ios-krw2-main/` (XcodeGen project, `src/kexploit/*`,
`src/yh`, `src/TaskRop`, `src/ipc`, embedded `third_party/darksword/XPF`,
`.github/workflows/build.yml`).

## What it is

A local research codebase — an unsigned iOS **application**
(`com.local.iokrw2`, deployment target 15.0) that packages a kernel
read/write stack:

- `kexploit_opa334.{h,m}` — opa334's kernel exploit (`early_kread64`,
  `g_kernel_base`), with explicit version paths for iOS 15.x, 16.x and
  a comment at L915: *"to support various iOS **17 - 26** versions"*.
- `krw.{h,m}` / `kutils` / `machine_info` / `vnode` / `offsets` — the
  KRW API, dirty-vnode file R/W helpers, and **signature-scanned kernel
  offsets** (xref + hex-pattern matching in kernel text).
- `TaskRop`, `ipc/rcgame` — task/ROP plumbing and an IPC surface.
- `src/h5/` + `Tweak.mm` — an HTML overlay UI (Menu.html, H5DrawView)
  with a tweak-style injection side; the app is a tool UI over the KRW.
- Embeds **DarkSword's XPF** framework + ChOma parser (the same
  DarkSword package assessed in `darksword-assessment.md` — here it is
  a *library dependency*, not the infostealer chain).

## CI / artifacts

`.github/workflows/build.yml` (macos-15, workflow_dispatch + push):
xcodegen → `xcodebuild -sdk iphoneos -configuration Release`
(**CODE_SIGNING_ALLOWED=NO**) → `ldid -S entitlements.plist` pseudo-sign
→ `ios-krw2.ipa` uploaded as Actions artifact `ios-krw2-ipa`.

## Status against the target (iPhone13,2 / A15 / iOS 27.2.1 / 24B156)

| axis | finding |
|---|---|
| iOS 27 support | **None declared.** `grep 27\.|iOS 27\|24B` over `src/kexploit/*` → **zero hits**; offset signatures stop at "iOS 17.x, 18.x, 26.x"; exploit comment ceiling = "17 - 26 versions". |
| Installability | Pseudo-signed (ldid) IPA will not install on 27.2.1: no TrollStore-class CoreTrust bug available on this build, no paid/dev certificate in the workspace. Same signing blocker as hotd0g/m2scaler. |
| Primitive viability | Even with a signed build, offset resolution on 27.x is unproven (no patterns), and the kfd-family page-table primitives this class of exploit relies on face SPTM-era enforcement on A15/27.x. |

## Verdict

Version-dead for this target *and* signing-blocked — the weakest of the
four named items (terminus / hotd0g / darksword / m2scaler). Useful
only as reference code: the offset-scanning machinery and the embedded
XPF/ChOma parsers are readable prior art, and its CI shows how this
workspace's other app PoCs *could* produce IPAs if a signing path
appears. No action on the device.

## The four named items — one-line roll-up

| item | assessment file | on 27.2.1? | blocker |
|---|---|---|---|
| terminus | `terminus-assessment.md` | KRW matches build (demoed on 27.2.1) | never released — no code exists |
| hotd0g | `hotd0g-assessment.md` | attack surface confirmed in DSC; likely unfixed | no Mac/Xcode to sign PoC |
| darksword | `darksword-assessment.md` | dead (27.2.1 patches the WebKit vector) | N/A — infostealer, not research |
| ios-krw2 | (this file) | no 27.x support | version-dead + signing |
| m2scaler-rw | `m2scaler-assessment.md` | no kernel reach (WebKit only) | no Mac/Xcode |
