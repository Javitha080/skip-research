# C1 — JIT-less-reachable WebKit memory bug, iOS 27.3 set on 24B156

**Gate (spec §12 / portal README):** AT6/AT7 may not run until C1 reports
**≥1 JIT-less-reachable WebKit memory bug**. This file is that report.

**Date:** 2026-12-20 · **Device:** iPhone13,2, iOS 27.2.1 (24B156), Unactivated.

---

## Answer

**CVE-2026-132515** (Apple bugzilla bz=328534) — WebKit **stack overflow**,
fixed "with improved input validation", fixed in iOS 27.3 (APPLE-SA-150141),
**open on 24B156**. The fix site is WebCore inline-layout recursion, which runs
during synchronous layout of parsed markup/CSS — **no JIT compilation involved**.
It satisfies both halves of the gate: *memory bug* (stack overflow → memory
corruption, advisory Impact line) and *JIT-less-reachable* (markup/CSS layout
path).

## Evidence chain

1. **Advisory (verbatim, `cve/raw/ios-27.3-150141.json`):**
   - component `WebKit`; CVE-2026-132515; bz=328534
   - Impact: "Processing maliciously crafted web content may lead to memory corruption"
   - Description: "A stack overflow was addressed with improved input validation."
   - Available for: "iPhone 11 and later" → iPhone13,2 in scope; `product_status.fixed = APPLE-ios-27_3`.
2. **Open on the device:** `ipsw-diffs-main` window `27_2_24B115_vs_27_3_24C5037i`
   carries WebCore.md / WebCore-family deltas (the 27.3 fixes). The sibling
   `27_2_24B115_vs_27_2_1_24B156` diff is 97 files with **zero** WebKit /
   WebCore / JavaScriptCore entries → 24B156 WebKit == 27.2 WebKit → every
   27.3 WebKit fix, including this one, is absent on the phone.
3. **JIT-less reachability:** the bug class is a stack overflow reached through
   *layout* — inline formatting-context construction over nested inline boxes.
   Layout is interpreter/C++ path triggered by markup + CSS; it does not depend
   on JavaScriptCore JIT compilation. A page can trigger it with DOM + style
   alone (JS in the crash page is used only for beaconing and DOM building).
4. **Fix-site shape (27.2 → 27.3 `WebCore.md`, `Symbols:` section):** two
   symbols are new in 27.3:
   - `WebCore::maximumNestedInlineFormattingContextCount` — a **depth counter**
   - `WebCore::isNestedInlineBoxWithDifferentFontCascadeFromParent` — a
     **parent/child font-cascade comparison** guarding nested inline boxes

   Together these are exactly "improved input validation" for recursion through
   nested inline formatting contexts whose font cascade differs from the
   parent — the recursion a stack overflow lives in. This is a **shape-match,
   not a bugzilla attribution**: bugs.webkit.org is unreachable from this
   environment and GitHub commit search for the bz IDs returns 0 hits
   (security fixes land without IDs). Confidence: high on subsystem + class,
   unproven on exact commit↔CVE mapping.

## C4 classification (per `cve/webkit-27.3.md` rubric)

- Entry #1 was `(c) unknown`: "a depth counter → (b); a length check on a fixed
  stack buffer → (a)". The fix-site evidence shows a **depth counter** →
  **(b) crash-only**.
- **(b) is sufficient for AT6** — the harness's AT6 criterion is literally
  "a chosen WebKit bug crashed the WebContent process"; a crash-only bug is
  the correct payload for it.
- **(b) is not sufficient for AT7.** A depth-limit fix yields no usable
  primitive; `pages/exploit.html` therefore stays absent (spec §12, honest
  slot) until an **(a)-class** entry is classified. Queued candidates:
  type confusions **CVE-2026-145404** (bz=327595) and **CVE-2026-132517**
  (bz=328019), pending their fix-site diffs in the same `ipsw-diffs` window.

## What this unlocks

| Item | State after this file |
|---|---|
| AT6 gate | **satisfied** — C1 reports ≥1 JIT-less-reachable WebKit memory bug |
| `pages/crash-132515.html` | staged (trigger: deep nested `inline-block` chain, alternating font cascades, depth 6000, synchronous layout, pre-beacon immediately before attach+layout) |
| AT7 / `pages/exploit.html` | **still blocked** — needs an (a)-class bug; not fabricated |

## Known limits

- **Recursion threshold unknown.** The pre-fix guard level is not observable
  from the diff; depth 6000 in the crash page is a tuning knob. If the first
  run survives, the page logs `survived` + post-beacon and depth is raised.
- **AT6 proof channel:** ideal evidence is a syslog `WebContent` /
  `SIGSEGV` / `EXC_BAD_ACCESS` line. The iOS driver is currently dead
  (`NoDeviceConnectedError`, admin/UAC needed). Fallback evidence: JSONL
  `stage=pre` beacon with no subsequent request from the sheet + operator
  observation of the sheet dying/reloading. Syslog signature remains the
  stronger record and should be re-enabled for the official run.
