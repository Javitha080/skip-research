# WebKit-family entries, iOS 27.3 advisory (support.apple.com/en-us/150141)

**Source:** `cve/raw/ios-27.3-150141.json` (CSAF, 137 vulnerabilities).
**Scope:** every entry whose advisory component title is `WebKit`, `WebCore`,
`JavaScriptCore`, or `Safari`. Measured extraction result:

| component title | count |
|---|---|
| WebKit | 24 |
| WebKit Storage | 2 |
| WebKit Process Model | 1 |
| WebCore | 0 |
| JavaScriptCore | 0 |
| Safari | 0 |
| **total** | **27** |

All 27 carry `product_status.fixed = ["APPLE-ios-27_3", "APPLE-ipados-27_3"]`
(verified programmatically) and all remediations point at the single advisory
`https://support.apple.com/en-us/150141`. Per this track's premise they are
therefore **open on 24B156** (iOS 27.2.1).

**Ranking criterion (as assigned):** reachability *from a JIT-less WebContent
process parsing attacker HTML* — i.e. can the bug be triggered by markup/CSS
parsing alone, or at most by interpreted JavaScript, without relying on JIT
compilation.

**Honesty rules applied here:**

- Every entry below quotes the advisory's own Impact and Description text
  verbatim. Nothing is claimed beyond what that text says.
- Apple's advisory does **not** name the subsystem (parser, DOM, JS engine,
  storage, …) for any entry. Therefore the "trigger plausibility" column is an
  **inference from bug class**, not a measured fact, and is labeled as such.
- "Memory bug = yes" means the quoted text itself implies a memory-safety bug
  (OOB, UAF, type confusion, overflow, race→corruption, or an impact line that
  says "memory corruption").

---

## Controllability rubric (C4)

Reachability (can it be triggered?) and controllability (does triggering it
hand the attacker a usable primitive?) are different questions. Classes used
below:

- **(a) controllable** — the quoted text itself shows attacker-shaped data
  reaching the wrong place: a fixed buffer copied with an attacker-controlled
  length, or a type confusion where the wrong-typed object is attacker-shaped.
- **(b) crash-only** — the quoted text shows the overflow/exhaustion is
  bounded and fatal (e.g. recursion-depth exhaustion): triggering it crashes
  and yields nothing else. Per this track's rule, (b) entries drop out of the
  crash-page queue — they cannot advance stage 1.
- **(c) unknown** — the one-line description cannot distinguish (a) from (b).

**Result of applying this rubric to the top 8: all eight are (c) unknown.**
Apple's one-line descriptions state no buffer sizes, no length provenance, no
object shape, and no reallocation path. Consequently **no top-8 entry is (b),
so nothing drops from the crash-page queue yet**; the classification that
decides (a) vs (b) is the fix-site diff (24B156 ↔ 24C69 WebKit). That diff is
**not possible from local material** (measured: no WebKit binary exists in
either pulled 24B156 tree — `D:\Pentesting\rea\tmp\opencode\pulled-24B156`
and `lab\pulled\24B156-remote\`, both glob `**/*WebKit*` = 0 — and the local
24C69 IPSW folder contains only `kernelcache.24C69.macho`,
`kernelcache.release.iphone13`, `BuildManifest.plist`, and the partial
868 MB `iPhone13,2_27.3_24C69_Restore.ipsw`).

**Note (JSC vs WebCore):** the advisory's component field is generically
`WebKit`; the sub-component is invisible from the title. These 27 entries are
a mix of JavaScriptCore and WebCore bugs and cannot be triaged by title alone
— "no JavaScriptCore-titled entries" must not be read as "no JIT-dependent
bugs." Classification has to come from the description text, which is what
both the tables below and the tier tables use.

### Top-8 classification detail (C4)

| # | CVE | Class | Supporting quote (Description, verbatim) | Why the text cannot decide / what decides it |
|---|---|---|---|---|
| 1 | CVE-2026-132515 | (c) | "A stack overflow was addressed with improved input validation." | "input validation" is the wording both a recursion-depth limit and a fixed-buffer length check receive; the text states neither. Fix site decides: a depth counter → (b); a length check on a fixed stack buffer → (a) |
| 2 | CVE-2026-145404 | (c) | "A type confusion issue was addressed with improved checks." | "checks" implies a guard before use, but says nothing about whether the wrong-typed object's contents are attacker-shaped ((a)) or incidental garbage (crash) |
| 3 | CVE-2026-132517 | (c) | "A type confusion issue was addressed with improved memory handling." | "memory handling" suggests wrong memory interpretation; object provenance unstated |
| 4 | CVE-2026-132519 | (c), weak (a) lean | "An out-of-bounds write issue was addressed with improved bounds checking." | A bounds-check fix implies an index/length exceeded a bound — often input-derived in a parser — but the text never says the write *content* is attacker-controlled; the (a) bar requires attacker-shaped data, so the class stays (c) |
| 5 | CVE-2026-132512 | (c), weak (a) lean | "An out-of-bounds write issue was addressed with improved bounds checking." | Identical wording to #4; identical reasoning |
| 6 | CVE-2026-145397 | (c) | "An out-of-bounds write issue was addressed with improved memory handling." | Wording does not even mention bounds; weaker signal than #4 |
| 7 | CVE-2026-145410 | (c) | "A use-after-free issue was addressed with improved memory management." | UAF controllability = whether the freed object can be reallocated with attacker-shaped data (heap shaping); the text states no object type, size class, or reallocation path |
| 8 | CVE-2026-145409 | (c) | "A use-after-free issue was addressed with improved memory management." | Identical to #7 |

None of the eight carries a crash-only impact line (all eight say "memory
corruption"), so the impact text offers no (b) signal either.

---

## Ranked list

Ranks 1–27, best reachability first. Tiers group entries the ranking cannot
separate honestly (same class, same trigger plausibility); within a tier,
ordering is by quoted impact (corruption > disclosure > crash-only).

### Tier 1 — memory bug, plausibly triggered by parsing alone (no script required in principle)

| # | CVE | Component | Memory bug? | Ctrl (C4) | Impact (quoted) | Description (quoted) | Trigger plausibility (inference) |
|---|---|---|---|---|---|---|---|
| 1 | CVE-2026-132515 | WebKit | yes — stack overflow | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A stack overflow was addressed with improved input validation." | Deeply nested markup/CSS drives parser recursion; the classic no-script trigger |
| 2 | CVE-2026-145404 | WebKit | yes — type confusion | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A type confusion issue was addressed with improved checks." | Malformed structures parsed into wrong object types; equally could be JS-engine-side (needs script, still JIT-less) |
| 3 | CVE-2026-132517 | WebKit | yes — type confusion | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A type confusion issue was addressed with improved memory handling." | Same class as #2 |
| 4 | CVE-2026-132519 | WebKit | yes — OOB write | (c), weak (a) lean | "Processing maliciously crafted web content may lead to memory corruption" | "An out-of-bounds write issue was addressed with improved bounds checking." | Length math during parsing; write primitive if parse-time |
| 5 | CVE-2026-132512 | WebKit | yes — OOB write | (c), weak (a) lean | "Processing maliciously crafted web content may lead to memory corruption" | "An out-of-bounds write issue was addressed with improved bounds checking." | Same class as #4 |
| 6 | CVE-2026-145397 | WebKit | yes — OOB write | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "An out-of-bounds write issue was addressed with improved memory handling." | Same class as #4 |
| 7 | CVE-2026-145410 | WebKit | yes — UAF | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A use-after-free issue was addressed with improved memory management." | DOM teardown during parse can free live objects without script |
| 8 | CVE-2026-145409 | WebKit | yes — UAF | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A use-after-free issue was addressed with improved memory management." | Same class as #7 |
| 9 | CVE-2026-145377 | WebKit | yes — UAF | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A use-after-free issue was addressed with improved memory management." | Same class as #7 |
| 10 | CVE-2026-132415 | WebKit | yes — UAF | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A use-after-free issue was addressed with improved memory management." | Same class as #7 |
| 11 | CVE-2026-132528 | WebKit | yes — race condition | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A race condition was addressed with improved locking." | Concurrency usually needs script (workers); still JIT-less |
| 12 | CVE-2026-132509 | WebKit | yes — OOB read | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "An out-of-bounds read was addressed with improved bounds checking." | Parse-time plausibility same as #4; Apple's impact line says memory corruption |
| 13 | CVE-2026-132406 | WebKit | impact says memory corruption; class unstated | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "This issue was addressed through improved state management." | State-management fix; subsystem not named |
| 14 | CVE-2026-132521 | WebKit Storage | yes — UAF | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A use-after-free issue was addressed with improved memory management." | Storage APIs typically need script to open/touch — likely script-gated, still JIT-less |
| 15 | CVE-2026-132520 | WebKit Storage | yes — UAF | (c) | "Processing maliciously crafted web content may lead to memory corruption" | "A use-after-free issue was addressed with improved memory management." | Same class as #14 |

### Tier 2 — memory bug, crash-only impact (trigger plausibility same as Tier 1, but the quoted impact stops at a crash)

| # | CVE | Component | Memory bug? | Ctrl (C4) | Impact (quoted) | Description (quoted) |
|---|---|---|---|---|---|---|
| 16 | CVE-2026-132518 | WebKit | yes — OOB write | (c), weak (a) lean | "Processing maliciously crafted web content may lead to an unexpected process crash" | "An out-of-bounds write issue was addressed with improved bounds checking." |
| 17 | CVE-2026-132525 | WebKit | yes — type confusion | (c) | "Processing maliciously crafted web content may lead to an unexpected process crash" | "A type confusion issue was addressed with improved checks." |
| 18 | CVE-2026-132514 | WebKit | yes — type confusion | (c) | "Processing maliciously crafted web content may lead to an unexpected process crash" | "A type confusion issue was addressed with improved memory handling." |
| 19 | CVE-2026-132411 | WebKit | yes — type confusion | (c) | "Processing maliciously crafted web content may lead to unexpected behavior" | "A type confusion issue was addressed with improved state handling." |
| 20 | CVE-2026-132408 | WebKit | yes — UAF | (c) | "Processing maliciously crafted web content may lead to an unexpected process crash" | "A use-after-free issue was addressed with improved memory management." |

Note: a crash impact line does **not** establish (b). Apple's impact lines
are conservative — an OOB write that in practice only ever crashes still says
"crash" — so Tier 2's crash wording is not evidence of crash-only mechanics,
and these five are not dropped from the queue on that basis either.

### Tier 3 — OOB reads (leak oracle; parse-plausible, but the quoted impact is disclosure or crash, not corruption)

| # | CVE | Component | Memory bug? | Impact (quoted) | Description (quoted) |
|---|---|---|---|---|---|
| 21 | CVE-2026-132522 | WebKit | yes — OOB read | "Processing maliciously crafted web content may result in the disclosure of process memory" | "An out-of-bounds read was addressed with improved bounds checking." |
| 22 | CVE-2026-145407 | WebKit | yes — OOB read | "Processing maliciously crafted web content may lead to an unexpected process crash" | "An out-of-bounds read was addressed with improved bounds checking." |
| 23 | CVE-2026-145405 | WebKit | yes — OOB read | "Processing maliciously crafted web content may lead to an unexpected process crash" | "An out-of-bounds read was addressed with improved bounds checking." |

### Tier 4 — logic / origin issues (no memory bug in the quoted text; may need interpreted script)

| # | CVE | Component | Memory bug? | Impact (quoted) | Description (quoted) |
|---|---|---|---|---|---|
| 24 | CVE-2026-145416 | WebKit | no — logic | "Maliciously crafted web content may violate iframe sandboxing policy" | "A logic issue was addressed with improved state management." |
| 25 | CVE-2026-145424 | WebKit | no — cross-origin logic | "A malicious website may exfiltrate data cross-origin" | "A cross-origin issue was addressed with improved tracking of security origins." |
| 26 | CVE-2026-132452 | WebKit Process Model | no — logic | "Processing maliciously crafted web content may disclose sensitive user information" | "A logic issue was addressed with improved checks." |

### Tier 5 — requires script plus a permission grant (worst case for an unattended sheet)

| # | CVE | Component | Memory bug? | Impact (quoted) | Description (quoted) |
|---|---|---|---|---|---|
| 27 | CVE-2026-145406 | WebKit | no — "improved checks" | "An app may be able to read sensitive location information" | "This issue was addressed with improved checks." |

Tiers 3–5 controllability (C4): all **(c)** or **n/a** — Tier 3's OOB reads
state neither leak extent nor channel → (c); Tiers 4–5 have no memory bug in
the quoted text → n/a for stage-1 purposes.

---

## Reading the ranking

- **Reachability ≠ controllability (C4).** This ranking is ordered by
  trigger reachability only. On advisory text alone, all top-8 entries
  classify (c) unknown — see the rubric above. No entry is (b), so the
  crash-page queue is unchanged pending fix-site evidence.
- **Ranks 1–20 are the actionable set for Track 3.** All say "Processing
  maliciously crafted web content", which is exactly the captive-sheet
  trigger model (our HTML in the WebSheet). Whether each is *actually*
  parse-time vs script-time cannot be determined from the advisory text —
  that requires the 27.3 WebKit binary diff, which is not in this tree.
- **Rank 1 (CVE-2026-132515, stack overflow via input validation) remains
  the best *reachability* candidate**: if the overflow is recursion driven by
  nesting depth, it is the one class that provably needs no script at all.
  But C4 cannot tell recursion-depth from a fixed-buffer copy from the
  description — if it turns out to be depth exhaustion it is (b) crash-only
  and drops from the build queue. The fix site decides.
- **Rank 21 (CVE-2026-132522) is the leak candidate**: "disclosure of
  process memory" — but see the C5 analysis below for exactly what that
  disclosure is worth in this context.
- **Tier 4 entries are policy bugs**, reachable potentially but offering no
  memory-safety primitive; relevant only if the track's goal were data
  exfiltration rather than code exec.
- No entry here is claimed exploitable on 24B156. The quotes above are the
  complete evidentiary basis: Apple says these were fixed in 27.3; nothing
  in the advisory states exploitability, subsystem, or trigger requirements.

## CVE-2026-132522 — what the disclosure is worth here (C5)

Quoted: impact "Processing maliciously crafted web content may result in the
disclosure of process memory"; description "An out-of-bounds read was
addressed with improved bounds checking."

**What the text establishes:** an OOB read whose out-of-bounds result became
*observable* — this is the only entry in the advisory whose impact line says
disclosure rather than corruption or crash, which is why it is ranked as the
leak step.

**What the text does not establish — and each gap changes the value:**

1. **Extent.** A single pointer? An object address? Arbitrary heap bytes?
   The description says nothing about how many bytes or which region. The
   answer cannot be guessed from the text.
2. **Channel.** Whether the leaked bytes are JS-visible (readable back
   through a DOM/typed-array result) or only indirectly observable (timing,
   crash logs, error strings). A JS-visible leak and a timing side channel
   are different primitives with different follow-on requirements.
3. **Adjacency.** Nothing in the text pairs this read with a write. Per this
   track's rule: **a leak with no adjacent write primitive is an oracle, not
   a primitive.**

**Valuation in this context** (a JIT-less captive-sheet WebContent process):
even the best case — an arbitrary-byte, JS-visible heap leak — defeats ASLR
*inside WebContent only*. It does not cross the sandbox boundary and does not
by itself advance stage 1; it is step 1 of a two-step chain (leak + a write
primitive from ranks 1–20). Worst case — an observable-only side channel — is
an oracle for confirming memory layout and still requires a write to matter.
The chain-math consequence: 132522 can raise the confidence of a write
primitive, never substitute for one.

## Reproduction

```powershell
$j = Get-Content cve/raw/ios-27.3-150141.json -Raw | ConvertFrom-Json
$wk = $j.vulnerabilities | Where-Object { $_.title -like 'WebKit*' }   # 27
$wk | ForEach-Object { $n=@{}; $_.notes|%{$n[$_.title]=$_.text}
  "$($_.cve) | $($_.title) | $($n['Impact']) | $($n['Description'])" }
```
