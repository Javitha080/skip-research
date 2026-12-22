# PPL / SPTM Bypass Assessment — can we get there with hotd0g and the corpus we hold?

**Date:** 2026-12-19
**Question asked:** can we find a PPL (Page Protection Layer) bypass using hotd0g and the other exploits in this repo?
**Device:** **iPhone 12** — `iPhone13,2` / `iPhone13,3`, **A14 `t8101`**, boards `d53gap`/`d53pap` (operator-confirmed; matches `analysis/FINDINGS.md:3`, `ACTIVATION-LOCK-RESEARCH.md:1`)
**Scope:** iOS 27.2.1 (24B156) lab device, 24C69 (27.3) as patched side, 24B115 SPTM artefacts (different SoC — see §3), iOS 26.3 (23D127) submission corpus.

Confidence labels follow repo convention: **Confirmed** = instruction-level evidence on our build,
**Reported** = stated by a source in this corpus but not re-verified here, **Absent** = checked and not present.

---

## 1. Short answer

**No — hotd0g cannot bypass PPL, and it is not a step toward one.** It is a *userland* sandbox
escape; PPL is a *kernel* page-table protection. They occupy different layers and hotd0g never
enters the kernel. Chaining them buys nothing.

**PPL is the correct target for this device.** The iPhone 12 is A14 — PPL spans A12+, so the
original question was aimed at the right layer. A PPL bypass **does exist in this corpus** — finding
**#27**, `pmap_cs_allow_invalid_internal` + OOP-JIT type confusion, **arm64e**, and A14 *is* arm64e
(PAC arrived on A12) — but its writeup file is **missing from this checkout**, and it was produced
against iOS 26.3, not our 24B156.

The corpus's SPTM analysis is real but **comes from a different SoC** (iPhone 14 / A15 / T8110), so
it is technique reference, not evidence about this phone. On 24B156 no reachable page-table bypass
is demonstrated, and the repo already routed around the whole problem —
`lab/reports/PROGRESS_REPORT_20261217.md` wall **j** records it as closed, and the chosen path is
**data-only kernel CVEs**, which do not care about PPL at all.

---

## 2. Why hotd0g is the wrong tool

hotd0g (`research/ios-27-sandbox/hotd0g-main/`) is a two-bug **userland** chain:

| Stage | Bug | Yields |
|---|---|---|
| 1 | `siriactionsd` `-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]` missing the `allowFileBookmarksAccess` / `VCAccessSpecifier` gate | sandbox extension for an arbitrary path |
| 2 | `PhotosFileProvider` path traversal out of its own tree (+ `LocalStorage` → `fsgetpath`) | R/W of `/private/var/mobile/{Containers,Media,Library}` |

Everything it touches is ordinary file I/O in the mobile user domain. There is no kernel entry, no
`pmap`, no page-table write, no EL1 transition. Its ceiling is documented in
`repo-triage.md`: *"the post-escape activity is plain file I/O, no persistence/MobileGestalt/kernel work."*

PPL/SPTM exists specifically to stop an attacker **who already has kernel read/write** from
modifying page tables and executable mappings. A primitive that cannot reach the kernel cannot
interact with a kernel memory-protection layer at any point in a chain — it is neither a prerequisite
nor an accelerator.

Its standing verdict on our build (`analysis/maps/sandbox_map.md`, `docs/12-ios27-chain-plan.md`):
**Confirmed vulnerable at instruction level on 24B156, NOT REACHABLE pre-activation** — no caller
exists before Setup completes. So it is unavailable *and* irrelevant to this question.

---

## 3. Which layer actually guards the target

**Resolved: PPL is primary on this device.** The lab phone is an iPhone 12 / **A14 `t8101`**.
PPL spans A12+; the PPL→SPTM transition starts at A15+/M2+ and expands across later targets. So for
*our* phone the question the operator asked — PPL bypass — is the right one.

| Evidence | Reads as |
|---|---|
| Device = iPhone 12, A14 `t8101` (`analysis/FINDINGS.md:3`, `ACTIVATION-LOCK-RESEARCH.md:1`, `README.md:1`) | A14 → **PPL** generation |
| `24B156` BuildManifest carries `Ap,SecurePageTableMonitor`, `Ap,RestoreSecurePageTableMonitor`, `Ap,TrustedExecutionMonitor` | SPTM components **ship** on this IPSW |
| `lab/reports/PROGRESS_REPORT_20261217.md` wall **j**: *"SPTM + PPL on A14 24B156/24C69 → page-table kernel attacks walled"* | repo's own verdict: **both**, either way walled |
| `SPTM_27.2_TTBAT_2026-11-04.md:4` — *iPhone14,7 / **T8110*** | iPhone 14 / **A15** — a *different SoC* |

**Important scope correction.** The corpus's only substantive page-table analysis
(`SPTM_27.2_TTBAT_2026-11-04.md`) was performed on an **iPhone 14 / A15 / T8110**, not on our
A14. Its conclusions — TTBAT-skip alive, Rocket/Gruber dead, paddr routes closed, sealed shared-cache
submap — are **technique reference for SPTM**, and are *not* measurements of this phone. Do not
carry them over as findings for the iPhone 12.

**Still open, and now narrower:** the BuildManifest proves SPTM components are *present* in 24B156
for iPhone13,2, but presence is not enforcement. Whether A14 in iOS 27 enforces PPL, SPTM, or both
at runtime should be settled from the device itself (`AppleARMPE` / DeviceTree / the SPTM
handshake), not inferred. The repo's wall **j** asserts both; that assertion has no live receipt
attached to it.

**Working position:** **PPL primary** (correct for A14, and matches the operator's question),
SPTM treated as "present but unverified-enforcement". Either way wall **j** stands: page-table
attacks are walled, which is why §5 leads with the data-only route.

---

## 4. What PPL/SPTM bypass material this corpus actually holds

### 4.1 The one real PPL bypass — and it is incomplete

`poc/ios-26-activation-research-main/.../README.md:25`:

> | 27 | PPL `pmap_cs_allow_invalid_internal` + OOP-JIT type confusion — **arm64e PPL bypass** | **Confirmed** |

Status of this finding **in this checkout**:

- The referenced writeup `documentation/bounty/27-ppl-oopjit-type-confusion.md` is **Absent** —
  `documentation/` does not exist here. Only `ranking_vulnb.md`, `README.md`, `.gitignore` and four
  `submission/` folders (`02`, `23`, `40`, `42`) are present.
- `ranking_vulnb.md` does not mention PPL at all — the ranked index of all 31 findings is present,
  but carries no PPL entry text.
- Test environment for that corpus: **iPhone 15 Pro (iPhone16,1), iOS 26.3 (23D127)** — arm64e,
  not our 24B156.

**Assessment: Reported, not verifiable here.** It is the strongest — and on this device the most
*relevant* — PPL lead in the corpus. Two reasons it transfers better than the SPTM work:

- **A14 is arm64e.** Pointer authentication arrived on A12, so the `arm64e` PPL bypass in #27 targets
  the same PAC-protected PPL configuration our iPhone 12 runs. This is the one piece of PPL material
  in the corpus whose architecture matches ours.
- It attacks **PPL** specifically (`pmap_cs_allow_invalid_internal`), not SPTM.

But as it stands it is a README line with no mechanism, no offsets and no applicability statement
for 27.2.1, and its evidence is from iOS 26.3 / `23D127`. Recovering the writeup (upstream repo or
the researcher's other channels) is the single highest-value action for the PPL question.

Note also `#28 AppleBasebandPCIUserClient raw physical memory R/W` (**Confirmed**) — a *physical*
R/W primitive is precisely the class of primitive that talks to page tables behind PPL/SPTM's back.
Same provenance, same missing-writeup problem.

### 4.2 The live SPTM analysis — real work, but on a different SoC

`research/ios-27/natsuk1-main/reports/SPTM_27.2_TTBAT_2026-11-04.md` (Ghidra, SPTM 820.40.24,
24B115) — **target was iPhone14,7 / T8110 = iPhone 14 / A15, not our iPhone 12 / A14.** Treat as
technique reference (§3). Verdict table, all **Confirmed by decompilation on that device**:

| Question | Answer |
|---|---|
| TTBAT-skip in `MAP_BEGIN` (`0xfffffff0270adf30`) | **Alive** — `FUN_0x270e1168` not called when `out_pa == instance+0x68` (gpu-region-base) |
| "TTBAT closed by violation checks" | **Not confirmed** — `VIOLATION_UAT_ILLEGAL_TTBAT_MAPPING/LOCK` are name-table data xrefs only, no code xref from `MAP_BEGIN` |
| Public SPTM bypass (Corona/Rocket) | **Dead** — `FUN_0x270e7188` unconditionally HMACs the handoff page; fake TTBR1 at `dump+0x108` after `hibernate` breaks it |
| Public PE (Corona/Gruber) | **Dead** since iOS 17.3 (`src_object->vo_copy_version++`); 27.2 has later VM hardening |
| Full SPTM bypass on 27.2 from sandbox | **Does not exist publicly** |

**The TTBAT hole is real but unreachable.** §1.2 enumerates every sandbox route to paddr control and
closes each one: `IOSurfaceAddress` → virtual64 (`surface+0x170 = owningTask`); `Scaler` →
`withAddressRange`; `AGX/IOGPU` → user client type 1 opens but all `0xe00002c2` methods need a
private entitlement; `AppleT8110DART` → `0xe00002c2`; DeviceTree `/arm-io/sgx` → properties not
returned.

**Live run receipts (§7, AutoLog27 on 24B115):** Kread Bootstrap never reached the race —
`mach_make_memory_entry_64` on the shared-cache submap `0x180000000` returns `KERN_INVALID_ARGUMENT`
(0x2) at every size (shared cache is sealed: `prot=0, ref=0, oid=0`); KASLR scan returned 256 hits,
**zero** in kernel text `0xfffffff007004000..0xfffffff047004000`. Coruna's version formula targets
`xnu-10002.x`; 27.2 is `xnu-13432.42.3` — offsets not ported.

---

## 5. What is actually usable

Ranked by how much of the chain is already in hand.

> **Provenance caveat:** routes **B, D and E** are all derived from the iPhone 14 / A15 SPTM report
> (§4.2). They are *SPTM* techniques measured on a *different SoC*. On our A14/PPL phone they are
> leads to re-test, not established results. Route **A** is measured on our own build; route **C** is
> our best-matched PPL lead.

**A. Data-only kernel CVE chain — the route the repo already chose.**
`PROGRESS_REPORT_20261217.md` §3.4. It bypasses page-table protection by never touching page tables:

```
leak   CVE-2026-132539 (OOB read, we are USB host)      → KASLR/heap defeat
  ↓
corrupt CVE-2026-132463 (double free) / 132460 (int underflow), remote/LAN
  ↓
root  CVE-2026-132409 (UAF → root, app-reachable)
  ↓
data_ark write → UI skip   (145402/145396 SE bypass only if SE blocks the write)
```

Localization status: **132409 Confirmed both sides** (fix strings absent 24B156 / present 24C69,
`vnode_link_lock` fn mapped); **132460-RACK Confirmed both sides** (24B156 has raw `subs` +
truncating halfword store with no zero-clamp; 24C69 guarded at `0xfffffff00a615810`); **132463
Confirmed** (entire `key_offload.c`/`feth_ipsec` cleanup subsystem absent 24B156 / present 24C69);
**132539 Confirmed** (the only new OOB-response-size assert in the KC, absent on our build — xref
still unresolved, `kc27_loc12.py` written, not yet run).
Status: **zero PoCs, zero live triggers, zero exploits.** This is the path; it needs trigger design,
not more RE.

**B. AGX / IOGPU command buffers — the only SPTM route that needs no kernel R/W.**
Report §4.3: Rocket-style, delivered through GPU firmware rather than the entitlement-gated user
client. Requires `ttbat-phys-addr-base`/`gpu-region-base` (candidate `0x04D00000`, `sgx.reg[1]`,
size `0x20000` = 8 × 16K), AGX firmware offsets for 27.2, and job delivery **via Metal**. This is
the one avenue that could convert the live TTBAT-skip into a working bypass without first solving
kernel R/W.

**C. Recover finding #27 (and #28).** See §4.1. A confirmed arm64e PPL bypass with a real mechanism
would transfer to PPL-guarded configurations and is the only pre-existing bypass lead we hold.

**D. Kernel R/W bootstrap.** Dead as run (§4.2 receipts): sealed shared-cache submap, unported
offsets. Report §4.1 gives the sequence — port Coruna27 to `xnu-13432`, then go straight to TTBAT
(`MAP_BEGIN` with `paddr = 0x04D00000`, watch for panic `0x4000012`). §4.2 adds an open question:
does `assert(success)` survive in release, and can `copy_strategy` still change under
`vm_map_range_lock`? That must be tested dynamically on 24B115, not read off strings.

**E. SPTM Dekker gate/TLB TOCTOU** (report §4.4) — new 27.2 surface, `uat_sync_outer_tlb_sapt_flush`
vs GMMU TLBI. Unexplored, needs dynamics.

---

## 6. Recommended next moves

1. **Settle enforcement on the A14** (§3): the BuildManifest ships SPTM components on 24B156 for
   `iPhone13,2`, but presence ≠ enforcement. Confirm from the device whether A14 runs PPL, SPTM, or
   both — this decides which techniques are even addressable. **Note: the SPTM report in this repo
   is iPhone 14 / A15 evidence and must not be cited as a measurement of our phone.**
2. **Recover finding #27's writeup** — highest value per unit effort, and now clearly the best-matched
   lead: `arm64e` PPL bypass, and A14 is arm64e (§4.1).
3. **Run `kc27_loc12.py`** (already written, never executed) to pin the 132539 xref, then characterise
   the leak primitive. The data-only chain is the route that does not care about PPL/SPTM at all.
4. **If a page-table bypass is genuinely wanted:** pursue B (AGX/IOGPU via Metal), because it is the
   only one of the four routes that does not presuppose a kernel primitive we do not have.
5. **Do not** spend effort trying to make hotd0g contribute here — wrong layer, and unreachable
   pre-activation regardless.

---

## 7. Evidence index

| Path | What it establishes |
|---|---|
| `lab/reports/PROGRESS_REPORT_20261217.md` | wall **j** (SPTM+PPL walled), §3.4 data-only chain + per-CVE localization, §4 walls |
| `research/ios-27/natsuk1-main/reports/SPTM_27.2_TTBAT_2026-11-04.md` | SPTM 820.40.24 decompilation: TTBAT-skip alive, Rocket/Gruber dead, paddr routes closed, live AutoLog27 receipts |
| `poc/ios-26-activation-research-main/.../README.md` | finding **#27** PPL bypass (Confirmed, arm64e), #28 physical R/W; `documentation/bounty/` absent |
| `repo-triage.md` | hotd0g mechanism and `needs exec` foothold; post-escape activity is plain file I/O |
| `analysis/maps/sandbox_map.md` | hotd0g Confirmed on 24B156 at instruction level |
| `docs/12-ios27-chain-plan.md` | hotd0g NOT REACHABLE pre-activation |
| `README.md` | target build, SoC claim, headline verdicts |
| `analysis/FINDINGS.md:3` · `ACTIVATION-LOCK-RESEARCH.md:1` | **device identity: iPhone 12 / `iPhone13,2`·`iPhone13,3` / A14 `t8101` / boards `d53gap`·`d53pap`** |
| `records/sessions/session-246f27ea-*.md:707-740` | 24B156 BuildManifest keys incl. `Ap,SecurePageTableMonitor`, `Ap,TrustedExecutionMonitor` |
| `ACTIVATION-LOCK-RESEARCH.md:12,125,228` | no bootrom path on A14 — checkm8 stops at A11 |
