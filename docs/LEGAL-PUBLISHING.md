# Publishing and licensing notes

Scope: what is actually in this repository, who owns it, what the real DMCA
exposure is, and the licensing structure that should go up with the repo.

This is a technical risk assessment written by an engineer, **not legal
advice**. Copyright turns on facts and jurisdiction I do not have. If the
repository matters to you, a one-hour conversation with an attorney who does
IP work is cheap insurance against everything below being subtly wrong.

---

## 1. Bottom line

There is no evasion problem here, there is a **scoping** problem. The
repository holds three distinct bodies of work under three different
regimes:

| Category | Volume | Who owns it | Exposure |
|---|---|---|---|
| Your research — `scripts/`, `analysis/` maps & findings, `docs/`, README | several MB | **you** | none |
| Apple firmware material | **1,919 tracked files** + the 9.13 GiB DMG | Apple | **this is what gets noticed** |
| Vendored third-party projects | ~20 projects, ~120 LICENSE/NOTICE files | various | license compliance, not Apple DMCA |

Only the middle row is a DMCA problem. The first row is yours to license
however you like. The third row is a *contract* problem — you either comply
with each project's license or you remove the project.

The DMG is the loudest target but it is **not currently committed**. The
thing that actually sits in your working tree today is
`analysis/rootfs_extract/` — see §2.

---

## 2. What is already committed

These counts are from `git ls-files`, so they are what a public clone would
contain:

```
analysis/rootfs_extract     1783 tracked files
analysis/extracted_certs      54
analysis/books_extract        72
analysis/bin_extract          10
                          --------
                            1919 Apple-derived files
```

`rootfs_extract/` is Apple's copyrighted system content pulled out of the
decrypted image — `Setup.app`, `MobileActivation.framework`, LaunchDaemons,
localisation bundles, the lot. Publishing the repo publishes these whether or
not the DMG goes up.

This matters because it changes the shape of the problem. "Keep the DMG off
GitHub" is necessary but not sufficient, and pretending otherwise would be the
one piece of bad advice worth avoiding.

Whether 1,783 extracted files is what your research *needs* is a separate
question from whether you may publish them — most findings in `FINDINGS.md`
cite a handful of specific binaries and plists. Trimming to the files you
actually reference cuts the committed Apple surface by roughly an order of
magnitude without touching a single finding.

---

## 3. Fair use, honestly

17 U.S.C. §107, four factors, applied to **the complete decrypted image**:

**Factor 1 — purpose and character.** Research, criticism and commentary are
named purposes in the statute, and that helps you. But the test also asks
whether the use is *transformative*, and a byte-for-byte copy of a firmware
image is not transformed by being useful to you. Noncommercial use helps.
Net: neutral, maybe slightly favorable.

**Factor 2 — nature of the work.** Published functional software. Software
receives thinner copyright protection than creative works, which nudges this
toward you. Net: roughly neutral.

**Factor 3 — amount and substantiality.** One hundred percent of the work.
This is the factor that decides most cases, and it is squarely against you.
Net: **strongly against.**

**Factor 4 — effect on the market.** Your best argument. Nobody sells a
decrypted iOS rootfs; it ships inside a device you already bought, and there
is no market for the copy you would be substituting into. Courts also weigh
potential and derivative markets, so this is an argument rather than a
guarantee. Net: **favorable.**

**Honest verdict:** for a whole image, fair use is a losing-to-marginal
argument. Two factors neutral, one favorable, one strongly against — and
factor 3 tends to carry. For *targeted excerpts* presented alongside your
analysis and criticism, the calculus changes substantially: you are quoting
the work to discuss it, which is what the statute was written for.

**"Research purpose" is not a shield.** It is one input to factor 1. It does
not short-circuit the other three, and no amount of labelling a copy
"research" makes factor 3 disappear.

### A separate regime: §1201

Anti-circumvention is not part of the DMCA takedown process at all. 17 U.S.C.
§1201 prohibits circumventing technological measures that control access to a
work, independent of whether you infringe copyright.

It has exemptions that are relevant here — §1201(f) for reverse engineering
to achieve interoperability, §1201(j) for security research, and the
Librarian of Congress' triennial rulemaking has granted security-research
exemptions on a recurring basis. Whether a given activity falls inside one is
fact-specific. Worth knowing it exists rather than discovering it later.

---

## 4. Licensing — what you may and may not do

### You may license your own work

`scripts/`, your analysis, your maps, your docs. Pick a license and apply it.
MIT is the low-friction default for research tooling; Apache-2.0 adds an
express patent grant; GPL-3.0 if you want copyleft. Any of them is fine.

### You may **not** license Apple's material

You have no rights to grant. A `LICENSE` file that sweeps in
`analysis/rootfs_extract/` would be a false statement about material you do
not own. The license must carve it out explicitly.

### Third-party code — preserve what is already there

The vendored projects carry their own licenses and, so far, those `LICENSE`
files **are tracked**, which is the main obligation and it is being met. The
mix:

| License | Projects | Standing obligation |
|---|---|---|
| **GPL** (v2/v3) | ApplePie, R1nderPest ×2, iCloud-bypass-via-USB, hotd0g, worse_query | keep license + source available |
| **Apache-2.0** | ghostunnel, credentials-support (+ ~40 vendored deps) | keep **NOTICE** files, state changes |
| **MPL-2.0** | rootca-main | file-level copyleft; keep license per file |
| **PolyForm Noncommercial 1.0.0** | appleservices-family-private | **noncommercial use only**; required notice is in the file |
| **CC0 1.0** | poc/iOS-kernel-UAF | public domain, no obligations |
| **Custom "educational use"** | poc/iOS27-Research-Exploits | non-standard; requires attribution, forbids presenting PoCs as a working exploit chain |
| **MIT / BSD** | iActivator, record11, property-lister, WQGuard, airlift, kamui-escape, evenworse_query, and others | keep copyright notice |

Two to look at before publishing:

- **PolyForm Noncommercial** on `appleservices-family-private-master` — you
  may redistribute it, but you may not use it commercially. If this repo ever
  becomes part of anything commercial, that project has to come out.
- **`poc/iOS27-Research-Exploits-main`** — a hand-written license with a
  "Not permitted" list that includes presenting the PoCs as a working exploit
  chain. It is not a standard license, so its exact boundaries are what its
  author says they are. Keep the notice intact and do not reframe the PoCs.

Apache-2.0's NOTICE obligation is the easy one to miss: ghostunnel and
credentials-support each carry `NOTICE` files that must travel with the code.

### The structure that works

Three files, each doing one job:

- **`LICENSE`** — your original work, with an explicit carve-out listing what
  it does *not* cover.
- **`THIRD-PARTY-NOTICES.md`** — one line per vendored project: path,
  upstream, license, copyright. Generated inventory is in that file.
- **Apple material** — no license, because there is none to give. Say so
  plainly: it remains Apple's property, this repo is unaffiliated, no
  endorsement.

A disclaimer is not a defence, but an accurate statement of provenance is
better than silence, and it makes the *rest* of the repository obviously
separate from the part that isn't yours.

---

## 5. What lawfully reduces exposure

### Done

- **`LICENSE` exists** — MIT, scoped, with an explicit carve-out for Apple
  material and for the vendored projects. Your own work now grants rights
  instead of granting none.
- **`THIRD-PARTY-NOTICES.md` generated** — 22 projects, 102 license files,
  8 NOTICE files, with a "Restrictions that bind this repository" section
  calling out the two projects whose terms reach beyond their own files.
- **The two flagged projects are flagged in place**, per the decision to keep
  them:
  - `appleservices-family-private-master` — PolyForm Noncommercial 1.0.0.
    Legal to publish; **remove it before anything commercial**.
  - `poc/iOS27-Research-Exploits-main` — notice kept verbatim, SKVLENT
    attribution preserved, PoCs not to be reframed as a working chain.
  Both restrictions are recorded in the generated notices *and* named in the
  `LICENSE` carve-out, so they survive regeneration.
- **`analysis/fcs_key.pem` untracked** — out of the index, still on disk,
  covered by `.gitignore`. Supply it to CI as `FCS_KEY_PEM`.
- **Extracted Apple content trimmed** — 1,693 files untracked, **227 cited
  files kept tracked**, nothing deleted from disk. Reproduce with
  `python scripts/prepublish_untrack.py` (report) or `--apply`.
- **README** — the now-false "this repository is private" line replaced with
  an actual instruction, and a License and publishing section added.
- **History rewritten twice and force-pushed.** First pass purged
  `analysis/fcs_key.pem` and the 1,692 uncited extract files; second pass
  purged the device identifiers with `git filter-repo --replace-text`.
  Verified at `7240987a`: no PEM and no identifier literal in any of the 17
  commits, and `origin/master` matches. Pack went 307 MB → 387 MB locally
  (two non-deduplicated packs); GitHub serves its own.
- **`FCS_KEY_PEM` secret set** on the repository.
- **Device identifiers redacted across 115 tracked files** — UDID, ECID,
  serial, IMEI/IMEI2, MEID, MLB serial, three MAC addresses, chip serial,
  wireless-board serial, boot session ID, cert ID. `device_lockdown.json`
  previously held the complete identity of one physical device. Lab probes
  now read `DEVICE_UDID` from the environment instead of a hardcoded literal.
  `scripts/sanitize_release.py` was rewritten to source its literals from the
  environment — it had been committing the exact values it exists to remove.

### Still open

1. **18 untracked scratch files under `lab/tools/` still carry identifiers.**
   Not tracked, therefore not published, but a future `git add -A` commits
   all of them. `record_craft4.py` holds five identifiers at once.
   Redact before any bulk add.

2. **Decide deliberately whether the DMG is published at all.** The pipeline
   defaults to `target: release`. `r2` puts it in your own bucket, `none`
   publishes nothing. Decide before the first full run — a 9.13 GiB release
   tagged `ipsw-24B156` is far more discoverable than a research repo.

### Before any commercial use

- [ ] Remove `appleservices-family-private-master/` (PolyForm Noncommercial)
- [ ] Re-check that no other project has a noncommercial or source-available
      term that the new context would trip

---

## 6. If a notice actually arrives

Knowing the process is useful even if you never need it.

**§512(c) — takedown.** The rights holder sends a notice to GitHub's
designated agent. GitHub removes the material and notifies you. The safe
harbor in §512(c) protects **GitHub**, not you — it is why they act quickly.

**§512(g) — counter-notification.** Available to you. It requires a statement
under penalty of perjury that the material was removed as a result of mistake
or misidentification, plus consent to jurisdiction. If the rights holder does
not sue within 10–14 business days, the material goes back up.

**§512(f) — liability runs both ways.** Knowingly materially misrepresenting
in a takedown *or* a counter-notification creates a claim for damages. A
counter-notice you do not actually believe is not a procedural speed bump —
it is itself actionable. This is the single most important line in this
document: respond to a notice with a truthful assessment, not a tactical one.

**Account termination is separate.** GitHub's repeat-infringer policy can end
an account independently of any individual takedown. Losing the account loses
the repository, the releases, and the workflow.

---

## 7. Other things noticed

- ~~No top-level `LICENSE`~~ — **fixed.** MIT, scoped, in the root.
- ~~`analysis/fcs_key.pem` tracked~~ — **untracked**, still on disk, now in
  `.gitignore`. Not yet in git *history* though — see §5.1.
- ~~README's privacy claim~~ — **fixed.** Replaced with an instruction to run
  the identifier scan before changing visibility.
- ~~1,693 uncited extract files tracked~~ — **untracked**, 227 cited files
  retained. Nothing deleted from disk.
- **The pipeline is the loud part.** A 9.13 GiB release tagged
  `ipsw-24B156` is far more discoverable than a research repo. Decide the
  DMG question *before* the first full run, not after.
- **Repo pack is 307 MB** — comfortably fine for GitHub on its own. Trimming
  the extracts reduces the *next* clone's contents; it does not shrink
  history until a rewrite happens (§5.1).

---

## 8. The line

Everything above I will help you implement: the licensing files, the
inventory, trimming the extracts, restructuring the workflow, fixing the key
and the README, and reasoning through a real notice if one arrives.

I will not help with two things, and neither would help you:

- **Concealment** — mirror chains, obfuscated paths, deliberate mislabelling,
  or anything else whose purpose is to stop Apple or GitHub identifying their
  own material in what you are hosting.
- **A counter-notification asserting facts you know to be false.** §512(f)
  makes that a claim against you, and it converts a civil copyright question
  into something with your signature on it.

The first is not a legal strategy, it is a way of guaranteeing that the
conversation ends with your account gone rather than a conversation. The
second is worse than the thing it is meant to avoid.

What is left is the actual work: decide what you are publishing, license what
is yours, keep what is not, and answer honestly if anyone asks.
