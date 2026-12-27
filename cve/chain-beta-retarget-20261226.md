# Chain β retarget study — iPhone13,2 / iOS 27.2.1 (24B156), data-only root file write

Date: 2026-12-26
Scope: analysis-only. No device was connected; no existing file was modified; no git commit.
Target: `iPhone13,2` (iPhone 12), iOS 27.2.1, build `24B156`, retail, never signed in to an Apple ID.
Question: can the vphone iPhone14,6 640-byte `aColName`/`Mem` chain be retargeted into a data-only root file write on this device?

Confidence labels used below:

- **[P-vphone]** Proven in the iPhone14,6 27.2.1 vphone artifacts, not on stock.
- **[V-local]** Verified locally on this host against the iPhone13,2 24B156 images.
- **[I]** Inference from source/artifacts, not executed on a device/build.
- **[S]** Speculative mechanism; no successful experiment or complete primitive.

## Bottom line

- **The 27.2.1 dyld-cache anchors are not iPhone14,6-specific.** On the local iPhone13,2 D53g 24B156 SystemOS DSC, the checked anchors match the vphone iPhone14,6 27.2.1 values byte-for-byte: `libsqlite3` load address `0x19E404000`, fixed path string `0x180A6CFDA`, raw `dlopen` `0x1804602AC`, and the `releaseMemArray`/`Mem` call path returning at `0x19E4B9A50` **[V-local]**.
- **What remains device/state-specific** is not those static addresses: it is the heap-groom/backup-state geometry, per-device/per-process PAC signatures and runtime GOT binding, and unvalidated iPhone13,2 BackupAgent2 runtime behaviour (Q3).
- **Data-only path verdict: not viable on the evidence available.** No data-only arbitrary/path-controlled write is demonstrated in the artifacts. The only proven corruption effect is a `Mem.xDel(Mem.z)` indirect call that is PAC-gated on stock. The one plausible PAC-free release branch (`Mem.szMalloc` → `sqlite3DbFreeNN(Mem.db, Mem.zMalloc)`) is an arbitrary-free **candidate** requiring a leaked/known pointer, not a known write primitive (Q2).
- The toolkit confirms what it can and cannot do: it patches the 49-byte payload inside an existing 369-byte leaf, but cannot rebuild leaf geometry because `gen_vec1_512.py` is missing (Q4).

---

## Q1. Exact 57-byte overflow, target object, and next-use `Mem.xDel` path

### 1.1 Why the database reaches SQLite

- CVE-2026-145459 is the MobileBackup reachability/path bug. On 27.2.1 a database at `Library/SMS/Attachments/...` reaches `_sqlite3_db_copy_compact` (VACUUM); the 27.3.1 fix blocks five SMS/Messages prefixes, not `libsqlite3` (`CVE-2026-145459-main/CVE-2026-145459-main/README.md:5-7,73-95`; toolkit `README.md:41-56`).
- The planted schema puts triggers in `sqlite_schema` with `type='index', rootpage=0`; VACUUM installs/copies them in an order that creates the triggers before table rows are copied, so the triggers fire in the root BackupAgent2 process (`CVE-2026-145459-main/CVE-2026-145459-main/README.md:83-95`; `artifacts/build_acol2721.py:156-167,185-186`).
- The `p2` trigger updates `ft_prefix_data.block` with the malicious 369-byte leaf, runs the FTS5 `MATCH 'tok*'` shaping query, restores the healthy block, then raises (`build_acol2721.py:156-167`). The memory corruption is the separate SQLite FTS5 prefix-list overflow fixed by commit `17ca6256` (`WEAPONIZATION.md:5-9`; `README.md:7`).

### 1.2 Overflow geometry (vphone-proven layout)

- On 27.2.1 the chosen chain uses a 512-byte FTS5 output buffer (`out`) in the 512-byte allocator class and a 640-byte `aColName` allocation immediately after it (`WEAPONIZATION.md:13-30`; `evidence/aColName-port-report.md:61-97`).
- Shaping recipe: `M=27, f=30, L=19` (49-byte payload), `n480=63`, `nwarm=29`, `nftc=32`, `content-before=31`, `content-after=1`, `t2-rows=1`, `raise-mode=abort`. The 63 512-class allocations split C0=32 / C1=31, with the FTS5 merge output `out` at C1 slot 31; therefore `out + 0x200` equals the next 16 KiB span at `C1 + 0x4000` (`aColName-port-report.md:76-97`).
- The 640 target slot obeys `target_slot = (8 + nwarm + nftc + content_before) mod 25`; `8+29+32+31=100`, so `target_slot=0`: the target `aColName` is the first 640-class allocation in the new chunk, immediately at `out + 0x200` (`aColName-port-report.md:63-87`; `build_acol2721.py` mode table at `:26-29`).
- A clean state matters: a completed benign backup immediately before the exploit normalized heap/APFS snapshot state; a stale `com.apple.mobilebackup-Finder` snapshot shifted the shaping slots and missed (`aColName-port-report.md:99-114`; `WEAPONIZATION.md:28-30`).

### 1.3 What the 57 bytes overwrite

`build_acol2721.py:5-6` describes the split mode as a **57-byte overwrite of a 64-byte guest `Mem` at `out+512`**. Thus the 640-byte `aColName` allocation holds ten 64-byte `Mem` cells (`SQLite 3.54.0 vdbeaux.c:2886-2890`; `vdbe.h:164-180`), and the overflow overwrites the first 57 bytes of `Mem[0]`; `Mem[0]+57..63` are not overwritten by this write.

Decoded from the actual final artifact `CVE-2026-145459-main/CVE-2026-145459-main/artifacts/db_final_dlopen.db` (`X'...'` 738-hex = 369-byte leaf; SHA-256 `0a5a1209ce4542066580c79680ad279f953fd1d802edd2d09832592e92ad89c4`, matching `aColName-port-report.md:222-224` and toolkit `README.md:517-526`):

- Overflow source range: leaf bytes `225..281` inclusive (57 bytes) → `Mem[0]+0..56`.
- Leaf bytes `225..281` for the final DB:

```text
06 80 80 02 01 3c 00 00 da cf a6 80 01 00 00 00
00 00 00 00 00 10 00 00 00 40 40 9e 01 00 00 00
00 00 00 00 01 26 00 00 00 00 00 00 00 00 00 00
00 00 ac 02 46 80 01 00 60 69 00
```

Field mapping (matches toolkit `payload.py:87-100` and `README.md:316-333`; payload offset is within the 49-byte attacker block):

| Overflow byte indices | Leaf slice | `Mem[0]` offset | Field | Payload bytes | Final value |
|---|---|---|---|---|---|
| 0..5 | `leaf[225:231]` | +0..5 | `Mem.u` low 6 bytes (FTS5 structural output) | — | `0x3c0102808006` |
| 6..7 | `leaf[231:233]` | +6..7 | `Mem.u` high 2 bytes | 0..2 | `0x0000` |
| 8..15 | `leaf[233:241]` | +8..15 | `Mem.z` | 2..10 | `0x180A6CFDA` (`/tmp/findmydeviced-sandbox-violation\0`) |
| 16..19 | `leaf[241:245]` | +16..19 | `Mem.n` | 10..14 | `0` |
| 20..21 | `leaf[245:247]` | +20..21 | `Mem.flags` | 14..16 | `0x1000` (`MEM_Dyn`) |
| 22 | `leaf[247:248]` | +22 | `Mem.enc` | 16 | `0` |
| 23 | `leaf[248:249]` | +23 | `Mem.eSubtype` | 17 | `0` |
| 24..31 | `leaf[249:257]` | +24..31 | `Mem.db` | 18..26 | `0x19E404000` (`libsqlite3` load address) |
| 32..35 | `leaf[257:261]` | +32..35 | `Mem.szMalloc` | 26..30 | `0` |
| 36..37 | `leaf[261:263]` | +36..37 | `Mem.uTemp` low 2 bytes | — | `0x2601` (structural `01 26`) |
| 38..39 | `leaf[263:265]` | +38..39 | `Mem.uTemp` high 2 bytes | 30..32 | `0x0000` |
| 40..47 | `leaf[265:273]` | +40..47 | `Mem.zMalloc` | 32..40 | `0` |
| 48..55 | `leaf[273:281]` | +48..55 | `Mem.xDel` | 40..48 | `0x69600001804602AC` (`paci0(dlopen)`) |
| 56 | `leaf[281:282]` | +56 | byte56 / low byte of trailing 8-byte Mem tail | 48 | `0` |
| — | `leaf[282:]` | +57..63 | not overwritten by the 57-byte write | — | target memory unchanged |

The 49-byte payload exactly equals `leaf[231:261]` (30 bytes) followed by `leaf[263:282]` (19 bytes); `leaf[261:263]` are the preserved `01 26` structural bytes (toolkit `README.md:333`; `payload.py:103-139`). Local raw-byte decode of the artifact confirmed `leaf[231:261] == payload[0:30]` and `leaf[263:282] == payload[30:49]`.

### 1.4 Next use: `releaseMemArray` → `Mem.xDel`

- The `aColName` array is the VDBE result-column metadata array. When the statement's VDBE is cleared, SQLite calls `releaseMemArray(p->aColName, p->nResAlloc*COLNAME_N)` and then frees the array (`SQLite 3.54.0 vdbeaux.c:3746-3753`, alloc at `:2886-2890`; `releaseMemArray` body `:2191-2236`).
- In the vphone run, the corrupted `Mem[0]` arrives at `releaseMemArray` with `flags=0x1000`, `byte56=0`. Local disassembly of the iPhone13,2 D53g 24B156 `libsqlite3` in SystemOS DSC subcache `.07` (map VM base `0x198400000`, fileoff `0`; image load `0x19E404000`) gives the same call path as the vphone report **[V-local]**:
  - `0x19E4B9A10 ldrh w8,[x19,#0x14]` (load `flags`)
  - `0x19E4B9A14 tbz w8,#0xc,0x19E4B9A50` (bit 12 = `0x1000` = `MEM_Dyn`)
  - `0x19E4B9A18 ldrb w9,[x19,#0x38]` (load byte56 selector)
  - `0x19E4B9A1C ldr x8,[x19,#0x30]` (load `Mem.xDel`)
  - `0x19E4B9A20 cbz w9,0x19E4B9A48` (byte56 == 0 takes the direct branch)
  - `0x19E4B9A48 ldr x0,[x19,#8]` (`x0 = Mem.z`)
  - `0x19E4B9A4C blraaz x8` (authenticate/branch via `Mem.xDel` with IA key, mod0)
  - `0x19E4B9A50 mov w8,#1; 0x19E4B9A54 strh w8,[x19,#0x14]` (`flags = MEM_Null`, value 1)
- The alternate branch when byte56 is non-zero is examined in Q2.
- The vphone register probe measured the call ABI at this point (`evidence/aColName-port-report.md:132-146`): `x0=0x180A6CFDA`, `x1=0`, `x2=0`, `x3=0x800404C0`, `x30=0x19E4B9A50`. The local return address is also `0x19E4B9A50`; only `x0` (`Mem.z`) is loaded by the call sequence itself, while `x1=0` is a vphone measurement, not an ABI guarantee.
- The vphone proof then hit `dlopen(path, 0)` with `Mem.xDel=0x69600001804602AC` (a helper-computed mod0 IA signature of raw `dlopen` `0x1804602AC`), loading `/tmp/findmydeviced-sandbox-violation` and running its constructor as root (`aColName-port-report.md:148-188`; `README.md:130-160`; `WEAPONIZATION.md:57-71`). The `/tmp` path is an existing readable string at `0x180A6CFDA`; the payload uses its address as `Mem.z` (`README.md:162-164`).
- The raw `_dlopen` GOT slot value is address-diversified (`0xaf288001804602ac` at `0x1E1F6AAA8` on vphone) and did not validate under the mod0 `blraaz x8` call; the usable value had to be a separately signed mod0 pointer (`aColName-port-report.md:148-159`; `WEAPONIZATION.md:57-71`).

---

## Q2. Can a data-only target in the overwritten `aColName`/`Mem` region yield an arbitrary or path-controlled write?

### 2.1 What is actually controlled

The 57-byte write controls 49 payload bytes plus structural bytes in `Mem[0]`; the called-out fields are `Mem.z`, `n`, `flags`, `enc`/`eSubtype`, `db`, `szMalloc`, the upper half of `uTemp`, `zMalloc`, `xDel`, and byte56. `Mem.u` low 6 bytes (`0x3c0102808006`) and `uTemp` low 2 bytes (`0x2601`) come from the FTS5 leaf structure and are not varied by the 49-byte payload. Only `Mem[0]` (first 57 of 64 bytes) is touched; the other nine `Mem` cells in the 640 allocation are not overwritten.

### 2.2 Proven on vphone vs speculation

| Path | Controlled inputs | Observed / source effect | Blocker or missing evidence | Status |
|---|---|---|---|---|
| Direct `Mem.xDel` (`flags & 0x1000`, byte56=0) | `xDel`, `z`, `flags`, `db`, `n`, byte56 | `x0=Mem.z`; `blraaz x8` → `xDel(z)`; `flags=MEM_Null` | Requires a valid mod0 IA PAC pointer; stock has no signing oracle; GOT pointer was address-diversified and failed; AMFI rejects ad-hoc `/tmp` dylib | **Proven vphone** (`aColName-port-report.md:148-188`); blocked stock (WEAPONIZATION:57-71) |
| Direct `xDel` with a legitimate one-arg signed function | `z` (x0), `xDel` | If a valid signed function existed, `x0=Mem.z`, `x1` residual (vphone 0) | Cannot forge the signature; no stock helper/key; no evidence a suitable already-signed mod0 pointer is usable/copyable | **[S]** no stock-viable target demonstrated |
| `MEM_Agg` finalize path (`flags & 0x8000`) | `Mem.u` partially, flags | Source calls `sqlite3VdbeMemFinalize(p, p->u.pDef)` (`vdbemem.c:566-579`) | `Mem.u` is mostly structural (`u.pDef = 0x00003c0102808006` with prefix 0), not a valid pointer; partial control only | **[S]/not usable** |
| Alternate byte56≠0 branch in local DSC (`0x19E4B9A24-0x19E4B9A44`) | `byte56`, `xDel` interpreted as object pointer; `z` as second arg | Loads `x9=x8` (`Mem.xDel`), `x10=[x8+0x10]`, `x0=x8`, `x1=Mem.z`, `blraa x10,x9`, then calls `0x1A00F6050(x8)` and zeroes `Mem.xDel` | Still PAC (`blraa`, modifier x8); requires a readable object at `x8` whose `+0x10` holds a validly signed pointer with modifier `x8`; no such object/leak or signing oracle identified; the post-call free of `x8` also needs a valid pointer | **[V-local code] + [S]** untested/unproven |
| Non-dynamic release (`flags` without `0x1000`/`0x8000`, `szMalloc != 0`) | `flags`, `szMalloc`, `zMalloc`, `db` | Source path: `else if (p->szMalloc) { sqlite3DbFreeNN(db, p->zMalloc); p->szMalloc=0; flags=MEM_Undefined; }` (`vdbeaux.c:2218-2228`) | This is a free of attacker-chosen pointer with attacker-chosen `db`, not directly a write. `zMalloc` must be a valid pointer, `db` must survive `sqlite3DbFreeNN`; no heap/db leak and no successful experiment. This is the only plausible PAC-free release branch to test | **[I]/[S]** candidate only |
| Use of corrupted `z`/`n`/`db` before release | `z`, `n`, `db` | No evidence in artifacts that the corrupted `aColName` Mem is consumed for a write before `releaseMemArray`; the measured next use is release | Would need a static/dynamic trace showing a copy/format/write operation using `Mem.z`/`n` after overflow | **[S]** unexplored |
| Retarget another structure (e.g. `contig` Vdbe-header mode) | Different 60-byte payload/geometry | `build_acol2721.py:7-9` says `contig` mode is intended for Vdbe-header corruption, not `Mem.xDel` | Requires missing geometry builder; no defined data-only target or leaf found | **[S]** not available |

### 2.3 Data-only conclusion

- **No data-only arbitrary/path-controlled write is proven.** The vphone evidence proves only the PAC-gated `xDel` call; it does not exercise the non-dynamic `szMalloc` path or the alternate byte56 branch.
- The `szMalloc/zMalloc/db` release path is the cheapest PAC-free candidate, but as written it gives a **free** of a chosen pointer (with a chosen `db` argument), which requires known valid pointers and may only crash. It is not a path-controlled write. The alternate byte56 path still requires PAC plus a readable fake object and is not clearly better.
- On stock, PAC/AMFI remain unresolved for any `Mem.xDel`-based route; a data-only route would have to avoid signed function pointers entirely. No such route is established here.

---

## Q3. Which constants are iPhone14,6-specific, and what can be re-derived for iPhone13,2 24B156?

### 3.1 Local target data actually available

- Rootfs: `analysis/OS_141-10105-224.dmg` = 9,804,185,600 B, APFS volume `RaveB24B156.D53gD53pOS` (rootfs image decrypted locally; `analysis/FINDINGS.md:31-47,51-59,105-114`).
- SystemOS cryptex: `D:\ios27\SystemOS_141-08646-234.dmg` = 6,184,501,248 B, volume `RaveB24B156.D53gD53pSystemCryptex`; it contains the dyld shared cache and framework code, while the rootfs contains no DSC (`analysis/FINDINGS.md:35-36`).
- Rootfs inspected offline with `dissect.apfs`:
  - `/usr/libexec/BackupAgent2`: present, 1,168,944 B, Mach-O arm64e (`magic cffaedfe`), SHA-256 `752b3f3dec40370b2cbd4008587c91f96f1e8def844b70e8d9aa672f7a9793f9`.
  - `/System/Library/LaunchDaemons/com.apple.mobilebackup2.plist`: present (343 B); keys `EnvironmentVariables`, `Label`, `MachServices`, `POSIXSpawnType`, `ProgramArguments`; **no `UserName` key**; `ProgramArguments = ['/usr/libexec/BackupAgent2','--lockdown','--oneshot','-v']`. This is consistent with the stock-root launchd description in `README.md:27-35`.
  - `/usr/libexec/backupd` is not present in the rootfs; `/usr/lib/libsqlite3.dylib` is not present in the rootfs (system SQLite comes from the SystemOS DSC; the restore-ramdisk copy is not the target copy).
- Only local standalone `libsqlite3` binary: `lab/pulled/ramdisk/usr/lib/libsqlite3.dylib`, 2,064,224 B, arm64e Mach-O dylib, SQLite 3.54.0 source date `2026-04-09`, `_sqlite3_value_free` at `0x7FA80`. It is a restore-ramdisk reference, **not** the target DSC image.

### 3.2 Local re-derivation of the vphone anchors

Method: inline Python 3.14 + `dissect.apfs` opened `D:\ios27\SystemOS_141-08646-234.dmg`, read the main `dyld_shared_cache_arm64e` image table (4,760 images; 32-byte entries `{uuid[16], loadAddr u64, textSize u32, pathOffset u32}`; imagesText offset `0x2D2A8`), located images/subcaches by path/UUID map, and disassembled with Capstone 5.0.7. All addresses below are VM addresses at slide 0.

| Item | vphone iPhone14,6 27.2.1 (report/target.py) | Local iPhone13,2 24B156 D53g | Status |
|---|---|---|---|
| `libsqlite3` load base | `0x19E404000` (`aColName-port-report.md:33-45`) | `0x19E404000`, text size `0x1B8750`, subcache `.07` (map base `0x198400000`) | **[V-local]** match |
| fixed path string `/tmp/findmydeviced-sandbox-violation\0` | `0x180A6CFDA` (`aColName-port-report.md:48-52`) | exactly one occurrence in `.01` (map base `0x180400000`) at file offset `0x66CFDA` → `0x180A6CFDA` | **[V-local]** match |
| raw `dlopen` | `0x1804602AC` (`target.py:20`; report `:45`) | `0x1804602AC` in `.01`, inside `libdyld.dylib` (load `0x18045D000`, text size `0x2559C`); disassembly begins `mov x2,x1; mov x1,x0; mov x8,#0xfffff0000; movk x8,#0xc10c; ldrb w9,[x8]; ...` | **[V-local]** match |
| `releaseMemArray` call/return | `x30=0x19E4B9A50`; return after `blraaz x8` (`aColName-port-report.md:132-146,174-176`) | `0x19E4B9A4C blraaz x8`, return target `0x19E4B9A50`; then `mov w8,#1; strh w8,[x19,#0x14]` in `.07` | **[V-local]** match |
| `Mem` field/selector path | `Mem.z` at `+8`, `flags` at `+0x14`, `db` at `+0x18`, `szMalloc` at `+0x20`, `zMalloc` at `+0x28`, `xDel` at `+0x30`, selector byte at `+0x38` (`payload.py:87-100`; report `:132-146`) | same offsets loaded/tested in local `.07` disassembly at `0x19E4B99F4-0x19E4B9A54`; `flags & 0x1000` selects the path; byte at `Mem+0x38` gates the direct `blraaz x8` path | **[V-local]** code layout match |
| `_dlopen` GOT slot address | `0x1E1F6AAA8`; runtime value `0xAF288001804602AC` (`aColName-port-report.md:44,150-153`; `target.py:22-23`) | slot address `0x1E1F6AAA8` exists in local `.25.dylddata`; raw on-disk bytes at that slot = `ac02460000001480` → `0x80140000004602AC` | **[V-local]** slot exists; **on-disk raw value differs from vphone runtime; runtime binding/PAC not re-derived** |
| `paci0(dlopen)` | `0x69600001804602AC`, helper-computed mod0 IA signature (`target.py:21`; report `:148-165`) | cannot generate/validate locally; requires a signing oracle/key in the execution environment | **missing** |
| `paci0(puts)` | `0xFD27800187E90AC0` (`aColName-port-report.md:120-122`) | cannot generate/validate locally | **missing** |
| `_dlopen` GOT runtime value on vphone | `0xAF288001804602AC` | local on-disk slot is pre-relocation/chained form; no local dyld rebind | **not reproduced** |

### 3.3 What is genuinely iPhone14,6- or state-specific

1. **Heap/backup-state geometry** (`[P-vphone]` only, not re-derived for iPhone13,2):
   - Leaf split `M=27, f=30, L=19` and payload length 49 are properties of the leaf builder, but the **heap layout constants** `n480=63, nwarm=29, nftc=32, content-before=31, content-after=1, t2-rows=1, raise-mode=abort`, the 63-512-allocation split (C0=32/C1=31), the out at C1 slot 31, and `target_slot=(8+... ) mod 25 = 0` were measured on the vphone iPhone14,6 27.2.1 VM (`WEAPONIZATION.md:11-39`; `aColName-port-report.md:56-114`; `build_acol2721.py:26-29`). `WEAPONIZATION.md:28-39,53-55` explicitly warns that backup history, app set, prepared statements, page-cache/snapshot state, and model/build can change this.
   - The successful vphone run depended on a completed benign backup immediately before a fresh BackupAgent2 launch to clear stale `com.apple.mobilebackup-Finder` state (`aColName-port-report.md:99-114`; `README.md:122-128`).
2. **PAC keys/signatures** `[missing on stock]`: `paci0` values were computed by a guest helper with `ptrauth_sign_unauthenticated(..., ptrauth_key_asia, 0)` and embedded before the run (`WEAPONIZATION.md:57-71`; `README.md:143-149`). They cannot be copied from the vphone to a retail iPhone13,2; the stock PAC signing source is not established.
3. **GOT runtime binding** `[missing]`: the local slot address matches, but the raw disk value is not the vphone runtime value; dyld rebinding/PAC at runtime on the target was not replicated.
4. **BackupAgent2 runtime/backup state on iPhone13,2** `[unvalidated]`: root binary and launchd plist are present and consistent with root execution; however, no local/device run verified that the smoke test path (`SMS/Attachments` → VACUUM) and the 640 allocation geometry behave the same on this phone with no Apple ID signed in. iPhone13,2 is a new product type beyond the vphone iPhone14,6 proof and the unimplemented iPhone15,4 note in `WEAPONIZATION.md:53`.

**Summary for Q3:** For the same 27.2.1/24B156 build, the DSC **static layout not model-specific** where checked: `libsqlite3`, path string, raw `dlopen`, and the `Mem` release site all match iPhone13,2. The prior “addresses are target-specific” caution is overbroad for this exact build/product comparison; what still must move/re-measure for iPhone13,2 is the heap groom/backup state, runtime GOT/binding, and PAC/AMFI behavior. Re-derivation from a different OS build/product should still be treated as unknown until checked.

---

## Q4. Toolkit advertised retarget capability and explicit gaps

### 4.1 Advertised capabilities

Toolkit `README.md:13-24` status table:

- Ready: final DB schema/leaf/geometry analysis; artifact/evidence SHA-256 verification; proof verdict (`ROOT-CODE-EXEC` / `PARTIAL` / `NO-PROOF`); 49-byte `Mem` payload generation and parsing; **targeted retargeting inside an existing leaf**; vphone lab flow (requires `vphone-launchpad-cli`); 27.3.1 hardening plan and report output.
- Limited: rebuilding database geometry from scratch — **`gen_vec1_512.py` is missing**.

### 4.2 What `retarget` actually does

- `builder.py:17-88`: copies the template DB to a temp file, reads the 369-byte leaf from the `p2` trigger SQL (`analyzer.locate_leaf`), calls `payload.patch_leaf` on 49 bytes, rewrites the p2 `sqlite_schema` row with `PRAGMA writable_schema=ON`, verifies every payload field via `analyzer.analyze_db`, then atomically replaces the output (`README.md:335-351`).
- `payload.py:87-139`: the leaf layout maps the 49-byte payload only to leaf ranges `231..261` and `263..282`; `check_leaf` requires an existing 369-byte leaf with structural `01 26` at `261:263`.
- `payload.py:57-84`: built-in payload kinds are `safe`, `fault`, `dlopen`, and `custom` (custom exposes arbitrary field values, but there is no data-only exploit template or analysis). `README.md:301-308` lists the same kinds.

### 4.3 Explicit gaps and hard-coded assumptions

1. **Missing `gen_vec1_512.py`**: `artifacts/build_acol2721.py:22-23` imports `build_leaf_split` from `/tmp/vec1_backupd_512/gen_vec1_512.py`; that helper is absent from this workspace. The toolkit itself checks for the same `/tmp/vec1_backupd_512/gen_vec1_512.py` and warns “`gen_vec1_512.py not found; retarget patches the existing leaf, it does not rebuild geometry`” (`checker.py:186-195`). `README.md:353` and `:611` repeat the same limitation. Consequence: cannot generate a new 369-byte leaf, cannot change `M/f/L` split geometry, and cannot rebuild a retargeted geometry from scratch.
2. **Hard-coded iPhone14,6 vphone profile and constants**: `target.py:1-48` fixes VM `myphone2721`, product `iPhone14,6`, iOS `27.2.1`, build `24B156`, UDID, guest IP, port, addresses (`paci0(dlopen)`, GOT value, etc.), and the 27.2.1 geometry. `run_acol2721.py:2-15` is likewise tied to `myphone2721` / `192.168.64.8`.
3. **No target-specific re-derivation**: toolkit has no iPhone13,2 profile, no address rebase for another DSC/build, no heap-groom calibration, no PAC signing helper, and no GOT runtime-value verification. Its `retarget` patches inside an existing leaf only; it does not update heap geometry or platform credentials.
4. **No stock validation claimed**: `README.md:5` says nothing in the repository claims verified exploitation against a stock iPhone; `README.md:604-611` explicitly says the vphone evidence does not prove stock-device PAC/AMFI behavior, real iMessage delivery, iCloud `backupd`, persistence, or kernel code execution.
5. **Local workspace caveat**: opening `artifacts/db_final_dlopen.db` directly with Python 3.14.7's `sqlite3.connect` on this host failed with `sqlite3.DatabaseError: malformed database schema (p1)` because of the planted trigger schema. The leaf was extracted with a raw-byte regex (`X'<738 hex>'`) instead and verified against `payload.py` layout. A local toolkit `analyze`/`retarget` run that opens the template through `sqlite3` may hit the same issue depending on host SQLite version; raw-byte patching worked.

---

## Q5. Ordered concrete next steps (offline-first, cheap experiments)

### Offline now (no device, no new files beyond this note)

1. **Finish the local release-path disassembly (≈30–60 min).** In `D:\ios27\SystemOS_141-08646-234.dmg` `.07`, locate the full `releaseMemArray` / `sqlite3VdbeClearObject` code around the local `Mem` cleanup (not just the inlined `0x19E4B9A50` site), and document the exact compiled behavior when `flags` lacks `0x1000` and `szMalloc != 0`: is `p->db` loaded from corrupted `Mem.db`, where is `pnBytesFreed`/`lookaside` tested, and what happens for `db=0` or `db=libsqlite3_base`? This determines whether the `szMalloc` branch is even crash-free enough to test.
2. **Analyze the local GOT fixup (≈30–60 min).** Parse the local `.25.dylddata` chained fixups for `0x1E1F6AAA8` to explain on-disk `0x80140000004602AC` vs vphone runtime `0xAF288001804602AC`. While in the local DSC, scan for any **already signed mod0/IA function pointer** whose target is a useful one-argument routine (or confirm none is reachable/usable as-is). If a static GOT slot were already a valid pointer for `blraaz`, `Mem.xDel` would still need its value in the payload, so treat this as an audit, not a solution.
3. **Score the two PAC-free data-only candidates statically (≈30 min).**
   - Candidate A: non-dynamic `Mem` release with `szMalloc!=0`, `zMalloc=P`, `db=D` → `sqlite3DbFreeNN(D,P)`. Enumerate source/disassembly side effects (`lookaside` checks, `sqlite3MemFree`, potential writes into freed memory/zone metadata) and list required known addresses.
   - Candidate B: `byte56=1`, `Mem.xDel=R`, `Mem.z=S` → `blraa [R+0x10], R`, then `0x1A00F6050(R)`. Enumerate required readable object `R` and PAC constraints.
   - Exit criterion: either a concrete write/copy destination with attacker-controlled source exists, or record both as dead/speculative.
4. **Generate offline test payload variants by raw leaf patching (≈15 min).** Using the regex/`payload.py` packing path, build (in a scratch directory when work resumes): (a) `flags=0, szMalloc=1, zMalloc=0x4141414141414141, db=0` fault/free probe; (b) `flags=0x1000, byte56=1, xDel=<known readable local DSC address>, z=<known readable string>`; (c) `safe` all-zero control; (d) `flags=0, szMalloc=0` no-op control. Verify each 49-byte payload against leaf offsets and record hashes. This is cheap and completely offline; it tests the two fields the vphone proof never needed.
5. **Finish target setup/endgame reading offline (≈1 h).** Inspect `BackupAgent2` imports/strings and any MobileBackup entitlement/launchd constraints for path-processing behavior; read the existing `record11` samples/notes and `analysis/FINDINGS.md` activation flow to specify what a root file write would need to write (R-β4/R-β5 in `cve/exploit-chain-audit-20261226.md:101-121`). Also inspect `com.apple.mobilebackup2.plist` / backup sandbox state assumptions relevant to a never-signed-in device.

### Lab/device-gated experiments (only after the offline work)

6. **Vphone-only primitive experiments (gated on vphone availability).** Run payload variants 4(a)/(b)/(c)/(d) with the existing register probe, first on the vphone matrix where infrastructure exists, to see whether Candidate A actually reaches `sqlite3DbFreeNN` and whether any deterministic non-crash side effect occurs; Candidate B with a readable known address and byte56=1. This is lab evidence only; do not promote any result to stock without a PAC-free write.
7. **Stock reachability/placement smoke test (operator-gated: install Apple Mobile Device driver/iTunes + USB; R-β2).** Connect the iPhone13,2, place a **benign** SQLite DB at the SMS attachment path (or backup/AppDomain route from R-β1) with `pymobiledevice3`, run a normal local backup, and confirm BackupAgent2 compacts it (`uploads`, `watch_hits`) and that a completed benign backup normalizes state. Never signed in to Apple ID; no iCloud `backupd` assumptions.
8. **Stock heap calibration only if a PAC-free candidate survives.** Because there is no instrumentation on stock, use crash/no-crash probe payloads that do not require PAC (e.g. the `fault`/no-op controls) to detect whether `out+0x200` lands on `aColName`; re-tune `n480/nwarm/nftc/content-before` on iPhone13,2. Verify whether raw iPhone13,2 geometry matches or differs from the vphone constants. If Candidate A is dead and no other PAC-free write exists, stop here: do not pursue `Mem.xDel` on retail without a PAC signing oracle.

Ordering rationale: steps 1–5 are cheap and remove the remaining static unknowns; step 6 obtains lab-only evidence before touching a retail phone; step 7 validates the delivery/avoided-Apple-ID assumptions independently of corruption; step 8 is only justified if step 3/6 found a PAC-free primitive. The vphone-only `paci0(dlopen)` path should not be tested on the retail phone because it cannot validate without the stock signing oracle and would only crash/corrupt.

---

## Evidence index (key paths and line ranges)

- Chain overview and stock gaps: `CVE-2026-145459-main/CVE-2026-145459-main/README.md:5-25,73-95,109-164,179-191`; `WEAPONIZATION.md:11-71,73-120`.
- aColName 27.2.1 port measurements: `CVE-2026-145459-main/CVE-2026-145459-main/evidence/aColName-port-report.md:31-52,56-114,118-192,194-233,245-260`.
- Builder leaf/payload maps and trigger construction: `.../artifacts/build_acol2721.py:1-29,80-188`; `.../artifacts/gen_payload.py:6-26`; `.../artifacts/db_final_dlopen.db` (SHA-256 `0a5a1209ce4542066580c79680ad279f953fd1d802edd2d09832592e92ad89c4`).
- Toolkit capability/limits: `CVE-2026-145459-MobileBackup-Toolkit-main/CVE-2026-145459-MobileBackup-Toolkit-main/README.md:13-24,301-353,472-526,604-612`; `cve_2026_145459/target.py:1-48`; `payload.py:57-139`; `builder.py:17-88`; `checker.py:186-195`.
- Local iPhone13,2 target inventory: `analysis/FINDINGS.md:3-5,31-47,105-114`; local rootfs inspection of `analysis/OS_141-10105-224.dmg` (`BackupAgent2`, plist, missing rootfs libsqlite3); local SystemOS DSC inspection of `D:\ios27\SystemOS_141-08646-234.dmg`; lone ramdisk reference `lab/pulled/ramdisk/usr/lib/libsqlite3.dylib`.
- SQLite 3.54.0 upstream semantics used for the `aColName`/`releaseMemArray` path: `vdbeaux.c:2191-2236,2882-2890,3746-3753`; `vdbe.h:164-180`; `vdbeInt.h:232-256`; `vdbemem.c:566-615`.
- Next-step tracker context: `cve/exploit-chain-audit-20261226.md:101-121,157-166`.
