# Activation Lock / Find My Map — iOS 27.2.1 (24B156), iPhone13,2/iPhone13,3 (A14, t8101)

String evidence sources (freshly extracted, offsets are file offsets in each binary):

* `analysis\rootfs_extract\usr\libexec\mobileactivationd` (4,676,944 B) → `analysis\strings_mobileactivationd.txt`
* `analysis\rootfs_extract\Applications\Setup.app\Setup` (4,298,336 B) → `analysis\strings_Setup.txt`
* `analysis\rootfs_extract\usr\libexec\lockdownd` (968,928 B) → `analysis\strings_lockdownd.txt`
* boot chain: `analysis\iboot.bin`, `ibec.bin`, `ibss.bin`, `llb.bin`,
  `kernelcache_release.bin`, `kernelcache_research.bin` (see §2)

Note: pre-existing `analysis\ma_strings.txt` is a certificate dump, not a strings
dump; everything below was re-extracted. Script: `scripts\extract_strings_map.py`,
`scripts\search_bootchain_al.py`, `scripts\verify_boot_im4p.py`, `scripts\xref_fast.py`.

---

## 1. Activation Lock string inventory (exact contexts)

### 1a. mobileactivationd

**`kMA*` symbol block** (Mach-O C symbols carry a leading underscore — the strings
`kMAActivationLockIntended` etc. appear as `_kMAActivationLockIntended` etc. in
`__cstring`/symbol table). Contiguous run at `0x4423xx-0x4425xx`:

| String (as found) | Offset | Context (immediate neighbours) |
|---|---|---|
| `_kMAActivationLockIntended` | `0x4423b2` | between `_kMAActivationInfoXML` and `_kMAActivationLockState` |
| `_kMAActivationLockState` | `0x4423cd` | between `_kMAActivationLockIntended` and `_kMAActivationLockToken` |
| `_kMAActivationLockToken` | `0x4423e5` | before `_kMAActivationLockTokenAltDSID` |
| `_kMAActivationLockTokenAltDSID` | `0x4423fd` | between `…Token` and `…TokenAppleID` |
| `_kMAActivationLockTokenAppleID` | `0x44241c` | between `…TokenAltDSID` and `…TokenDSID` |
| `_kMAActivationLockTokenDSID` | `0x44243b` | between `…TokenAppleID` and `…TokenPET` |
| `_kMAActivationLockTokenPET` | `0x442457` | between `…TokenDSID` and `_kMAActivationLocked` |
| `_kMAActivationLocked` | `0x442472` | between `_kMAActivationLockTokenPET` and `_kMAActivationOverrideURL` |
| `_kMAActivationUnlocked` | `0x4425d3` | tail of same block, after `_kMAActivationTicketSignature` |

State-value symbols in same block: `_kMAActivationStateActivated` `0x4424ec`,
`_kMAActivationStateFactoryActivated` `0x442509`, `_kMAActivationStateKey`
`0x44252d`, `_kMAActivationStateUnactivated` `0x442544`,
`_kMAActivationStateUnavailable` `0x442563`, `_kMAActivationRecord` `0x4424bd`,
`_kMABrickStateKey` `0x44274f`, `_kNotificationBrickStateChanged` `0x445889`.

**Runtime dictionary keys** — one dense options/keys string block at
`0x3bd6xx-0x3bddxx` (neighbours shown to pin the role):

| String | Offset | Neighbouring strings (context) |
|---|---|---|
| `ActivationLockInfo` | `0x3bd6f6` | `SkipCertificateValidation` ← → `ActivationLockIntended` |
| `ActivationLockIntended` | `0x3bd709` | ← `ActivationLockInfo`, → `SystemMountPath` |
| `ActivationLockUsername` | `0x3bd869` | `PromptForCredentials` ← → `ActivationLockPET` |
| `ActivationLockPET` | `0x3bd880` | ← `ActivationLockUsername`, → `sdcrtAttestation` |
| `RebootAfterDeactivation` | `0x3bd926` | `UseSystemKeychainSharediPadOnly` ← → `Command` |
| `GetActivationStateRequest` | `0x3bd9fa` | `DeactivateRequest` ← → `CreateBAAInfoRequest` |
| `GetActivationLockStateRequest` | `0x3bda8d` | `DeleteOICRequest` ← → `GetUCRTDEPEnrollmentStateRequest` |
| `LockdownActivationRecord` | `0x3bdbab` | `ActivationRecord` ← → `certify-me` |
| `InvalidActivationRecord` | `0x3bdbdb` | `Value` ← → `MissingActivationRecord` |
| `MissingActivationRecord` | `0x3bdbf3` | ← `InvalidActivationRecord`, → `InternalError` |
| `ActivationState` | `0x3bdc19` | `InternalError` ← → `LastActivated` |
| `BrickState` | `0x3bdd70` | `UIKUpgradeRequired` ← → `InFieldCollectionOverrideURL` |

**Selector strings** (ObjC method names): `activationLockInfoFromDeviceWithCompletion:`
`0x3c4a3d` (alphabetical selector list, between `_xpcQueue` and
`activationSessionClientName`), `isActivationLockEnabledWithCompletion:` `0x3c5fbe`,
`isSupportedActivationLockClient` `0x3c29dd` (+ ivars
`_isSupportedActivationLockClient.supportedList` `0x45db82`, `.onceToken` `0x45dbb1`),
`copyTokenForActivationLock` `0x3bf6fe` (+ `_copyTokenForActivationLock` `0x441324`).

**FindMy bridge** (block at `0x3b773b-0x3b7972`, neighbours = trust-eval then
fairplay functions): `FindMyRemoveActivationLock` `0x3b773b`,
`_FindMyCopyMaskedActivationLockUserNameiOS` `0x3b7780`,
`FindMyDevice is not supported on this platform.` `0x3b77c7`,
`Failed to load FMDFMMManager class.` `0x3b77f7`,
`Failed to retrieve activation lock info.` `0x3b7853`,
`FMDActivationLockInfo` `0x3b787c` (block signature
`v24@?0@"FMDActivationLockInfo"8@"NSError"16`),
`_FindMyDeviceIsActivationLockediOS` `0x3b78a8`,
`Failed to query activation lock state.` `0x3b78fb`,
`_FindMyDeviceIsEnablediOS` `0x3b7937`.
Also: `Missing activation lock data.` `0x3c06c3`,
`ActivationLockToken` `0x3be799` immediately followed by `dsid` `0x3be7b1`,
`altDSID` `0x3be7b6`, `appleID` `0x3be7be` → the token's payload fields.
`ActivationLockState` `0x3be103`, `activationLockState` `0x3bee33`,
`ucrtActivationLockState` `0x3bed65`, `UCRTActivationLocked` `0x3bd3ac`,
`ActivationLocked` `0x3bd4ae`, `UCRTOOBActivationLockState` `0x3be1af`.
Error symbols: `_kMAErrorInvalidActivationRecord` `0x442f9c`,
`_kMAErrorMissingActivationRecord` `0x442fbd`.
Options symbols: `_kMAOptionsActivationLockInfo` `0x44352c`,
`_kMAOptionsActivationLockIntended` `0x44354a`,
`_kMAOptionsActivationLockPET` `0x44356c`,
`_kMAOptionsActivationLockUsername` `0x443589`.
Request symbols: `_kMAGetActivationLockStateRequest` `0x4430ea`,
`_kMALockdownActivationRecord` `0x44330d`.
Stats: `_kMASplunkStatsActivationLockState` `0x444fa7`.

**NOT present in mobileactivationd** (checked explicitly): `_activationLockPage`,
`_activationLockTimer`, `_startActivationLockExpirationTimerForPage:`,
`_stopActivationLockExpirationTimer` — those four are Setup.app only (§1b).

### 1b. Setup.app (Buddy)

| String | Offset | Context |
|---|---|---|
| `_activationLockPage` | `0x2c785d` | ivar block: `_activationEngine` ← → `_activationLockTimer` |
| `_activationLockTimer` | `0x2c7871` | ← `_activationLockPage`, → `_activationMethodChanged` |
| `_startActivationLockExpirationTimerForPage:` | `0x2cffa3` | method block: `_startActivation` ← → `_startDeviceMigration` |
| `_stopActivationLockExpirationTimer` | `0x2d037b` | `_stolenDeviceProtectionManager` ← → `_stopAdvertisingAndFinishFlow` |
| `activationLockInfoFromDeviceWithCompletion:` | `0x2d23d1` | selector list |
| `isActivationLocked` | `0x2dfa18` | selector list |
| `Failed to retrieve activation lock information: %{public}@` | `0x31e940` | log string, followed by ↓ |
| `Device is activation locked; not shutting down device` | `0x31e97b` | log string (erase/shutdown guard) |
| `ActivationLockRecoveryInfo` | `0x32c523` | plist/dict key |
| `v24@?0@"FMDActivationLockInfo"8@"NSError"16` | `0x33121c` | FMD callback block signature |
| `_kMAOptionsActivationLockInfo` | `0x3df981` | imported key |
| `escrowSessionKey` / `_escrowSessionKey` | `0x32c437` / `0x2ca7af` | escrow-related ivar + getter |

### 1c. lockdownd — **no Activation Lock strings at all**

Explicitly absent: every `ActivationLock*`, `PET`, `altDSID`, `kMAActivation*`,
`GetActivationLockStateRequest` string. lockdownd only carries the activation
plumbing: `GetActivationState` `0xa2c78`, `ActivationRecord` `0xa43c6`,
`BrickState` `0xa43f6`, `InvalidActivationRecord` `0xa53fc`,
`MissingActivationRecord` `0xa5414`,
`com.apple.mobileactivationd.lockdown` `0xb7851`,
`_MAEGetActivationStateWithError` `0xd8d8a`,
`com.apple.mobile.lockdown.requestreactivation` `0x9b57c`.
Conclusion: AL state is owned by mobileactivationd (+ FindMy), not by lockdown.

## 2. Kernel / iBoot `fm-activation-locked`

**Where it appears (file offsets):**

| Artifact | Size | `fm-activation-locked` | Siblings in same blob |
|---|---:|---|---|
| `kernelcache.release` | 66,813,952 | `0x000B0B72` | `fm-account-masked` `0xb0b60`, `fm-spkeys` `0xb0b87`, `fm-spstatus` `0xb0b91`; neighbours `enable-ephdm` `0xb0b53`, `recoveryos-passcode-blob` `0xb0b9d`, `security-password` `0xb0bb6`, `system-passcode-lock-blob` `0xb0bc8`, `backlight-level` `0xb0be2`; further up the same table: OF-style names (`boot-command`, `nvramrc`, `oem-banner`, `security-mode`, …) |
| `kernelcache.research` | 66,813,952 | `0x000B0B72` (identical hit pattern) | same |
| iBoot / iBEC / iBSS / LLB | 2,178,680 each | `0x002104C1` | `battery-health` `0x2104a0`, `fm-account-masked` `0x2104af`, `fm-spkeys` `0x2104d6`, `fm-spstatus` `0x2104e0`, `ownership-warning` `0x2104ec`, then memory-protection names (`amcc`, `ctrr-a`…), `com.apple.System.boot-nonce` `0x210890` |

**Boot-image identity finding:** `iboot.bin`, `ibec.bin`, `ibss.bin`, `llb.bin` are
**byte-identical** (SHA256 `41d45184857e03e81fb103080010bba9ae1cce227442792c4b227ba24d23bbab`).
Re-verified against the IPSW: fresh pyimg4 extractions of
`Firmware\all_flash\iBoot.d53g.RELEASE.im4p`, `LLB.d53g.RELEASE.im4p`,
`Firmware\dfu\iBSS.d53g.RELEASE.im4p`, `iBEC.d53g.RELEASE.im4p` all produce that
same payload — i.e. on t8101/24B156 LLB, iBSS, iBEC and iBoot ship the *same*
image, so "iBoot policy" and "LLB policy" are one artifact here.

**Searches with negative results:**
* `activationlocked` / `ActivationLock` literal: **absent** from kernelcache and
  iBoot (case-insensitive `activation.?lock` matches only `fm-activation-locked`).
* `persistent`: 169 hits in kernelcache, all unrelated (`PersistentAttach`,
  "persistent page tables", `personalized.supplemental-persistent`); **0 hits** in iBoot.
* `LostMode`: 1 kernelcache hit at `0x6a1714` — an AOP config assertion
  `… config->lostModeTimeMs > 0`, not AL gating.
* `FindMy`: 48 kernelcache hits (service names: `com.apple.icloud.findmydeviced`,
  `FindMyDeviceHelperXPCService`, `findmybeaconingd`, container paths,
  `imgIdxFindMy`); **0 hits** in iBoot.

**Who gates it — string-level verdict (partly UNCERTAIN):**
1. The name sits in an **NVRAM-variable-name table** in both the kernel image and
   the boot image (it is contiguous with other `fm-*` names and with classic OF/NVRAM
   variable names). An ARM64 ADRP+ADD direct-xref scan (`scripts\xref_fast.py`)
   found **0 direct references** to `fm-activation-locked` — and equally 0 for
   control strings like `backlight-level` and `security-password`, which proves these
   names are consumed **through the table**, not by direct code references. The
   consumer therefore cannot be identified from strings alone: **which component
   (iBoot policy vs XNU vs SpringBoard) actively gates on it is UNCERTAIN from this
   analysis** (would require disassembly).
2. What *is* observed: the device's NVRAM carries the flag as **`YES`**
   (`analysis\device_lockdown.json` → `NonVolatileRAM`:
   `fm-activation-locked` = hex `594553` = ASCII `YES`; `fm-spstatus` = `YES`;
   `fm-spkeys` = `bplist00…` blob (~200 B, Find My SPKI key material);
   `fm-account-masked` = `6de280a2…636f6d` = `m` + five `•` (U+2022) +
   `@iCloud.com` → masked account `m•••••@iCloud.com`). So on this device Find My
   Activation Lock is engaged.
3. Userspace: the literal `fm-activation-locked` appears in **no extracted rootfs
   file** (full scan of `analysis\rootfs_extract`); the literal `ActivationLock`
   appears only in `Setup.app\Setup`, `usr\libexec\mobileactivationd`, and
   `System\Library\DataClassMigrators\MobileActivationMigrator.migrator\MobileActivationMigrator`.
   Caveat: `/usr/libexec/findmydeviced` (7,721,776 B) exists in
   `analysis\rootfs_listing.txt` but was **not** extracted, so it was not scanned —
   absence in userspace is therefore *inconclusive* for unextracted binaries.

## 3. Setup.app Activation Lock UI flow

* **Pane:** ivar `_activationLockPage` (`0x2c785d`) — the Buddy pane that hosts the
  Activation Lock screen; `_activationController` (`0x2c7816`),
  `_activationEngine` (`0x2c784b`), `_activationRecord` (`0x2c78e4`) sit alongside it.
* **Timer/expiration:** ivar `_activationLockTimer` (`0x2c7871`) driven by
  `_startActivationLockExpirationTimerForPage:` (`0x2cffa3`) and
  `_stopActivationLockExpirationTimer` (`0x2d037b`). Neighbour `_startActivation`
  (`0x2cff92`) ties it into the activation sequence. (Exact timeout semantics not
  recoverable from strings — interpretation: an expiration timer bound to a page
  that stops/advances when AL is resolved.)
* **Erase-on-lock path:**
  * `_eraseDevice` `0x2ca76b`, `_eraseFlow` ivar `0x2ca778`, `_forceErase` `0x2caf72`
    with property `TB,N,V_forceErase` `0x2c55e7` (BOOL force-erase flag),
  * `BuddyEraseAlertController` `0x2b3ba1` + `_showEraseDeviceAlert` `0x2cf770` +
    `_presentEraseAlertWithTitle:message:eraseHandler:` `0x2cdade` (user confirmation),
  * `DKEraseFlow` `0x32f87c`, property `T@"DKEraseFlow",&,N,V_eraseFlow` `0x2bc529`,
    `@"DKEraseFlow"` `0x302360`, `Class getDKEraseFlowClass(void)_block_invoke`
    `0x32f888` — dynamic class lookup for the erase flow,
  * `_doesRestartFlowCauseErase` `0x2ca2f6` + block ivar `_doesRestartFlowCauseEraseBlock`
    `0x2bd211` / property `T@?,C,N,V_doesRestartFlowCauseEraseBlock` `0x2c4843` —
    decides whether a restart transition wipes the device,
  * guard log `Device is activation locked; not shutting down device` `0x31e97b`.
* **`RebootAfterDeactivation`:** **not** in Setup.app — it is a mobileactivationd
  option key (`RebootAfterDeactivation` `0x3bd926`, symbol
  `_kMAOptionsRebootAfterDeactivation` `0x44444f`), i.e. the deactivation request
  itself carries the reboot-after flag.
* **`setICloudAppleIdFromActivation:`** `0x2bb291` — Setup selector that binds the
  iCloud Apple ID arriving in the activation result to the account state used by the
  AL pane (`BuddyActivationRecord` `0x2b3b23`, `_activationRecord` property
  `0x2bee32`, `initWithActivationRecordDictionary:` `0x2dd07c`,
  `_currentActivationRecordDictionary` `0x2c9933`), and reads state via
  `_MAEGetActivationStateWithError` `0x3d9bb0` /
  `_MAECopyActivationRecordWithError` `0x3d9b47`
  (`<string>GetActivationState</string>` `0x40c3f1`, `<string>NULL/BrickState</string>`
  `0x40d607` — embedded plist snippets).

## 4. State machine (request names per edge)

```
            CreateActivationInfoRequest / HandleActivationInfoRequest
            (+ HandleActivationInfoWithSessionRequest,
             CreateTunnel1ActivationInfoRequest / CreateTunnel1SessionInfoRequest)
   ┌──────────────────────────────────────────────────────────────────────┐
   │                                                                      ▼
Unactivated ────────────────────────────────► Activated
   │  (device state today: "Unactivated")        │
   │                                             │ GetActivationStateRequest
   │                                             ▼
   │                                    Activation Lock ON (PET present)
   │                                    keys: kMAActivationLockState =
   │                                          kMAActivationLocked
   │                                    records: LockdownActivationRecord,
   │                                          ActivationLockPET/Username,
   │                                          kMAActivationLockToken{AppleID,
   │                                          DSID,PET,AltDSID}
   │                                    queried by: GetActivationLockStateRequest
   │                                             │
   │            DeactivateRequest (option: RebootAfterDeactivation)
   └─────────────────────────────────────────────┘
                    error edges: InvalidActivationRecord / MissingActivationRecord
                    (keys: ActivationState, LastActivated, ActivationExpired,
                     BrickState / BrickStateChanged)
```

Observed request-name string run (one block): `Command` `0x3bd93e`,
`CreateActivationInfoRequest` `0x3bd946`, `HandleActivationInfoRequest` `0x3bd962`,
`HandleActivationInfoWithSessionRequest` `0x3bd97e`,
`CreateTunnel1ActivationInfoRequest` `0x3bd9a5`,
`CreateTunnel1SessionInfoRequest` `0x3bd9c8`, `DeactivateRequest` `0x3bd9e8`,
`GetActivationStateRequest` `0x3bd9fa`, … `GetActivationLockStateRequest` `0x3bda8d`.
State values: `kMAActivationStateUnactivated/Activated/FactoryActivated/Unavailable`
(§1a). Brick edge: `BrickState` `0x3bdd70`, `BrickStateChanged` `0x40ee51`,
`_kNotificationBrickStateChanged` `0x445889`.

## 5. PET / escrow

* **What it is:** `ActivationLockPET` (`0x3bd880`) is an activation *option key*
  (sits in the same options block as `ActivationLockUsername` `0x3bd869`,
  `PromptForCredentials` `0x3bd854`) — the proof-of-trust / escrowed token for Find
  My Activation Lock. It is assembled into the `ActivationLockToken` dict
  (`0x3be799`) with fields `dsid`, `altDSID`, `appleID` (`0x3be7b1/0x3be7b6/0x3be7be`)
  by `copyTokenForActivationLock` (`0x3bf6fe`), which queries AuthKit:
  `AKAppleIDAuthenticationController` `0x3bf8e5`, `authKitAccountWithAppleID:error:`
  `0x3c4c63`, `altDSIDForAccount:` `0x3c4b83`, `DSIDForAccount:` `0x3c3581`,
  `maskedAppleID` `0x3c63bc`; failures log `Failed to query DSID.` `0x3bf7e1`,
  `Failed to query altDSID.` `0x3bf811`.
* **Where stored:**
  * keychain access group **`lockdown-identities`** — runtime string `0x3bab81`
    and inside the embedded entitlement plist
    `<key>keychain-access-groups</key>` `0x470eb8` →
    `<string>lockdown-identities</string>` `0x470ee5`, alongside
    `<key>com.apple.private.system-keychain</key>` `0x470ba9`; generic helpers
    `copy_keychain_item` `0x3baead`, `store_keychain_item` `0x3baf28`,
    `delete_keychain_item` `0x3baee4`, `update_keychain_item` `0x3baf86` (+ `_data`
    variants `0x3baf9b`-`0x3baff5`).
  * files: **`/private/var/mobile/Library/mad/activation_records`** `0x3b969b` and
    **`/private/var/mobile/Library/mad/data_ark.plist`** `0x3b970f` (the "mad" =
    mobileactivationd store). Setup-side escrow state: `_escrowSessionKey` `0x2ca7af`,
    `escrowSessionKey` `0x32c437`,
    `_startSilentEscrowRecordRepairIfNecessaryWithAccount:completion:` `0x2d01c0`.
* **Issued server-side:** the device only *requests*, *receives* and *forwards* the
  token — the AL/network path goes to `https://albert.apple.com/deviceservices/deviceActivation`
  `0x3bc9e9` (siblings `…/session` `0x3bcbc1`, `…/certifySB` `0x3bcb54`), and the
  Find My side is bridged through the FMD framework (`FMDActivationLockInfo`
  `0x3b787c`, `Failed to load FMDFMMManager class.` `0x3b77f7`,
  `FindMyRemoveActivationLock` `0x3b773b`). **No local PET-minting function
  exists in any examined binary** → the token cannot be forged on-device; it is
  minted by Apple (albert/Find My) and escrowed server-side. (Endpoint that
  specifically mints PET not string-identifiable beyond albert deviceActivation —
  marked *inferred*.)

## 6. Device-observed state (`analysis\device_lockdown.json`)

| Key | Value |
|---|---|
| `BrickState` | **`true`** |
| `ActivationState` | **`"Unactivated"`** |
| `ActivationStateAcknowledged` | **`false`** |
| `NonVolatileRAM.fm-activation-locked` | hex `594553` = `YES` |
| `NonVolatileRAM.fm-spstatus` | `YES` |
| `NonVolatileRAM.fm-spkeys` | `bplist00…` (Find My public-key blob) |
| `NonVolatileRAM.fm-account-masked` | `m•••••@iCloud.com` (masked) |
| `NonVolatileRAM.obliteration` | `EACS Done @1710135062, Caller: N/A, Reason: Disembark [gF: 0x0000000000000000]` |
| `SIMStatus` / `SIMTrayStatus` | `kCTSIMSupportSIMStatusNotInserted` / `…TrayInsertedNoSIM` |

Reading: the device reports *Unactivated + not acknowledged (brick condition)*
while its NVRAM already carries `fm-activation-locked = YES` with a Find My key
blob — i.e. Find My Activation Lock state persists independently of the AP
activation state, which is exactly why Setup.app has the erase-on-lock path (§3).
