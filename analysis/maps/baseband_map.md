# Baseband Activation Map — iOS 27.2.1 (24B156), iPhone13,2 / iPhone13,3 (A14, t8101)

Scope: decrypted IPSW at `C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\`,
device state from `analysis\device_lockdown.json`, strings from
`analysis\strings_mobileactivationd.txt` (freshly extracted from
`analysis\rootfs_extract\usr\libexec\mobileactivationd`, 4,676,944 B — note the
pre-existing `analysis\ma_strings.txt` is a *certificate* dump, not strings, so all
string evidence below comes from the new extraction).
Machine-readable evidence: `analysis\maps\_baseband_verify.json`,
`analysis\maps\_basebandfirmware_dict.json`.
Scripts: `scripts\baseband_verify.py`, `scripts\extract_strings_map.py`.

---

## 1. Firmware inventory — `Firmware\Mav20-8.10.01.Release.bbfw`

79,235,709 bytes, a ZIP (deflate, one stored empty entry) containing the Qualcomm
Mav20 (SDX55-class, chip id 0x000E50E1) baseband boot/firmware partitions:

| Entry | Compressed | Uncompressed | CRC32 | Notes |
|---|---:|---:|---|---|
| acdb.mbn | 1,842 | 131,112 | cbeac1db | Audio calibration DB |
| aop.mbn | 74,924 | 150,352 | 81451d4b | Always-On Processor image |
| apdp.mbn | 281 | 13,508 | f4f8bfbd | AP Debug Policy |
| apps.mbn | 1,158,734 | 2,399,608 | 92ef4995 | Modem applications processor |
| bbcfg.mbn | 32,601,790 | 40,358,205 | 0f1e92b4 | Baseband config (largest-but-one) |
| devcfg.mbn | 15,157 | 38,203 | 7f89bf6b | Device configuration |
| hyp.mbn | 36,346 | 80,320 | 060fc6ee | Hypervisor |
| qdsp6sw.mbn | 44,445,010 | 76,509,284 | 905e857f | Hexagon DSP runtime (largest) |
| restoresbl1.mbn | 259,117 | 504,896 | 70ee56b3 | Restore SBL1 (secondary boot loader) |
| sbl1.mbn | 262,047 | 513,088 | 99b7f808 | SBL1 boot loader |
| Info.plist | 349 | 1,144 | 61e3599a | see below |
| sec.elf | 325 | 12,368 | defeee1b | SEC (secure exec core) |
| tz.mbn | 373,003 | 892,928 | 11aaeb98 | TrustZone |
| multi_image.mbn | 1,583 | 12,704 | db379c7d | Multi-image loader |
| multi_image_qti.mbn | 2,809 | 12,616 | f1e545cb | QTI multi-image loader |
| Options.plist | 0 | 0 | 00000000 | **empty (stored, 0 bytes)** |

`Info.plist` (complete, parsed with plistlib):

```xml
CFBundleIdentifier                     com.apple.EmbeddedSoftwareRestore.Baseband
CFBundleInfoDictionaryVersion          6.0
CFBundleName                           com.apple.EmbeddedSoftwareRestore.Baseband
CFBundlePackageType                    APPL
CFBundleShortVersionString             1.0
CFBundleSignature                      com.apple.EmbeddedSoftwareRestore.Baseband
CFBundleVersion                        1.0
…Baseband.Build                        (empty string)
…Baseband.ChipId                       0x000E50E1
…Baseband.RestoreSBLVersion            0xAA113C69
…Baseband.SBLVersion                   0xAA013C69
…Baseband.Version                      8.10.01
```

Sidecar `Firmware\Mav20-8.10.01.Release.plist` is a binary plist containing the same
13 digest/version keys as the BuildManifest component (observed by raw scan of the
bplist: `ACDB-DownloadDigest`, `BBCFG-DownloadDigest`, `Misc-HashTableBody`,
`Misc-HashTableHeaderDefault`, `Misc-PartialDigest`, `RestoreSBL1-HashTableBody`,
`RestoreSBL1-HashTableHeaderDefault`, `RestoreSBL1-PartialDigest`, `RestoreSBL1-Version`,
`SBL1-HashTableBody`, `SBL1-HashTableHeaderDefault`, `SBL1-PartialDigest`,
`SBL1-Version`).

## 2. BuildManifest baseband fields (all 6 identities identical)

`BuildManifest.plist` (1,053,217 B) has 6 `BuildIdentities`. Programmatically
verified (`all_identities_identical = true`):

| Field | Value |
|---|---|
| `BbActivationManifestKeyHash` | 48 bytes `1b41607650ebf11c6b39f41cb267dc64c121a9bcf44dba5d28f55acc86361bba366554cd57b4c466055803e1ef81c870` |
| `BbProvisioningManifestKeyHash` | 48 bytes `238c5118db979840969fb4dba3ab2db336adcb9eca3ea07ba7cd9d91c4bb18878dd7361570f6f10c1629e2a30e1df392` |
| `BbFDRSecurityKeyHash` | **empty** (0 bytes, `b''`) — verified present-but-empty in all 6 |
| `BbChipID` | `0x000E50E1` (= 938209 = device `BasebandChipID`) |

## 3. KEY FINDING — device `BasebandMasterKeyHash` ≡ `BbActivationManifestKeyHash`

Programmatic comparison (`scripts\baseband_verify.py`):

```
device BasebandMasterKeyHash   : 1B41607650EBF11C6B39F41CB267DC64C121A9BCF44DBA5D28F55ACC86361BBA366554CD57B4C466055803E1EF81C870
BuildManifest BbActivation...  : 1B41607650EBF11C6B39F41CB267DC64C121A9BCF44DBA5D28F55ACC86361BBA366554CD57B4C466055803E1EF81C870
BYTE-IDENTICAL (case-insensitive hex): True
device == BbProvisioningManifestKeyHash: False
```

**CONFIRMED: byte-identical.** The device (pymobiledevice3 lockdown value
`BasebandMasterKeyHash` in `analysis\device_lockdown.json`) reports exactly the
48-byte `BbActivationManifestKeyHash` from every BuildManifest identity.

**What it means.** This 48-byte value is an *identifier of the baseband
master/activation-manifest **public** key* — a key-hash lookup handle. Apple's TSS
signing service uses it to decide *which* key to sign the baseband activation
ticket with (it keys the keybag of baseband signing keys by these hashes; note the
parallel `BbProvisioningManifestKeyHash` for the provisioning-manifest key). It is

* **not a secret** (it is published in the IPSW BuildManifest and echoed by the
  device),
* **not invertible** (it identifies a key; recovering the key from it is the
  preimage problem),
* **not a digest of any file in this IPSW** — see test results below.

### Digest-decomposition tests (honest result: NO MATCH)

Target = the 48 bytes above. Candidates × algorithms
(`scripts\baseband_verify.py`, results in `_baseband_verify.json`):

* Candidates (13): raw bbfw bytes (79,235,709 B); bbfw `Info.plist` (1,144 B);
  bbfw `Options.plist` (0 B); raw BuildManifest bytes (1,053,217 B);
  BuildManifest `Manifest.BasebandFirmware` dict serialized as XML plist and as
  binary plist; `Misc-HashTableBody` (144 B); plus each of
  `ACDB-DownloadDigest`, `BBCFG-DownloadDigest`, `Misc-HashTableHeaderDefault`,
  `Misc-PartialDigest`, `SBL1-HashTableBody`, `RestoreSBL1-HashTableBody`.
* Algorithms: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, checked as whole digest,
  digest-prefix, digest-suffix, target-prefix, target-suffix vs. the 48 bytes →
  **65 single-digest tests, 0 matches**.
* Digest *pairs* summing to 48 bytes: SHA-1‖SHA-224 and SHA-224‖SHA-1 over every
  candidate (26 tests) → 0 matches. SHA-256‖SHA-256 (13 tests) → 0 matches.
* The raw 48 target bytes do **not** appear anywhere inside the bbfw
  (`target_found_in_bbfw: false`) or inside BuildManifest
  (`target_found_in_buildmanifest: false`).

**Conclusion:** as expected, no match. The value is a hash of a *public key* held
by Apple/baseband (the activation-manifest signing key), not of any artifact
present here. It cannot be derived from the IPSW.

## 4. Baseband activation request path — verified strings (mobileactivationd)

All of the following were grepped from the freshly extracted string table; offset =
file offset in `analysis\rootfs_extract\usr\libexec\mobileactivationd`.

**Request construction**
| String | Offset |
|---|---|
| `copy_baseband_request_info` / `_copy_baseband_request_info` | `0x3b4f35` / `0x4413dd` |
| `create_baseband_info` / `_create_baseband_info` | `0x3b523f` / `0x4418dc` |
| `BasebandRequestInfo` / `_kMABasebandRequestInfo` | `0x3be96d` / `0x4426ee` |
| `Failed to copy baseband request info.` | `0x3b4c2c` |
| `Failed to create BasebandRequestInfo dictionary.` | `0x3b4f86` |
| `BasebandInfo does not exist for non cellular devices.` | `0x3b4f50` |
| `Failed to copy baseband info.` | `0x3b9d28` |

**Signing with the reference key**
| String | Offset |
|---|---|
| `Failed to sign baseband data with ref key.` | `0x3b52cb` |
| `Failed to create ref key.` | `0x3b4b8f` |
| `Failed to sign activation data with ref key.` | `0x3b4c7c` |
| `Failed to sign data with ref key.` | `0x3b9ed3` |

**Delivery / ticket**
| String | Offset |
|---|---|
| `deliver_baseband_ticket` / `_deliver_baseband_ticket` | `0x3b4ded` / `0x441b10` (also a truncated `qiver_baseband_ticket` at `0x40b0b0` — cstring-pool overlap artifact) |
| `Failed to deliver baseband ticket.` | `0x3b8ebe` |
| `Failed to issue baseband ticket: %d.%d` | `0x3b4e7d` |
| `Failed to connect to CommCenter.` | `0x3b4e5c` |
| `CommCenter reported an error: %@` | `0x3b4f14` |
| `CommCenter` / `com.apple.CommCenter.CellularPlanProvisioning` | `0x3c2276` / `0x3b804a` |
| `updateBasebandTicket:baaCertData:baaIntermediateCert:options:withCompletionBlock:` | `0x3c12d0` (selector), `0x3c7481` (string), blocks at `0x3c133c`-region and `0x451e7b`+ |
| `Baseband ticket update requested by %@ (%@)` | `0x3c133c` |
| `UpdateBasebandTicketXPC` | `0x3c835b` |

**HTTP / options**
| String | Offset |
|---|---|
| `https://albert.apple.com/deviceservices/baseband` | `0x3bcb23` (siblings: `…/deviceActivation` `0x3bc9e9`, `…/drmHandshake` `0x3bca53`, `…/ucertVend` `0x3bcacf`, `…/certifySB` `0x3bcb54`, `…/session` `0x3bcbc1`) |
| `BasebandOverrideURL` / `_kMABasebandOverrideURL` | `0x3bdde4` / `0x4426d6` |
| `WaitForBasebandReady` / `_kMAOptionsWaitForBasebandReady` | `0x3bd7af` / `0x4442de` |
| `BasebandWaitCount` / `_kMAOptionsBasebandWaitCount` | `0x3bd69a` / `0x4440cf` |
| `BASEBAND_OOB_URL_FACTOR` / `_BASEBAND_OOB_URL` | `0x3bb176` / `0x43e136` |

**Traffic dumps / capability**
| String | Offset |
|---|---|
| `%@_baseband_request.txt` / `%@_baseband_response.txt` | `0x3c1422` / `0x3c143a` |
| `FirmwareVersion` | `0x40d2df` |
| `HasBaseband` | `0x3b61c2` |
| `has_baseband: %s` | `0x3c2dad` |
| `-[DeviceType has_baseband]` / `_has_baseband` ivar | `0x44b5e0` / `0x45be9c` |
| `Image4Manifest` `0x3bf11c`, `FWImage4Manifest` `0x3bf12b`, `Cryptex1Image4Manifest` `0x3bf13c`, `LiveImage4Manifest` `0x3bf1d0`, `RepairImage4Manifest` `0x3bf1e3` (+ `_kMAOptionsBAA…` counterparts `0x4437a4`-`0x4440cf`) |
| `copyPersonalizedFirmwareData` / `_copyPersonalizedFirmwareData` | `0x3bc017` / `0x441201` |
| `Failed to retrieve path for firmware data type %d.` | `0x3bc067` |

## 5. Digest fields in BuildManifest `Manifest.BasebandFirmware`

Located at `BuildIdentities[i].Manifest.BasebandFirmware` (**not** under `Info`;
`Info` only holds `{Path = "Firmware/Mav20-8.10.01.Release.bbfw"}`). 14 keys:

| Key | Type/size | Value (hex prefix) |
|---|---|---|
| `ACDB-DownloadDigest` | data, 48 B | `8631dbd38b03c23c1c645c9f535ef20ab9afb8d2d722a540…` |
| `BBCFG-DownloadDigest` | data, 48 B | `97ac3570cce81d58244aaa74bea0113e6c612d768d599058…` |
| `Misc-HashTableBody` | data, 144 B | `03c2f4e124b81de54a033c758946ed56385fb297f8f1c649…` |
| `Misc-HashTableHeaderDefault` | data, 168 B | `00000000060000000000000000000000f810000090000000…` |
| `Misc-PartialDigest` | data, 72 B | `a01100000020000075d109f48aaf8928a31d314afd0a67bd…` |
| `RestoreSBL1-HashTableBody` | data, 816 B | `330697dbea69e34ea001f4a8ec2c8c7a9fc2cd377ab15fca…` |
| `RestoreSBL1-HashTableHeaderDefault` | data, 168 B | `000000000600000000000000000000009813000030030000…` |
| `RestoreSBL1-PartialDigest` | data, 72 B | `4014000000a007009928b5b189d5a7380ae837c0d9afcec1…` |
| `RestoreSBL1-Version` | int32 | **−1441710999 = 0xAA113C69** (matches bbfw `RestoreSBLVersion`) |
| `SBL1-HashTableBody` | data, 816 B | `b7ab5161ef93095bce4c77b733037b58885c5fa6cc839373…` |
| `SBL1-HashTableHeaderDefault` | data, 168 B | `000000000600000000000000000000009813000030030000…` |
| `SBL1-PartialDigest` | data, 72 B | `4014000000c00700e8c2427e09b1e750b1a55e65dab3ca2b…` |
| `SBL1-Version` | int32 | **−1442759575 = 0xAA013C69** (matches bbfw `SBLVersion`) |

**What they are.** These are Qualcomm SEC (Secure Boot Chain) artifacts for the
baseband processor, mirrored into Apple's TSS request/response so the *AP side*
can validate what the baseband bootloader will load:

* `*-HashTableBody` / `*-HashTableHeaderDefault` / `*-PartialDigest` — the SEC hash
  table that SBL1 builds over the partition images (sbl1, restore-sbl1, "Misc")
  so each subsequent stage's measurements chain into the next. The baseband
  bootloader (SBL1 → SBL3/XBL → TrustZone `hyp`/`tz`) verifies these digests
  before executing/loading a partition; a mismatch aborts boot.
* `ACDB-DownloadDigest`, `BBCFG-DownloadDigest` — download digests for the
  calibration DB (acdb.mbn) and baseband config (bbcfg.mbn) partitions, verified
  when those partitions are downloaded by the modem.
* `RestoreSBLVersion` / `SBLVersion` gate **anti-rollback**: the bootloader
  refuses an SBL1 whose version is lower than the fused/committed minimum. The
  BuildManifest int32 values are byte-exact encodings of the bbfw `Info.plist`
  hex strings (verified above: 0xAA113C69, 0xAA013C69), so restore tooling can
  compare them without parsing hex.

## 6. Baseband activation flow (ASCII)

```
                 ┌──────────────────────────────────────────────────────────┐
                 │ device (mobileactivationd,  /usr/libexec/mobileactivationd)│
                 └──────────────────────────────────────────────────────────┘
   copy_baseband_request_info / create_baseband_info
        │   builds BasebandRequestInfo dict
        │   (HasBaseband, FirmwareVersion, BasebandSerialNumber, IMEI, ChipID…)
        ▼
   sign with REF KEY  ── "Failed to sign baseband data with ref key."
        │   (device-identity key attested to UIK/systemKey)
        ▼
   POST  https://albert.apple.com/deviceservices/baseband
        │   (override via BasebandOverrideURL; wait loop:
        │    WaitForBasebandReady / BasebandWaitCount;
        │    OOB via BASEBAND_OOB_URL_FACTOR; dumps %@_baseband_request.txt)
        │
        │   ┌───────────────────── Apple side ──────────────────────┐
        │   │ TSS looks up signing key by KEY HASH:                │
        │   │   BbActivationManifestKeyHash = 1b41…c870  ◄─┐       │
        │   │   BbProvisioningManifestKeyHash = 238c…f392  │ same   │
        │   │   (published in IPSW BuildManifest, echoed   │ value  │
        │   │    by device as BasebandMasterKeyHash) ◄─────┘       │
        │   │ signs baseband activation ticket (V2) with that key  │
        │   └──────────────────────────────────────────────────────┘
        ▼
   signed ticket returned  ("Account token missing activation ticket."
                            / "Input data is missing activation ticket.")
        ▼
   deliver_baseband_ticket  ── "Failed to deliver baseband ticket."
        │   XPC: UpdateBasebandTicketXPC
        │   entry: -[MobileActivationDaemon updateBasebandTicket:
        │           baaCertData:baaIntermediateCert:options:withCompletionBlock:]
        │   log:   "Baseband ticket update requested by %@ (%@)"
        ▼
   CommCenter (CellularPlanProvisioning XPC)
        │   "Failed to connect to CommCenter."
        │   "CommCenter reported an error: %@"
        │   "Failed to issue baseband ticket: %d.%d"
        ▼
   baseband CPU (Mav20, chip 0x000E50E1)
        │   stores ticket as BasebandActivationTicketVersion V2,
        │   sets AKeyStatus/SKeyStatus in BasebandKeyHashInformation
        ▼
   lockdown key BasebandStatus: BBInfoAvailable
```

## 7. Device-side observed state (`analysis\device_lockdown.json`)

| Key | Observed value | Notes |
|---|---|---|
| `BasebandChipID` | `938209` | = 0x000E50E1 = BuildManifest `BbChipID` ✓ |
| `BasebandCertId` | `<CERT_ID>` | also mirrored as `CertID` |
| `BasebandVersion` | `"8.10.01"` | = bbfw `…Baseband.Version` ✓ |
| `BasebandStatus` | `"BBInfoAvailable"` | baseband info readable |
| `BasebandActivationTicketVersion` | `"V2"` | ticket format in use |
| `BasebandKeyHashInformation` | `{AKeyStatus: 2, SKeyHash: 32×00, SKeyStatus: 0}` | SKey absent (all-zero), AKey status 2 |
| `BasebandMasterKeyHash` | `1B416076…E1EF81C870` (48 B, uppercase hex) | **≡ BbActivationManifestKeyHash** (§3) |
| `BasebandSerialNumber` | `$hex <CHIP_SERIAL>` | same as `ChipSerialNo` low bytes |
| `BasebandRegionSKU` | 64×00 | unset |
| `BasebandActivationTicketVersion` | `"V2"` | |
| `SIMStatus` | `"kCTSIMSupportSIMStatusNotInserted"` | no SIM |
| `SIMTrayStatus` | `"kCTSIMSupportSIMTrayInsertedNoSIM"` | tray in, no SIM |
| `TelephonyCapability` | `true` | cellular device |
| `kCTPostponementStatus` | `"kCTPostponementStatusReady"` | |
| `kCTPostponementInfoServiceProvisioningState` | `false` | |
| `CarrierBundleInfoArray` | `[]` | no carrier bundle |
| `FirmwareVersion` | `"mBoot-20457.42.5"` | AP boot firmware, not baseband |

Device identity context: `ProductType iPhone13,2`, `BuildVersion 24B156`,
`ProductVersion 27.2.1`, `HardwarePlatform t8101`, `ActivationState "Unactivated"`,
`BrickState true` (see activation-lock map §6).
