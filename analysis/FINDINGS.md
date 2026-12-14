# iOS 27.2.1 (24B156) IPSW — Activation Architecture & Modification Feasibility

**Target:** `iPhone13,2` / `iPhone13,3` (iPhone 12 / 12 Pro), A14 `t8101`, boards `d53gap` / `d53pap`
**Build:** iOS 27.2.1, build 24B156, RestoreVersion 24.2.156.0.0
**IPSW:** 11.5 GB

---

## 1. Inventory

### 1.1 Build identities (6)

| # | Variant | RestoreBehavior | DeviceClass |
|---|---------|-----------------|-------------|
| 0 | Customer Erase Install (IPSW) | Erase | d53gap |
| 1 | Customer Erase Install (IPSW) | Erase | d53pap |
| 2 | Customer Upgrade Install (IPSW) | Update | d53gap |
| 3 | Customer Upgrade Install (IPSW) | Update | d53pap |
| 4 | Research Customer Erase Install (IPSW) | — | d53gap |
| 5 | Research Customer Upgrade Install (IPSW) | — | d53gap |

95 components per identity. Notable manifest keys:

- `BbActivationManifestKeyHash` ×6 — baseband activation manifest (separately signed)
- `BbProvisioningManifestKeyHash` ×6
- `BbFDRSecurityKeyHash` ×6 — Factory Data Recovery security key
- `FDRSupport` = true ×6
- `RestoreAttestationMode` = 6 ×6
- `RequestManifestProperties` = `['Ap,Timestamp', 'Ap,VM']`

### 1.2 Image files

| File | Role | Format / state |
|------|------|----------------|
| `141-10105-224.dmg.aea` | OS rootfs | AEA1 profile 1, **decrypted locally** → 9,804,185,600 B APFS |
| `141-08646-234.dmg.aea` | Cryptex1 SystemOS | AEA1 profile 1, **decrypted locally** → `D:\ios27\SystemOS_141-08646-234.dmg` = 6,184,501,248 B exact (root-HMAC PASS, 179 s); volume `RaveB24B156.D53gD53pSystemCryptex` (sealed). Holds the **dyld shared cache** (`/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e` main + 79 sub-caches + `.symbols` 1.25 GB, 6.87 GB total) — the framework code (incl. `MobileActivation.framework` binary) lives only here; rootfs has no DSC file. Remainder: WebCore/Safari resource bundles (3,145 entries total) |
| `141-08824-252.dmg` | Cryptex1 AppCryptex | Raw APFS (`NXSB` @32), **plaintext**, 16 MB, volume `AppCryptex` (sealed), 1,308 entries: Safari / MobileSafariSettings / WebSearch / Assistant plugins — **no activation content** (verified by full walk) |
| `141-09491-250.dmg` | Update ramdisk | IM4P `rdsk` → raw APFS (`NXSB` @32) |
| `141-10399-248.dmg` | Restore ramdisk | IM4P `rdsk` → raw APFS (`NXSB` @32) |
| `…dmg.aea.mtree` | rootfs file inventory | `pbze` container of LZFSE blocks → 154 MB text |
| `…dmg.aea.root_hash` | SSV root hash | IM4P `isys` |
| `…dmg.aea.trustcache` | trust cache | IM4P `trst` |
| `kernelcache.release/research` | XNU kernel | decompressed ARM64 Mach-O, 66.8 MB |
| `iBoot` / `iBEC` / `LLB` / `iBSS` | boot chain | 2.18 MB each |

Decoded artifacts: `analysis\` (mtree, kernelcache, iBoot, authdata, sakskey JSON).
Scripts: `scripts\`.

---

## 2. AEA rootfs encryption — **SOLVED: decrypted locally**

> **REVISED 2026-12-11.** The conclusion of the original version of this
> section ("the rootfs cannot be read, modified, or re-encrypted offline")
> was **wrong**. The FCS `wrapped-key` is plain **HPKE (RFC 9180) base mode**
> targeted at a *public* key whose hash is carried in the container's own TLV —
> and the matching **private key ships inside the IPSW** as `Firmware/sakskey`.
> Nothing is ever sent to `wkms.sd.apple.com`. The rootfs is now decrypted and
> readable locally.

Fully decoded AEA header (`scripts/aea_header_walk.py`):

```
AEA1 | profile=1 | scrypt=0 | auth_data=2168 B (5 TLVs)
TLV    : com.apple.wkms.url        = https://wkms.sd.apple.com
TLV    : com.apple.wkms.auth-data  = 832 B base64 (contains 48 B inner blob)
TLV    : saksKey                   = {"metadata":{"applicationId":"wkms",
                                        "environment":"prod","auth-data":…}}
TLV    : com.apple.wkms.fcs-response = {"enc-request":"…", "wrapped-key":"…"}
TLV    : com.apple.wkms.fcs-key-url  = https://wkms-public.apple.com/fcs-keys/
                                        11tfUMoAYkPM6-FAiRbw2npBze75dlq4YHZFWK2fxC8=
payload : salt(32) | root_hmac(32) | enc_root_hdr(48) | first_cluster_hmac(32) | clusters
```

The FCS key URL returns **`application/x-pem-file`** — a *public* key, and its
hash equals the URL path: `SHA-256(uncompressed P-256 point) =
11tfUMoAYkPM6-FAiRbw2npBze75dlq4YHZFWK2fxC8=`. The private half is
`analysis\fcs_key.pem`, sourced from `Firmware/sakskey` in this IPSW
(priv = `bceaec3d5d7be80a…de1161c75b8966`).

**HPKE unwrap** (`scripts/hpke_unwrap.py`, validated against RFC 9180 A.3.1
test vectors in `scripts/hpke_selftest.py`):

- Suite `DHKEM(P-256, HKDF-SHA256)` + `HKDF-SHA256` + `AES-256-GCM`
  (`kem=0x0010 kdf=0x0001 aead=0x0002`), **base mode**, empty info, empty
  AAD, single-shot seq 0 — exactly `blacktop/ipsw` `DecryptFCS`.
- `secret = LabeledExtract(shared_secret, "secret", psk)` with **empty psk**
  in base mode (ksc binds only via the `key`/`base_nonce` expands).

**Decryption** (`scripts/aea_decrypt.py`) — key schedule and per-object MACs:

| key | derivation |
|-----|-----------|
| `amk`  | `HKDF(salt, symkey, "AEA_AMK"+profile_le)` → 32 |
| `rhek` | `HKDF("", amk, "AEA_RHEK")` → 80 = hmac‖ctr-key‖ctr-iv |
| `ck`   | `HKDF("", amk, "AEA_CK"+cluster_idx_le)` → 32 |
| `chek` | `HKDF("", ck, "AEA_CHEK")` → 80 |
| `sk`   | `HKDF("", ck, "AEA_SK"+segment_idx_le)` → 80 |

`HMAC_AD(key,data,ad) = HMAC-SHA256(key, ad ‖ data ‖ u64le(len(ad)))`
(ad = `first_cluster_hmac‖auth` for the root header, `next_hmac‖seg_hmacs`
for cluster headers, `""` for segments); segments are AES-256-CTR then LZFSE
when `comp='e'`, with per-segment SHA-256 checksums.

**Verified result:** root-header HMAC ✓, all 41 cluster-header HMACs ✓, all
10,496 segment HMACs ✓ and SHA-256s ✓; **9,804,185,600 bytes** written,
byte-exact; APFS `NXSB` superblock at 0x20; container opens in
`dissect.apfs` as volume `RaveB24B156.D53gD53pOS` (SYSTEM role).
Second container `141-08646-234.dmg.aea` (Cryptex1 SystemOS) unwraps the
same way.

→ **The rootfs is fully readable offline.** Re-encryption is *not* possible
(TSS will not sign modified `Ap,SystemVolumeCanonicalMetadata` digests), but
reading it is — which is what §3/§7 needed.

---

## 3. Activation architecture

### 3.1 Boot / restore chain (verified from iBoot strings + BuildManifest)

```
BootROM (A14, immutable)
  └─ LLB → iBSS → iBEC → iBoot
       │  iBoot strings:
       │    "verify boot manifest hash"
       │    /boot/apticket.der
       │    boot-manifest-hash, trusted-boot-policy-measurement
       │    root-matching, root-snapshot-name, allow-root-hash-mismatch
       │    Apple Secure Boot Root CA - G61 / G21
       │    certificate-production-status, certificate-security-mode
       │    boot-nonce, boot-nonce-hash-method, sha2-384
       │    gid-aes-key, uid-aes-key
       │    development-cert / production-cert, force-research-policy
       │    LocalPolicy.cryptex1.img4, StaticTrustCache, ExclaveOSTrustCache
       └─ XNU kernel (kernelcache)
            AMFI ×259, TrustCache ×12, trustcache ×5, img4 ×39,
            Apple Root ×6, SSV ×5, sealed ×26, FairPlay ×129,
            get-task-allow ×5, com.apple.mobileactivationd in service list
```

Every IMG4 component is personalized against an **APTicket issued by Apple's TSS server**,
bound to ECID + boot nonce. The TSS request is shaped by `RestoreRequestRules` in the
BuildManifest, which set the ticket's security flags:

```
Conditions: ApCurrentProductionMode / ApRawProductionMode / ApRawSecurityMode
            ApDemotionPolicyOverride="Demote" / ApInRomDFU / ApRequiresImage4
Actions   : EPRO / ESEC / DSEC / DPRO
```

These rules appear on all 95 components (OS, KernelCache, iBoot, iBSS, iBEC, SEP,
RestoreRamDisk, RestoreTrustCache, SystemVolume, …). TSS will only sign digests that match
the BuildManifest Apple published.

### 3.2 Activation runtime (from rootfs mtree inventory)

| Path | Role |
|------|------|
| `/Applications/Setup.app` | Hello-screen UI — binary `Setup`, `Info.plist`, `_CodeSignature`, 96 entries / 98 paths. Activation-flow panes: `AppleID.ca`, `iCloudBackup.ca`, `Location.ca`, `Lock.ca`, `PrivacyPane.ca`, `Update.ca`, `Globe*.ca` (region select), `LTR/RTL-*.ca` (appearance), `LaunchScreen.storyboardc`. Strings: `AppleIDAuth.strings`, `RestoreFromBackup.strings`, `Migration.strings`, `SoftwareUpdate.strings`, `MandatorySoftwareUpdate.strings`, `AssistantOptIn.strings`, `SafetyAndHandling.strings`, `RetailDiagnostics.strings` |
| `/usr/libexec/mobileactivationd` | activation daemon (+ `com.apple.mobileactivationd.plist`) |
| `/usr/libexec/lockdownd` | lockdown service (device queries, pairing) |
| `/usr/libexec/fairplaydeviceidentityd` | FairPlay device identity |
| `/usr/libexec/fdrhelper` | Factory Data Recovery |
| `/usr/libexec/corerepaird`, `mobilerepaird` | repair/serialization |
| `/usr/libexec/otpaird`, `securepairingd`, `remotepairingdeviced` | pairing |
| `/System/Library/PrivateFrameworks/MobileActivation.framework` | activation client API |
| `/System/Library/DataClassMigrators/MobileActivationMigrator.migrator` | migration |
| `/System/Library/PrivateFrameworks/AuthKit.framework` | Apple ID auth |
| `/System/Library/PrivateFrameworks/CoreIDV.framework` | identity verification |
| `/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter` | baseband / cellular |
| `/System/Library/Library/FeatureFlags/Domain` | MobileActivation feature flags |
| `FDRSealingMap.plist`, `libFDR.dylib`, `libFDRDecode.dylib` | FDR sealing |
| `MobileKeyBag.plist`, `MobileKeyBag.framework` | keybag |

**Flow:**
1. Boot → iBoot verifies IMG4/APTicket, boot-manifest-hash, root_hash, trustcaches.
2. Restore → restore ramdisk runs `restored` / `asr`, writes rootfs, seals APFS against
   `root_hash` (SSV). (No activation strings in the ramdisk — activation is post-restore.)
3. First boot → `Setup.app` → `mobileactivationd` → sends device identity
   (ECID, IMEI, serial, nonce) to Apple (`albert.apple.com` / setup service) →
   Apple returns a **signed activation record** → stored via lockdown/NVStorage.
4. Baseband activation separately via `BbActivationManifest` (hash pinned in BuildManifest).

---

## 4. Feasibility verdict

### Can the IPSW be modified to skip activation or localize server verification?

**No.** Five independent barriers, any one of which is sufficient:

1. **TSS signature chain.** *(Barrier #1 of the original report — "AEA encryption
   with no local key" — has been **removed**: the rootfs now decrypts locally,
   see §2. Reading is possible; signing is not.)* Every component is
   IMG4-personalized. TSS issues an APTicket bound to ECID + nonce, validating
   digests against Apple's BuildManifest. Modify any byte → digest mismatch →
   TSS refuses to sign → iBoot rejects the image.

2. **SSV root hash + trustcache.** Rootfs is a sealed APFS volume verified against
   `root_hash` (IM4P `isys`) and `trustcache` (IM4P `trst`) — both themselves IMG4-signed.
   Kernel AMFI validates every binary against the trustcache / CDHash. iBoot's
   `allow-root-hash-mismatch` exists only for research/development policy.

3. **Re-encryption cannot produce a bootable image.** The AEA container can now be
   rebuilt (the key schedule is symmetric and local), but the resulting rootfs would
   hash differently, so `Ap,SystemVolumeCanonicalMetadata` / `SystemVolume` digests in
   BuildManifest no longer match and TSS will not issue a ticket for it.

4. **No known public bootrom exploit for A14 (`t8101`).** checkm8 covers A11 and below.
   Without a bootrom exploit you cannot boot unsigned or modified images at all, so the
   modification never gets a chance to run.

5. **Activation verification is inherently server-side.** `mobileactivationd` sends device
   identity to Apple; Apple returns a record signed with Apple's CA private key. "Moving it
   local" means forging that signature — which requires the CA private key. Baseband
   activation (`BbActivationManifestKeyHash`) is a second, independent server-side check on
   the baseband CPU.

### What *is* possible

- **Normal restore + activation** of an unmodified IPSW — succeeds if the device is
  eligible (not iCloud-activation-locked, valid SIM/contract).
- **Full offline reading of the OS** — §2's decrypted rootfs exposes `Setup.app`,
  `mobileactivationd`, `MobileActivation.framework`, and the exact verification code
  paths (see §7).
- **Post-boot bypass on a jailbroken device**: tools that skip `Setup.app` /
  `mobileactivationd` work by patching the *running* system after boot, which requires a
  jailbreak (kernel patch) — not an IPSW modification. On A14 there is no bootrom
  jailbreak, so only per-version kernel-exploit jailbreaks apply, and they are patched
  each release.
- **The "Research" identities (4/5)** in this IPSW are Apple-internal images using a
  different signing policy (`force-research-policy`, `development-cert`). They still require
  Apple's TSS to issue a ticket for your ECID — TSS does not issue research tickets to the
  public.

### Bottom line

The IPSW is a *read-only, Apple-signed* artifact whose **contents can now be read
locally** (§2). Activation cannot be skipped or localized by modifying it: you can
decrypt it, but you cannot get it re-signed, cannot boot an altered image on A14, and
the activation record itself is signed by Apple's CA. Any working bypass operates at
runtime on an already-booted, jailbroken system — a different mechanism entirely, and
not available on this device/OS combination via the IPSW.

---

## 5. Certificate inventory

18 unique certificates extracted to `analysis\certs\` (DER + `INDEX.txt`, with the
exact byte offset of every embedded copy — `scripts\extract_certs.py`,
chains via `scripts\cert_chains.py`). All are **self-signed trust anchors** embedded
in boot components / kernelcaches / ramdisks; no leaf or intermediate CA private
keys exist anywhere in the IPSW.

| CN | Valid | Embedded in |
|----|-------|-------------|
| Apple Secure Boot Root CA - G2 | 2014-12-19..2034-12-14 | iBoot/iBEC/iBSS/LLB, kernelcaches |
| Apple Secure Boot Root CA - G3 | 2016-08-16..2036-08-11 | kernelcaches |
| Apple Secure Boot Root CA - G6 | 2019-08-21..2044-08-21 | iBoot/iBEC/iBSS/LLB, kernelcaches |
| Apple DDI Secure Boot Root CA - G1 | 2020-11-18..2045-11-15 | kernelcaches |
| Apple Wireless Secure Boot Root CA - G1 | 2020-11-18..2045-11-15 | kernelcaches |
| Apple X86 Secure Boot Root CA - G1 | 2017-03-22..2017-03-23 | iBoot/iBEC/iBSS/LLB, kernelcaches |
| Apple Extra Content Global Root CA - G1 | 2021-11-17..2046-11-14 | kernelcaches |
| Apple Root CA | 2006-04-25..2035-02-09 | kernelcaches |
| Basic Attestation User Root CA | 2017-04-19..2032-03-22 | iBoot/iBEC/iBSS/LLB, kernelcaches |
| TEST UCRT ATTESTATION ROOT CA | 2017-03-17..2032-03-17 | kernelcaches |
| AVP Secure Boot Root CA - G1 | 2023-01-19..2048-01-16 | kernelcaches |
| Process Escape Detection Root CA - G1 | 2023-02-16..2048-02-20 | kernelcaches |
| Local rsa4K Root Certificate Authority | 2019-09-19..2029-09-16 | kernelcaches |
| img4 test secp256r1 Root CA | 2015-08-27..2025-08-24 | kernelcaches |
| img4 test secp384r1 Root CA | 2015-08-27..2025-08-24 | kernelcaches |
| Fake Apple DDI Secure Boot Root CA - G1 | 2021-11-17..2022-03-17 *(expired)* | kernelcaches (research) |
| Fake Apple Extra Content Global Root CA - G1 | 2021-11-17..2022-03-17 *(expired)* | kernelcaches (research) |
| DP2700A0.ACI ← issuer Magnetite CA | 2013-05-15..2016-05-14 *(expired)* | restore/update ramdisk |

Notes:
- The two **"Fake Apple"** CAs and the **img4 test** CAs are development/research
  anchors — they are what `force-research-policy` / `development-cert` boot policy
  would chain to, and they are expired or non-production, so they cannot validate a
  customer build.
- `DP2700A0.ACI` (issuer *Magnetite CA*) is an old Apple internal device-cert chain
  found only in the restore ramdisks.
- The **activation record** signature chain (Apple CA → ALBERT leaf) is *not* among
  these; it is validated against the trust store in the rootfs keychain, not against
  boot-component anchors.

**Rootfs-derived anchors** (extracted by `scripts\cert_dump.py` →
`analysis\extracted_certs\`): **26 PEM certificates inside `mobileactivationd`**
(the activation-record trust store — production chain `Apple iPhone Certification
Authority` → `Apple iPhone Activation`/`Device CA`, UCRT/SEP/FDR/BAA/Accessory
roots, plus `[TEST]`/`Raptor`/`VMHost` development anchors — full table in §7.2)
and **1 in `lockdownd`** (`Test Automation Lockdown Root CA`). The `/System/Library/
Lockdown/*.pem` pairing CAs (`iPhoneCA`, `iPhoneDeviceCA`, `iPhoneSoftwareUpdate`,
`iPhoneDebug`, `SBOOT_S5L8900`) are extracted as files in
`analysis\rootfs_extract\System\Library\Lockdown\`. Again: **no private keys** for
any of these exist in the IPSW.

## 6. Network endpoints (verified strings)

| Endpoint | Found in | Role |
|----------|----------|------|
| `https://gs.apple.com:443` | `AMAuthInstallSetSigningServerURLPtr` (BuildManifest tooling), restore plist | **TSS** — signs/personalizes every IMG4 component |
| `http://ocsp.apple.com/ocsp03-codesix` | kernelcache | OCSP for code-signing certs |
| `appleconnect.apple.com` | kernelcache / ramdisk | AppleConnect auth |
| `gs.apple.com` | update ramdisk (`restored`) | TSS during restore |
| `panic.apple.com` | kernelcache | kernel panic reporting |
| `developer.apple.com` | kernelcache | dev portal |
| `https://wkms.sd.apple.com` | AEA TLV (`com.apple.wkms.url`) | WKMS signing service (not needed locally — §2) |
| `https://wkms-public.apple.com/fcs-keys/<hash>` | AEA TLV | publishes the **public** FCS key only |
| `https://albert.apple.com/deviceservices/deviceActivation` | `mobileactivationd` | **main activation** — POSTs `ActivationInfoXML`, returns signed record |
| `https://albert.apple.com/deviceservices/session` | `mobileactivationd` | activation session / session signature |
| `https://albert.apple.com/deviceservices/certifySB` | `mobileactivationd` | SpringBoard certification after activation |
| `https://albert.apple.com/deviceservices/baseband` | `mobileactivationd` | baseband activation leg |
| `https://albert.apple.com/deviceservices/drmHandshake` | `mobileactivationd` | FairPlay DRM handshake |
| `https://albert.apple.com/deviceservices/ucertVend` | `mobileactivationd` | UCRT vending |
| `https://tbsc.apple.com/ingest/register`, `/oob/vend`, `/ucrt/vend2` | `mobileactivationd` | DCRT/SDCRT out-of-band cert rotation (XPC activities, 86400 s) |
| `https://humb.apple.com/humbug/baa`, `/vmbaa` | `mobileactivationd` | Basic Attestation (BAA/VM BAA) |
| `https://static.ips.apple.com/absinthe-cert/certificate.cer` | `mobileactivationd` | Absinthe (FairPlay) certificate |
| `https://init.itunes.apple.com/bag.xml?ix=5` | `mobileactivationd` | iTunes storebag — runtime config incl. Splunk base URL |
| `http://raptor-dr.apple.com:8080/raptor/processor` | `mobileactivationd` | Raptor DRM diagnostics |

TSS client request/response mapping: `scripts\tss_*.py` (request = BuildManifest
component list + `Ap,Timestamp`/`Ap,VM` nonce properties, per
`RequestManifestProperties`).

## 7. Activation implementation in the rootfs (extracted & analyzed)

Extraction: `scripts\apfs_walk.py --extract` → `analysis\rootfs_extract\`
(**1,403 files / 1,811 paths**, every file size-verified against APFS —
`scripts\verify_extract.py`: `ok=1403 mismatch=0 missing=0`). Key artifacts:

| Binary / file | Size | Role |
|---|---|---|
| `/usr/libexec/mobileactivationd` | 4,676,944 B (arm64e Mach-O) | the activation daemon — contains all verification logic (statically links `libCoreTrust.a` + `root_certificates.m`) |
| `/Applications/Setup.app/Setup` | 4,298,336 B | `com.apple.purplebuddy` — setup UI, drives activation |
| `/usr/libexec/lockdownd` | 968,928 B | lockdown service (`GetActivationState` etc. over usbmux) |
| `System/Library/LaunchDaemons/com.apple.mobileactivationd.plist` | — | MachServices `com.apple.mobileactivationd` + `.lockdown`; XPC activities `*.DCRT.OOB` / `*.SDCRT.OOB` (86400 s, bidirectional), splunk logging |
| `System/Library/Lockdown/*.pem` | — | `iPhoneCA.pem`, `iPhoneDeviceCA.pem`, `iPhoneSoftwareUpdate.pem`, `iPhoneDebug.pem` — pairing/lockdown trust |
| `MobileActivation.framework` | Info.plist only | dyld-shared-cache stub — framework binary lives only in the SystemOS cryptex DSC (§1.2); client API used by Setup.app |

### 7.1 End-to-end sequence (all strings verified in the binaries)

1. **UI** — `Setup.app`: `BuddyEnrollmentCoordinator`,
   `-[BuddyEnrollmentCoordinator ensureActivationWithCompletionHandler:]`,
   `BuddyActivationEngine`, `BuddyNonInteractiveDeviceActivator`,
   `BuddyActivationRecord`, fields `activationURL` / `overrideActivationURL`
   (runtime override — entitlement/profile gated, not an IPSW switch).
2. **XPC into the daemon** — `CreateActivationInfoLegacyXPC` /
   `CreateActivationInfoXPCV2` → `createActivationInfoWithCompletionBlock:`
   builds **`ActivationInfoXML`** — payload fields found verbatim in the binary:
   `SerialNumber`, `UniqueDeviceID`, `UniqueChipID` (ECID), `ChipID`, `BoardId`,
   `ProductType`, `ProductVersion`, `BuildVersion`, `DeviceClass`, `ModelNumber`,
   `RegulatoryModelNumber`, `RegionInfo`, `InternationalMobileEquipmentIdentity`
   (+2), `MobileEquipmentIdentifier`, `BluetoothAddress`, `PhoneNumber`(+2),
   `certificate-production-status`, `certificate-security-mode`,
   `trusted-boot-policy-measurement`, `nonce`
   (validators: "Invalid Serial/UDID." / "Invalid IMEI/MEID." / "Invalid nonce.").
   `HandleActivationInfoXPCV2` /
   `handleActivationInfoWithSession:activationSignature:completionBlock:`
   performs the exchange. Nonces: `setActivationNonce:` / `setRecertNonce:`
   (server-issued, "Invalid activation nonce." / "Nonce is too big (> 32 bytes).").
   Also `issueClientCertificateWithReferenceKey:options:completion:` and
   `copyAttestationDictionaryWithCompletionBlock:options:completion:`.
3. **Outbound HTTPS** (URLs verbatim from the binary) — `albert.apple.com`
   `/deviceservices/{deviceActivation,session,certifySB,baseband,drmHandshake,ucertVend}`
   (full endpoint table in §6). Headers: `X-Apple-Sig-Key`,
   **`X-Apple-Signature`**, `X-Apple-AL-ID` (activation-lock ID),
   `X-Apple-Retry-After`, `X-Apple-Invalid-Reason`; content types
   `application/xml` / `application/json` / `application/x-www-form-urlencoded`.
4. **Response** = activation record (plist) with keys found in the daemon:
   `DeviceCertificate`, `FairPlayCertChain`, `FairPlaySignature`,
   `AccountTokenCertificate`, `AccountTokenSignature`, `UniqueDeviceCertificate`,
   `IdentitySignature`, `ValidationData`, `ActivationTicketSignature`,
   `RKSignature`, `CertificateInfoXML`, `AttestationData`/`AttestationPublicKey`,
   `SessionSignatureKey`/`SessionSignaturePublicKey`, `RemotePolicyNonceHash`.
5. **Verification** (device-side, `mobileactivationd`):
   - `load_and_validate_activation_record` → `verify_activation_record` →
     `verify_activation_record_certificates`;
   - `-[MobileActivationDaemon validateActivationDataSignature:activationSignature:withError:]`
     → CMS/PKCS#7: `_CMSParseSignedData`, `_CMSParseSignerInfos`,
     `_validateSignerInfo`, `_validateSignerInfoAndChain`,
     `_CMSVerifySignedDataWithLeaf`;
   - chain: `X509ChainBuildPath`, `X509ChainCheckPath(WithOptions)`,
     `X509ChainGetAppleRootUsingKeyIdentifier`;
   - policy: `SecPolicyCreateiPhoneActivation` + `SecTrustEvaluate` /
     `SecTrustSetAnchorCertificates` (`_evaluateAppleSSLTrust` for TLS),
     `X509PolicyUcrt` / `X509PolicySEK` / `X509PolicySavage`…,
     `CTVerifyHostname`, `CTVerifyAppleMarkerExtension`;
   - algorithms: `_validateSignatureEC` (ECDSA-SHA256), `_validateSignatureRSA`
     (PKCS#1 v1.5), `_validateSignaturePQCComposite` (post-quantum composite);
   - **device binding**: `_certificatePublicKeyMatchesSystemPublicKey`
     ("Certificate public key does not match RK public key." /
     "…does not match systemKey public key."), `lockcrypto_verify_device_cert`,
     `_validate_ucrt_with_uik_pub_key_data`,
     "Activation record does not contain device certificate.";
   - **two validation modes**: "Failed to validate activation record with
     *production* certificates." vs "…with *factory* certificates." — production
     anchors vs Apple-manufacturing anchors, selected by XPC options
     `UseFactoryCertificates` / `UseQACertificates` / `SkipCertificateValidation`
     / `EnforceValidActivationRecord` / `IgnoreNetworkCertificateErrors`.
6. **Storage** — `/private/var/mobile/Library/mad/activation_records` +
   `activation_record.plist`, `data_ark.plist`; keychain group
   `lockdown-identities`; `/private/var/hardware/{MobileActivation,fcrt.pem,
   dcrt/dcrt.der,sdcrt/sdcrt.der}`; then `lockdownDidReceiveActivationRecord:`
   hands it to lockdownd for `GetActivationState` queries.

### 7.2 Trust anchors embedded in `mobileactivationd` (26 PEM certs → `analysis\extracted_certs\`)

Production chain: **Apple iPhone Certification Authority** → **Apple iPhone
Activation** / **Apple iPhone Device CA** (legacy, expired 2014/2022 — kept for
old records), **UCRT Repair Signing Root CA - G1**, **FDR-CA1-ROOT-CM**,
**SEP Root CA**, **SEP Root CA (Local)**, **ucrt Vending Service**,
**FDRDC-UCRT-SUBCA**, **Basic Attestation {System, SEP App, SEP App Dev, VM,
User} Root CA**, **Apple Accessory Root CA - 00000001**, **BAA SEP/VM roots**.
Test/development anchors also present: `[TEST] Apple iPhone {Activation,
Device CA, Certification Authority}`, `TEST UCRT ATTESTATION ROOT CA` ×2,
`TEST SEP ROOT CA`, `Test Root CA (O=MobileActivation)`, `img4 test secp384r1`,
`Raptor`/`Raptor Device`, `ROOT VMHost DEV` — consumed via
`X509PolicySetFlagsForTestAnchor` (policy-flagged, disabled on production
builds) and gated by `UseQACertificates`/`UseFactoryCertificates`.

**No private key accompanies any of these** — only Apple can produce a record
that chains to them (§4 barrier #5).

### 7.3 Entitlements & XPC surface (parsed by `scripts\entitlements.py`)

`mobileactivationd` entitlements: `com.apple.private.system-keychain`,
`keychain-access-groups: lockdown-identities, com.apple.mfiaccessory`,
`com.apple.security.attestation.access`, `com.apple.keystore.{sik,absinthe,
device.uuid}`, `fairplay-client` / `abs-client` IDs, `seatbelt-profiles:
mobileactivationd`, system group `systemgroup.com.apple.mobileactivationd`,
MobileGestalt protected keys (IMEI, MEID, serial, UDID, ECID…),
`com.apple.mobileactivationd.spi`. Notably **no** entitlement granting
`IgnoreNetworkCertificateErrors`/`SkipCertificateValidation` on the daemon
itself — those options are checked against the *calling* client.
`lockdownd`: `com.apple.private.security.storage.Lockdown`,
`com.apple.private.iamlockdown`, `lockdown-identities`, `fairplay-client`.
`Setup.app` (partial): `com.apple.private.MobileActivation` (SPI incl.
`GetActivationState`), `com.apple.mobileactivationd.spi`,
`com.apple.mobileactivationd.device-identifiers`.

XPC service namespace (mach-lookup names in the binary): `…mobileactivationd`,
`.lockdown`, `.xpc.create`, `.xpc.session`, `.device-identifiers`, `.fairplay`,
`.dcrt`, `.uik.v2`, `.eda`, `.collection`, `.temporalactivation`, `.bridge`,
`.startup`, `.notifications`, `.log`, `.splunk*`, `.rtcreset`,
`.deviceidentity-allowlist-exempt`, and — notably —
**`.network-security-disabled`** (invalid-cert mode is a separate lookup name).
The HTTP client class carries `-[MANetworkServiceClientVersion setAllowInvalidCert:]`
(`_allowInvalidCert` ivar) wired to the `IgnoreNetworkCertificateErrors` option
and `_kMAEntitlementIgnoreNetworkCertificateErrors`.

### 7.4 Complete XPC command registry

Source: `MobileActivationMigrator.migrator` (rootfs) — the only binary that
lists every request name alongside the option keys (`analysis\
migrator_strings.txt`, 2,151 strings). The daemon implements all of these.

**Activation core**

| Request | Purpose |
|---|---|
| `CreateActivationInfoRequest` | build `ActivationInfoXML` (device identity, §7.1) |
| `HandleActivationInfoRequest` | submit signed record → albert `deviceActivation` |
| `HandleActivationInfoWithSessionRequest` | same, with session (`…/session`) |
| `CreateTunnel1ActivationInfoRequest` | tunnel-1 activation variant |
| `CreateTunnel1SessionInfoRequest` | tunnel-1 session info |
| `GetActivationStateRequest` | state: `Unactivated` / `Activated` / `FactoryActivated` / `Unavailable` |
| `DeactivateRequest` | deactivation (`RebootAfterDeactivation` option) |
| `DeviceCertRequest` | device certificate issue/renewal |
| `signActRequest` / `kMASignedActRequest` | signed activation blob |
| `HandshakeRequestMessage` | FairPlay/DRM handshake leg |

**Cert lifecycle (DCRT/UCRT/OIC — the tbsc.apple.com rotation set)**

`CopyUCRTRequest`, `CopyDCRTRequest`, `StoreDCRTRequest`, `DeleteDCRTRequest`,
`StoreOICRequest`, `DeleteOICRequest`, `GetUCRTVersionInfoRequest`,
`GetUCRTDEPEnrollmentStateRequest`, `UCRTRequestInfo` / `UCRTRequestInfoXML`,
`RequestedCertificateProperties` / `…PropertyValues`, `IgnoreExistingUCRT`,
`IgnoreExistingDCRT`, `ForceExistingUCRTRefresh`, `CanonicalizeDcrtOIDs`,
`ValidateCriticalDcrtOIDs`.

**Attestation / BAA**

`CreateBAAInfoRequest`, `CreateVMHostKeyAttestationRequest`,
`CopyVMHostCertificateRequest`, `kMAOptionsBAARequestVersion`,
`kMAOptionsBAASkipNetworkRequest` (`SkipNetworkRequest`).

**Activation Lock / DEP**

`GetActivationLockStateRequest`, `kMAActivationLockIntended`,
`kMAActivationLocked` / `kMAActivationUnlocked`, `kMAActivationLockState`,
`kMAActivationLockToken{,AppleID,DSID,PET,AltDSID}` (`ActivationLockUsername`,
`ActivationLockPET`), `GetUCRTDEPEnrollmentStateRequest`, `DEPEnrolled`,
`PromptForCredentials`.

**Diagnostics / misc**

`CopySplunkDeviceIdentifiersRequest`, `CopySplunkDailyStatsRequest`,
`CopySplunkLogsRequest`, `WriteLogBridgeOSRequest`,
`kMAActivationInfo{Complete,Errors}Key`, `kMAActivationRandomnessKey`,
`kMAActivationTicketKey` / `…Record` / `…Signature`,
`kMAActivationOverrideURL` (**server-URL override**),
`kMAIsInPalletUpdateModeOverride`, `sdcrtAttestation`, `ValidateOIK`,
`WaitForBasebandReady`, `UseCellularBootstrapProxy` / `UseCellularOTAProxy`,
`SOCKSProxy{Host,Port}`, `SystemMountPath`, `ActivationLockIntended`.

**Client API surface (framework, from DSC image list + symbols)**

`MAEGetActivationStateWithError`, `MAECopyActivationRecordWithError`,
`deactivateDeviceWithCompletionBlock:`, `getActivationStateWithCompletionBlock:`,
`updateRecertInfo:errors:`, `synchronousRemoteObjectProxyWithErrorHandler:`
(XPC transport), protocol `MobileActivationProtocol`, helper class
`GestaltHlpr` (`addAGestaltKey:toDictionary:required:errors:`).
Error domains: `com.apple.MobileActivation.ErrorDomain`,
`com.apple.MobileActivation.ServerErrorDomain`, keys
`_MobileActivation{FunctionName,SourceFileLine}ErrorKey`.

**Client binaries**: `Setup.app/Setup` (calls the framework — holds none of the
XPC names itself), `MobileActivationMigrator` (full registry, above),
`mobileactivationd` (implements them; also holds `CreateActivationInfoXPCV2` /
`HandleActivationInfoXPCV2` message names from §7.1).

### 7.5 What this confirms

- Verification code runs **on-device**, but the decisive key material (Apple CA
  private keys, device unique keys baked in manufacturing) is not in the IPSW —
  so "move server-side verification local" still reduces to forging a signature
  you cannot produce (§4 barrier #5, now evidenced at function level).
- The bypass-shaped knobs that exist (`SkipCertificateValidation`,
  `UseFactoryCertificates`, `UseQACertificates`, `overrideActivationURL`,
  `EnforceValidActivationRecordOverride`) are runtime XPC options/entitlements —
  reachable only after boot on a system you already control (jailbreak), never
  by editing the IPSW.
- Kernel/iBoot carry `fm-activation-locked` (Find My Activation Lock) strings —
  activation state is also checked by SpringBoard/iBoot-side policy, not only by
  the daemon.


## 8. PoC assessment (all `poc\` submissions vs. our 27.2.1/24B156 build)

Labels: **Confirmed** = instruction-level evidence in our binaries, or runtime
evidence on our device. **Strong-indicator** = authoritative patch/fix data plus
component presence, but no full gate trace. **Hypothesis** = plausible, not
traced. **not-a-bug** = checked and benign on this build. All addresses are
file/vm addresses in the binaries named; runtime evidence was produced on the
paired iPhone13,2 (UDID <DEVICE_UDID>, 27.2.1/24B156, Unactivated,
BrickState=true) and is read-only.

### 8.1 hotd0g (bookmark resolution without `allowFileBookmarksAccess`) — **Confirmed vulnerable on 27.2.1**

- `resolveBookmarkData` IMP @0x243e25010 contains **zero** `bl` to the
  accessSpecifier getter (0x248042e80) or `allowFileBookmarksAccess`
  (0x2480432a0). Its gated sibling `resolveFilePath` @0x243e249b4 does call
  them (gate @0x243e24a00/0x243e24a0c; deny `mov w2,#0x3f3` = 1011).
- Five gate callers exist in the binary; `resolveBookmarkData` is not among them.
- Reachability: `com.apple.siri.VoiceShortcuts.xpc` is a live MachService in
  `siriactionsd` launchd plist (UserName=mobile, **no SandboxProfile**), and
  `PhotosFileProvider.appex` carries `/Containers/` read/write entitlements —
  the chain (bookmark resolution → container paths) has both endpoints on this build.

### 8.2 worse_query (WQGuard container-manager symlink) — **Strong-indicator vulnerable on 27.2.1**

- Authoritative fix matrix: affected 27.0–27.2.1, first fixed in **27.3 beta 2+**
  → our build is inside the exposed window.
- All components present: `containermanagerd`, MCM symlink APIs, and the
  `container_copy_sandbox_token` trampoline in DSC sub-cache `.28`
  (vm 0x200400000 region). Exact gate trace not completed → not upgraded to
  Confirmed.

### 8.3 PoC #02 (sensitive services pre-activation) — **Confirmed (static + runtime)**

- **Static (our `lockdownd`, instruction-level):** `spawn_and_handle_checkin`
  @0x10001fd04 gates every spawn through `AllowUnactivatedService`; exactly
  **18 of 41** services in the embedded plists have it
  (`analysis\lockdownd_plist1.xml`): PurpleReverseProxy.Conn/.Ctrl, com.apple.afc,
  carkit.service, crashreportcopymobile, crashreportmover,
  internal.devicecompute.CoreDeviceProxy, iosdiagnostics.relay,
  mobile.diagnostics_relay, mobile.heartbeat, mobile.insecure_notification_proxy,
  mobile.mobile_image_mounter, mobile.notification_proxy, mobileactivationd,
  os_trace_relay, pcapd, preboardservice_v2, syslog_relay. Brick-state deny:
  "Service '%@' is currently prohibited from running (device is not activ…".
  Handler state∈{1,2} additionally bypasses session checks for
  `com.apple.mobile.insecure_notification_proxy` and `com.apple.preboardservice_v2`
  (@0x100020750..0x100020828).
- **Runtime (`analysis\poc02_runtime.json`):** on the paired Unactivated device,
  **STARTED**: com.apple.pcapd, com.apple.syslog_relay, com.apple.os_trace_relay,
  com.apple.mobile.notification_proxy, com.apple.afc. **DENIED**
  (InvalidServiceError): com.apple.mobile.installation_proxy,
  com.apple.webinspector, com.apple.afc2 — exactly the PoC's table.
- **Impact demo (`analysis\poc02_syslog_sample.txt`,
  `analysis\poc02_syslog.json`):** 3 s on `com.apple.syslog_relay` returned
  **22,493 bytes / 172 messages** of live system log (locationd, SpringBoard,
  wifid, watchdogd, ...) from an Unactivated device — a concrete pre-activation
  information leak (process topology, state transitions, private telemetry).
- Not yet re-verified by us: the PoC's claim that `set_value` keys
  `hactivation/factory/test/debug` are unvalidated (H1) and pre-pair access to
  `insecure_notification_proxy` (H2, though the allowlist + state-bypass makes
  H2 static-supported).

### 8.4 PoC #40 (`copyAttestationDictionaryWithCompletionBlock:` ungated) — **not-a-bug on iOS (macOS-only); GATED on 27.2.1**

- The claim reproduces on macOS; it does **not** on iOS. IMP
  `-[MobileActivationDaemon copyAttestationDictionaryWithCompletionBlock:options:completion:]`
  @0x100330be4 checks `isEntitled:@"com.apple.mobileactivationd.spi"` at entry
  (@0x100330dec; entitlement loaded from global 0x1003d12c8 → CFString
  "com.apple.mobileactivationd.spi"). `tbz w0,#0` → deny @0x100330fbc builds
  `com.apple.MobileActivation.ErrorDomain` NSError **code -7** (line 0x6d5) and
  completes with a nil dictionary — no attestation data leaves the daemon.
  A second inner gate additionally requires
  `com.apple.mobileactivationd.device-identifiers` (@0x100330ee0).
- **Inventory:** all **18** MobileActivationDaemon XPC operations are gated by
  `com.apple.mobileactivationd.spi` (PerformMigration, CopyUCRT, CopyPCRT,
  IssueClientCertificate[Legacy], CopyAttestationDictionary, CollectionPerformed,
  UpdateBasebandTicket, CopyDCRTState, IssueDCRT, issueUCRT, IssueCollection,
  Copy/DeleteLegacyIdentity, CopyUCRTVersionInfo, CopySalvageState, ...).
  `isEntitled:` IMP @0x100329058 resolves the entitlement against the caller's
  XPC connection.

### 8.5 PoC #42 (`createActivationInfo` type confusion) — **not-a-bug on iOS**

- `MADStub` protocol is absent from the iOS binary (macOS-only construct).
- iOS IMP `createActivationInfoWithCompletionBlock:` @0x10032c7d0 takes **only
  a completion block** — there is no array/dictionary parameter whose class could
  be confused. The method retains the block, reads `[self callingProcessName]`,
  emits `CreateActivationInfoLegacyXPC` telemetry, sets activation nonce/session
  client name, and `dispatch_async`es onto `creationQueue`.
- The XPC router `init_lockdown_server_block_invoke` (fn @0x1002e55c0) performs
  explicit type validation before dispatch: `isNSDictionary(request)` @0x10033a108,
  `isNSString(Command)` @0x100002480, `isNSDictionary(Options)` + `boolValue` for
  `FactoryActivation`; any mismatch → `com.apple.MobileActivation.ErrorDomain`
  **code -2** (line 0x73). This is precisely the validation the macOS PoC found
  missing.
- The PoC's own runtime log says "NOT CONFIRMED on this hardware/build"; its
  crashreport (2026-04-18 SIGABRT in mobileactivationd) does not reproduce here.

### 8.6 PoC #23 (preboardservice_v2 crafted-input crash) — **partially confirmed**

- **Static:** `com.apple.preboardservice_v2` is in the 18-service pre-activation
  allowlist and in the handler's state∈{1,2} session bypass — reachable over USB
  pre-pair on this build (instruction-level).
- **Crash:** confirmed only in the PoC's own runtime log, not reproduced by us
  (we did not send crafted input to preboard). Local DoS, paired USB, own device
  → low severity even if real.

### 8.7 CVE-2026-112705 (AppleAVE2 buffer check) — **Fixed on 27.2.1**

- All 10 direct `LDR W,[Xn,#0x768]` sites in the AppleAVE2 kext resolve to 5
  real bounds checks (`cmp w8,#8; b.hs` → reject `mov w21,#-0x3e9` → retab, at
  0x84209fc/0x84226ac/0x8423178/0x8423d28/0x84248b0) plus 5 assertion-log reads;
  other fields are bounded at the same sites; remaining `MOVZ #0x768` encodings
  are size constants. Evidence: `analysis\ave2_ctl_out.txt`.
  (Supersedes the earlier mis-mapped "check function 0x8420368" note.)

### 8.8 lockdownd `SecureCopyValue` / `lockdown_query` fine-grained gate — **Strong-indicator hardening gap (design observation)**

- `enforce_fine_grained_entitlements` @0x10001e3f8 reads the `SecureCopyValue`
  store key; when the value equals `SCVEnabled`, `lockdown_query`-family requests
  (`finegrained-get/set/remove`, `GetActivationState` on state==4 connections)
  require `com.apple.private.lockdown.lockdown_query`. When the key is **absent**
  the test is skipped — i.e. default = **not tested** (allowed). Host fn
  @0x100028840..0x1000289fc.
- We did not read the production store value on our device → whether real
  devices ship `SCVEnabled` is unverified. If unset, any state==4 client can
  invoke the fine-grained query ops without the private entitlement. Label:
  Strong-indicator pending store-value check.

### 8.9 Other activation-chain PoCs — **not exploitable on this build**

- **#01 FDR-LOCAL:** `libFDR.dylib` does carry RSA-2048 + EC P-256 keypairs, but
  they are local FDR-encryption keys, not the AccountTokenCertificate chain —
  rejected as a bypass (not-a-bug).
- **#04 SkipNonceCheck / #24 permissive RSA-SHA1-RSA1024 acceptance:** even if
  the client accepts weak signatures/nonces, producing a passing activation
  record still requires Apple's CA/HSM private key (§4 barrier #5) — server-side
  authority unchanged; not-a-bug as a bypass.
- **#15 factory certificate:** requires the Apple HSM factory key — infeasible
  from the IPSW (no such key material exists in it; §5).
- **airlift + previously-fixed CVEs:** checked against 27.2.1 — patched or
  absent → not-a-bug on this build.

### 8.10 Bottom line for §8

Two findings are real and reportable on 27.2.1: **hotd0g** (Confirmed,
missing `allowFileBookmarksAccess` gate with a live un-sandboxed XPC path) and
**#02** (Confirmed, pre-activation access to pcapd/syslog/os_trace/afc +
concrete syslog leak on an Unactivated device). worse_query is a Strong-indicator
(the fix matrix puts 27.2.1 in the vulnerable window). Everything else in
`poc\` is gated, fixed, macOS-only, or cryptographically infeasible on this
build. None of these skip activation (§4 verdict unchanged).

---

## 9. Books/iTunes string survey + deliverables index

### 9.1 Books/iTunes (DSC) verdict

Full DSC string scan attributed via a newly solved image table (main cache,
32-byte entries: vm@+0, pathoff@+24, auto-discovered from `0x2a8` to
`0x255a8` = **4,760 images, exact header match**; tool:
`scripts\dsc_image_map2.py`). **11,308 hits attributed** to owning images
(`analysis\dsc_books_hits.txt.attributed.txt`).

- Book stack lives in `BookUtility`/`BookLibrary`/`BookFoundation`/
  `StoreBookkeeper`/`WebBookmarks` frameworks; iTunes/store stack in
  `AppleMediaServices`/`iTunesCloud`/`AppleMediaServicesKitInternal`/
  `JetEngine`/`GameStoreKit`.
- `NSAllowsArbitraryLoads`/`NSAppTransportSecurity` hits = framework
  *implementation* strings (ATS default handling), not app Info.plist
  exceptions. `NSKeyedUnarchiver`/`unarchiveObjectWithData` = standard
  `NSSecureCoding` machinery.
- `verifyReceipt`/`sharedSecret`/`passwordToken` markers all sit in
  AppleMediaServices / CryptoKit / NetworkExtension (platform-standard).
- Cleartext `http://apple.com`/`certs.apple.com`/`crl.apple.com` hits are
  XML-namespace / AIA-CRL URIs (by design).
- **Verdict: no string-level bug** in Books/iTunes code on this build.
  String survey cannot rule out memory-safety bugs, but no logical or
  request-layer defect surfaced.

### 9.2 Deliverables (all in `analysis\`)

| Deliverable | Path |
|---|---|
| Main report (§1-§9) | `FINDINGS.md` |
| Baseband activation map | `maps\baseband_map.md` |
| Activation Lock map | `maps\activation_lock_map.md` |
| Merged XPC+HTTP request map | `maps\request_map.md` |
| Keys & crypto map | `maps\keys_map.md` |
| Sandbox map | `maps\sandbox_map.md` |
| Activation UI map | `maps\ui_map.md` |
| Cert inventory (44 certs) | `maps\keys_inventory_raw.md` |
| PoC runtime evidence (#02) | `poc02_runtime.json`, `poc02_syslog_sample.txt`, `poc02_syslog.json` |
| Device syslog evidence | `device_log_evidence.txt` (4,320 lines) |
| Books/iTunes attribution | `dsc_books_hits.txt.attributed.txt` |
| AEA/HPKE keys | `aea_keys.txt`, `fcs_key.pem`, `sakskey_*.json` |

### 9.3 Final bug list (honesty labels)

| Finding | Label | Skip-activation? |
|---|---|---|
| hotd0g (`resolveBookmarkData` ungated) | **Confirmed** (instruction-level) | no |
| #02 sensitive services pre-activation | **Confirmed** (instruction-level + runtime + syslog) | no |
| worse_query (container symlink, WQGuard window) | **Strong-indicator** | no |
| SCV/lockdown_query default-allow | **Strong-indicator** | no |
| #23 preboardservice_v2 | **partially confirmed** (low severity) | no |
| AVE2 CVE-2026-112705 | **Fixed on 27.2.1** | no |
| #40 copyAttestation ungated (macOS) | **not-a-bug on iOS** (entitlement-gated) | no |
| #42 type confusion (macOS) | **not-a-bug on iOS** (type-validated router) | no |
| Books/iTunes string survey | **not-a-bug** (no evidence) | no |

Crypto feasibility (keys_map §4): every activation/boot barrier reduces to
an Apple HSM private key or >=2^112 preimage/DLP; none reachable from IPSW
material. IPSW cannot be modified to skip activation (FINDINGS §4, five
barriers, unchanged).
