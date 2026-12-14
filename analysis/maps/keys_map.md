# Keys & Cryptography Map — iOS 27.2.1 (24B156), iPhone13,2/iPhone13,3 (A14/t8101)

Sources: `analysis\maps\keys_inventory_raw.md` (computed cert table + per-cert
moduli/fingerprints, 44 certs), `hash_map_raw.txt`, `privkey_scan_raw.txt`,
`analysis\aea_keys.txt`, `analysis\extracted_certs\` (27 DER certs),
`analysis\System\Security\Certificates.bundle\` (Anchors 323 / pinning 51 /
AssetVersion 2026091600), `analysis\shsh2_24B156.*`, rootfs mtree. Every digest
below was computed, not asserted.

## 1. Certificate / public-key inventory (44 certs)

Full table with moduli, SHA-1/256/384 fingerprints, validity and SKI/AKI in
`keys_inventory_raw.md` §1/§2. Summary by group:

| Group | Count | Contents |
|---|---|---|
| Production secure-boot / attestation roots | 16 | Apple Root CA (RSA-2048, SHA-1 sig, 2006–2035, fp `b0b1730e…`), Apple Secure Boot Root CA G2/G3/G6 (RSA-4096/3072/4096, SHA-384 sigs), Apple DDI/Extra Content/Wireless/AVP Secure Boot roots, Basic Attestation SEP-App/System/User/VM roots (secp384r1), Process Escape Detection Root CA G1 |
| UCRT / SEP / FDR / repair roots | 9 | FDR-CA1-ROOT-CM (RSA-4096, `fefdcc71…`), FDRDC-UCRT-SUBCA (P-256, ← SEP Root CA), UCRT Repair Signing Root CA -G1 + G1 UAT (secp384r1, issued 2026-02), ucrt Vending Service (expired 2026-04-20), TEST UCRT ATTESTATION ROOT |
| Activation / pairing CAs (legacy, all expired) | 5 | **Apple iPhone Certification Authority** (RSA-2048, SHA-1, expired 2022-04-12, fp `e4e2936d…`) → issued **Apple iPhone Activation** (RSA-1024, expired 2014) and **Apple iPhone Device CA** (RSA-1024); [TEST] variants; lockdown_roots: Development Update / Software Update / S5L8900 Secure Boot (RSA-1024, in `/System/Library/Lockdown`) |
| TEST / dev / local anchors | 16 | "Fake Apple …" roots (expired 2022), Local rsa4K, ROOT VMHost DEV, TEST SEP/UCRT, img4 test roots (expired 2025-08-24), Test Automation Lockdown Root (expired 2017) — presence in a store does not make them valid under production SecureBoot policy |
| Others | 6 | Apple Accessory Root CA-00000001 (P-256), Raptor/Raptor Device (expired), DP2700A0.ACI (Magnetite CA, expired), Basic Attestation SEP App **Dev** root |

Key-size distribution: RSA-4096×12, RSA-3072×1, RSA-2048×4, RSA-1024×9,
secp384r1×12, secp256r1×6.

**Trust-anchor store**: `Certificates.bundle/Anchors.plist` = **323 anchors**;
`CertificatePinning.plist` = **51 pinned policies**. Pinning facts:
`albert.apple.com` **IS pinned** (AppleIssuedTransparent), `mesu.apple.com`,
`init.apple.com` pinned; **`gs.apple.com` is NOT pinned** (still TLS +
certificate-chain validated against the 323 anchors). AssetVersion 2026091600.

## 2. Hash usage inventory (what digest protects what)

| Object | Algorithm | Evidence |
|---|---|---|
| BuildManifest boot components (iBoot/LLB/iBSS/iBEC/KernelCache/DeviceTree/BatteryFull) | **SHA-384** (48 B) — whole-file == manifest digest, re-computed match | `hash_map_raw.txt` A |
| BuildManifest secondary components (Savage, Yonkers, BMU DigestMap/FirmwareMap, eUICC vinyl) | **SHA-256** (32 B) — computed match | same |
| Sealed System Volume root (`isys`), cryptex volume roots (`cssy`/`casy`) | IM4P payload = hashed-tree root + counters (208 B), **not IMG4-signed** in the IPSW — bound by TSS/`Ap,OS` digest chain | `hash_map_raw.txt` B |
| Trust caches (`trst` 91 KB / `trcs` / `trca` / restore `rtsc`) | IM4P payloads, unsigned in IPSW; kernel trusts them via the boot chain | same |
| Code signatures (mobileactivationd, lockdownd, all images) | CodeDirectory **SHA-256** (hashType=2, page 4 KB), special slots for Requirements/Entitlements/EntitlementsDER; CMS body **0 bytes** (platform binaries, ad-hoc with Apple code-dir hashes); CDHash examples: mobileactivationd `ece2c3a3…`, lockdownd `2ea062e7…` | `hash_map_raw.txt` C |
| AEA root header (both DMGs) | **HMAC-SHA256** over first-cluster-HMAC ∥ auth-data ∥ enc-root-header — verified PASS locally; keys via HKDF-SHA256 (`AEA_AMK`/`AEA_RHEK`) | `aea_keys.txt` |
| AEA content key wrap | HPKE RFC 9180 DHKEM(P-256)+HKDF-SHA256+AES-256-GCM (enc=65 B, ct=48 B) | `hpke_unwrap.py` |
| Baseband `BbActivationManifestKeyHash` | **SHA-384 (48 B)** of a baseband **provisioning public key** held in Apple/baseband-factory infra — no matching input exists in the IPSW (32×8×2 candidate sweep, 0 matches) | `hash_map_raw.txt` D |
| SHSH2 / APTicket (`shsh2_24B156.img4`, `.bbticket`) | IMG4 IM4M with **Apple's TSS signature** (restore/downgrade authorization only; does not authorize modified digests at runtime) | decoded artifacts |
| TLS to albert/gs/mesu | chain to 323-anchor store; albert additionally **pinned** (51-policy plist) | §1 |

## 3. Keys that exist as material in this research set

| Key | Where | What it does |
|---|---|---|
| **FCS P-256 private key** (`analysis\fcs_key.pem`, 241 B PKCS#8) | Known keypair shipped in open-source AEA tooling (blacktop/ipsw `DecryptFCS`) | Unwraps the AEA `wrapped-key` for **publicly distributed restore images** (both DMGs unwrapped + HMAC-verified). Enables AEA decryption only — content is public; no activation/security authority |
| AEA SAKS/auth-data (per DMG) | `sakskey_*.json`, `authdata_*.bin` — WKMS metadata (wkms.sd.apple.com, fcs-key-url `…/fcs-keys/11tfUMoAYkPM6-FAiRbw2npBze75dlq4YHZFWK2fxC8=`) | Input to the HPKE unwrap above |
| AEA per-DMG symkeys (32 B ×2) | `*.aea.symkey` | Derived content keys (HMAC-verified) |
| RSA-2048 DER structure @ `kernelcache_release.bin`+0xb8dac8 (and research copy) | kernelcache text region | DER-parse match only — embedded test/constant material, **not** an Apple production key; never used as trust anchor |
| lockdownd `/System/Library/Lockdown` roots (3 RSA-1024, expired) | rootfs | Legacy pairing-session CAs |

**No Apple production private key (CA, TSS, baseband-factory, HSM) exists
anywhere in the IPSW, rootfs, cryptex, kernelcache or DSC.** 3,064 files /
2.36 GB scanned: 1 PEM private key (FCS), 2 DER RSA-2048 structures (kernelcache
test data), zero SEP/HSM material (`privkey_scan_raw.txt`).

## 4. Brute-force / forgery math (honest numbers)

| Target | Attack | Cost |
|---|---|---|
| `BbActivationManifestKeyHash` (SHA-384) | preimage | **2^384** |
| …as hash of an RSA-2048 provisioning pubkey | discrete log (GNFS) | **~2^112** |
| Apple Root CA / iPhone CA (RSA-2048) | GNFS factorization | **~2^112** |
| Secure Boot G2/G6 (RSA-4096) | GNFS | **~2^150** |
| Attestation roots (secp384r1) | ECDLP | **~2^192** |
| AEA root HMAC (HMAC-SHA256) | key search (only useful to *forge* public restore images — no trust assigned) | 2^256 |
| SSV `root_hash` / trustcache substitution | Merkle second-preimage (SHA-384-class) + must also defeat TSS digest check at boot | 2^384 **and** Apple's signing key |
| APTicket/SHSH for modified images | forge IM4M | Apple TSS private key (HSM) — unavailable |
| albert TLS MITM | bypass pin | Apple-issued pinned cert — unavailable |

Conclusion: every cryptographic barrier in the activation/boot path reduces to
one of Apple's HSM-held private keys or a ≥2^112 preimage/DLP; none is reachable
from material in this IPSW. This quantitatively supports §4 of FINDINGS.md.

## 5. What is deliberately NOT secret

- Restore DMG *contents* (AEA FCS key is public tooling knowledge; images are
  user-installable anyway).
- All 44 CA certificates and their public keys (inventory above).
- Test/dev anchors (expired; rejected under production SecureBoot policy).
- SHSH2 blobs (restore/downgrade tickets, already saved).
