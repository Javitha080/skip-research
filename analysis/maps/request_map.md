# Merged Request Map — mobileactivationd / Setup.app / lockdownd
### iOS 27.2.1 (24B156) — XPC + HTTP + observed device values

**Evidence legend** — every row cites a real string from an offset-tagged dump:

| Tag | File | Format |
|---|---|---|
| `ma:0x……` / `ma:L……` | `analysis\maps\ma_all.txt` (25,575 strings, `/usr/libexec/mobileactivationd`) | offset / line |
| `mig:0x……` | `analysis\maps\mig_all.txt` (2,410 strings, `MobileActivationMigrator`) | offset |
| `ld:L……` | `analysis\maps\ld_all.txt` (7,406 strings, `/usr/libexec/lockdownd`) | line |
| `setup:L……` | `analysis\maps\setup_all.txt` (22,126 strings, `/Applications/Setup.app/Setup`) | line |
| `mstr:L……` | `analysis\migrator_strings.txt` (2,151 strings) | line |
| `FINDINGS §x` | `analysis\FINDINGS.md` (read-only reference) | section |

**Marker:** *(inference)* = pairing/ordering derived from adjacent string tables or name
similarity, **not** proven by a directly observed cross-reference. Nothing else in this
file is inferred; no endpoint, field or option name was invented.

---

## §1 XPC request map

### 1a. Transport / service names (observed)

| Name | Evidence | Role |
|---|---|---|
| `com.apple.mobileactivationd` | `mig:0x6f83`, `ld:L5433` | mach service / launchd Label |
| exact string `com.apple.mobileactivationd.lockdown` | `ld:L5437` (embedded plist: `XPCServiceName`, `AllowUnactivatedService=true`, `UserName=mobile`), `ma:0x3beae5` | **lockdownd → mobileactivationd** XPC channel |
| `com.apple.mobileactivationd.bridge` | `ma:0x3b73bb`, `mig:0x70f1` | host-bridge listener (`bridge_init_server`, `ma:L15884`: "Invalid XPC message." / "XPC message missing key (%@)" `ma:0x3b746a`) |
| `listener:shouldAcceptNewConnection:` | `ma:0x3c62f8` (`-[MobileActivationDaemon listener:shouldAcceptNewConnection:]`) | daemon-side XPC accept |
| `NSXPCConnection` / `NSXPCInterface`, `_xpc_connection_create_mach_service` | `mig:0x186ac`, `ma:0x404b33` | client transport |
| `com.apple.mobile.lockdown.requestreactivation` | `ld:L2819` | lockdown notification → *(inference)* `RequestReactivationXPC` / `requestDeviceReactivationWithCompletionBlock:` (`ma:L18095`) |
| `com.apple.mobile.lockdown.activation_state` / `.brick_state` / `.activation_identity_changed` | `ma:0x3bd5df` / `0x3bd60a` / `0x3bd630` | daemon→lockdownd state-change notifications |
| `com.apple.mobile.activation.{collection,ucrt_oob,dcrt_oob,sdcrt_oob}_performed` | `ma:0x3bd520`–`0x3bd5af` | XPC activity completions |
| `Command` | `ma:0x3bd93e` | dictionary key that carries the `*Request` names below |

### 1b. `*XPC` message names — 26, daemon dispatch table (`ma:L18311–L18337`)

| # | Message | Offset | Purpose (observed string / mapped selector) | Handler selector (evidence) |
|---|---|---|---|---|
| 1 | `PerformMigrationXPC` | `0x3c8202` | data migration | `performMigrationWithCompletion:completion:` (`ma:L18055`) *(inference)* |
| 2 | `CreateActivationInfoXPCV2` | `0x3c8216` | build `ActivationInfoXML` | `createActivationInfoWithCompletionBlock:` (`ma:L17867`), `FINDINGS §7.1` |
| 3 | `CreateSessionInfoXPC` | `0x3c8230` | activation session info | *(inference)* — no `createSessionInfo` selector observed; `createTunnel1SessionInfoWithCompletionBlock:` (`ma:L17871`) is the only session builder |
| 4 | `CreateActivationInfoLegacyXPC` | `0x3c8245` | legacy variant | `create_activation_info_legacy` (`ma:0x3b5204`) *(inference)* |
| 5 | `HandleActivationInfoLegacyXPC` | `0x3c8263` | submit record, legacy | *(inference)* |
| 6 | `CopyUCRTXPC` | `0x3c8281` | read UCRT | `copyUCRTWithCompletionBlock:` (`ma:L17864`) |
| 7 | `CopyPCRTXPC` | `0x3c828d` | read PCRT | `copyPCRTTokenWithCompletionBlock:` (`ma:L17856`) *(inference)* |
| 8 | `RequestReactivationXPC` | `0x3c8299` | re-activation request | `requestDeviceReactivationWithCompletionBlock:` (`ma:L18095`) |
| 9 | `UnbrickDeviceXPC` | `0x3c82b0` | clear brick state | `unbrickDeviceWithCompletionBlock:` (`ma:L18214`) |
| 10 | `RecerityDeviceXPC` | `0x3c82c1` | recertify ("re-cerity") | `recertifyDeviceWithCompletionBlock:` (`ma:L18084`) *(inference)* |
| 11 | `HandleActivationInfoXPCV2` | `0x3c82d3` | submit signed record → albert | `handleActivationInfo:withCompletionBlock:` (`ma:L17940`) / `handleActivationInfoWithSession:activationSignature:completionBlock:` (`ma:L17941`) |
| 12 | `IssueClientCertificateLegacyXPC` | `0x3c82ed` | legacy client cert | `issueClientCertificateLegacy:WithCompletionBlock:` (`ma:L18005`) |
| 13 | `IssueClientCertificateXPC` | `0x3c830d` | client cert from ref key | `issueClientCertificateWithReferenceKey:options:completion:` (`ma:L18006`) |
| 14 | `CopyAttestationDictionaryXPC` | `0x3c8327` | attestation blob | *(inference)* — `copyAttestationDictionaryWithCompletionBlock:options:completion:` per `FINDINGS §7.1` |
| 15 | `CollectionPerformedXPC` | `0x3c8344` | mark in-field collection done | `isInFieldCollectedWithCompletionBlock:` (`ma:L17993`) *(inference)* |
| 16 | `UpdateBasebandTicketXPC` | `0x3c835b` | deliver BB ticket | `deliver_baseband_ticket` (`ma:L15545`), `Failed to issue baseband ticket: %d.%d` (`ma:0x3b4e7d`) *(inference)* |
| 17 | `CopyDCRTXPC` | `0x3c8373` | read DCRT | `copyDCRT`-family *(inference)* |
| 18 | `CopyDCRTStateXPC` | `0x3c837f` | DCRT state | `getDCRTStateWithCompletionBlock:withCompletion:` (`ma:L17934`) |
| 19 | `IssueDCRTXPC` | `0x3c8390` | issue DCRT (→ tbsc) | `issueDCRT:withCompletionBlock:` (`ma:L18008`) |
| 20 | `IssueUCRTXPC` | `0x3c839d` | issue UCRT (→ tbsc) | `issueUCRT:withCompletionBlock:` (`ma:L18009`) |
| 21 | `IssueCollectionXPC` | `0x3c83aa` | in-field collection | `issueCollection:withCompletionBlock:` (`ma:L18007`); log `Scheduling collection as requested by %@` (`ma:0x3c83bd`) |
| 22 | `UCRTUpgradeRequiredXPC` | `0x3c83e7` | UCRT upgrade query | `ucrtUpgradeRequiredWithCompletionBlock:` (`ma:L18212`) |
| 23 | `CopyLegacyIdentityXPC` | `0x3c83fe` | legacy identity read | `copyLegacyDeviceIdentityWithCompletionBlock:` (`ma:L17854`) |
| 24 | `DeleteLegacyIdentityXPC` | `0x3c8414` | legacy identity delete | `deleteLegacyDeviceIdentityWithCompletionBlock:` (`ma:L17900`) |
| 25 | `CopyUCRTVersionInfoXPC` | `0x3c842c` | UCRT version info | `copyUCRTVersionInfoWithCompletionBlock:` (`ma:L17862`) |
| 26 | `CopySalvageStateXPC` | `0x3c8443` | salvage state | `getUCRTSalvageStateWithCompletionBlock:` (`ma:L17939`); log `UCRT salvage state requested by %{public}@` (`ma:0x3c8457`) |

> The name string `Scheduling collection as requested by %@.` sits at `0x3c83bd`
> **between** `IssueCollectionXPC` and `UCRTUpgradeRequiredXPC`, i.e. the table is
> interrupted by a log string at that point — all 26 names are contiguous otherwise.

### 1c. `*Request` dictionary commands — 23 (`ma:L16711–L16733`, byte-identical list at `mstr:L319–L341`)

| # | Command | Offset | Observed purpose / paired daemon selector |
|---|---|---|---|
| 1 | `CreateActivationInfoRequest` | `0x3bd946` | build `ActivationInfoXML` → `createActivationInfoWithCompletionBlock:` (`ma:L17867`) |
| 2 | `HandleActivationInfoRequest` | `0x3bd962` | submit → `handleActivationInfo:withCompletionBlock:` (`ma:L17940`) |
| 3 | `HandleActivationInfoWithSessionRequest` | `0x3bd97e` | submit w/ session → `handleActivationInfoWithSession:activationSignature:completionBlock:` (`ma:L17941`) |
| 4 | `CreateTunnel1ActivationInfoRequest` | `0x3bd9a5` | tunnel-1 activation (`TUNNEL1_HANDSHAKE_URL_FACTOR` `ma:0x3bb116`) |
| 5 | `CreateTunnel1SessionInfoRequest` | `0x3bd9c8` | → `createTunnel1SessionInfoWithCompletionBlock:` (`ma:L17871`) |
| 6 | `DeactivateRequest` | `0x3bd9e8` | → `deactivateDeviceWithCompletionBlock:` (`ma:L17895`); option `RebootAfterDeactivation` (`0x3bd926`) |
| 7 | `GetActivationStateRequest` | `0x3bd9fa` | → `getActivationStateWithCompletionBlock:` (`ma:L17929`); values `Unactivated`/`Activated`/`FactoryActivated`/`Unavailable` (`ma:0x3bd379`–`0x3bd3a0`) |
| 8 | `CreateBAAInfoRequest` | `0x3bda14` | → `create_baa_info` (`ma:0x3bb369`) → `https://humb.apple.com/humbug/baa` |
| 9 | `CopyUCRTRequest` | `0x3bda29` | → `copyUCRT` (`ma:0x3b4b03`), `UCRT is unavailable.` (`0x3b4b0c`) |
| 10 | `CopyDCRTRequest` | `0x3bda39` | read DCRT |
| 11 | `StoreDCRTRequest` | `0x3bda49` | → `storeDCRT`-family (`Failed to store %@ at %@.` `ma:0x3b4950`) |
| 12 | `DeleteDCRTRequest` | `0x3bda5a` | → `deleteDCRT` (`ma:0x3b497f`) |
| 13 | `StoreOICRequest` | `0x3bda6c` | store other-identity cert *(inference from name)* |
| 14 | `DeleteOICRequest` | `0x3bda7c` | *(inference from name)* |
| 15 | `GetActivationLockStateRequest` | `0x3bda8d` | → FindMy `_FindMyDeviceIsActivationLockediOS` (`ma:0x3b78a8`), `ActivationLockState` (`0x3be103`) |
| 16 | `GetUCRTDEPEnrollmentStateRequest` | `0x3bdaab` | `DEPEnrollmentState` `0x3be117` |
| 17 | `CopySplunkDeviceIdentifiersRequest` | `0x3bdacc` | → `copySplunkDeviceIdentifiers` (`ma:0x3ba2c2`) |
| 18 | `CopySplunkDailyStatsRequest` | `0x3bdaef` | → `copySplunkDailyStatistics` (`ma:0x3ba306`) |
| 19 | `CopySplunkLogsRequest` | `0x3bdb0b` | → `copy_splunk_log_array` (`ma:0x3b9424`), `performSplunkPost` (`0x3ba590`) |
| 20 | `WriteLogBridgeOSRequest` | `0x3bdb21` | bridge-OS log push |
| 21 | `GetUCRTVersionInfoRequest` | `0x3bdb39` | → `copy_ucrt_version_info` (`ma:0x3b5875`) |
| 22 | `CreateVMHostKeyAttestationRequest` | `0x3bdb53` | VM host key sig (`vm_create_host_key_signature` `ma:0x3bbbc6`) |
| 23 | `CopyVMHostCertificateRequest` | `0x3bdb75` | → `vm_copy_host_certificate` (`ma:0x3bbb0f`), `Device is not a VM (not supported).` (`0x3bbb28`) |

Additional command-key fragments corroborate the same names in the daemon cstring
table: `ActivationInfoRequest`, `SessionInfoRequest`, `BAAInfoRequest`,
`VMHostKeySignatureRequest`, `VMHostCertificateRequest`, `DCRTRequest`,
`UCRTRequest`, `OICRequest`, `LogsRequest`, `DeviceIdentifiersRequest`,
`ailyStatsRequest` (`ma:L19850–L19889`).

### 1d. Who calls what

| Caller | Evidence | Holds XPC names? |
|---|---|---|
| `Setup.app` → `MobileActivation.framework` API: `MAEActivateDeviceWithError`, `MAECopyActivationRecordWithError`, `MAECreateActivationRequestWithError`, `MAECreateSessionRequestWithError`, `MAEGetActivationStateWithError` | `setup:L16940–L16944`, `setup:L97` (framework load), `setup:L21090` entitlement `com.apple.mobileactivationd.device-identifiers` | **No** — grep of `setup_all.txt` for `*XPC`/`*Request` names returns nothing (framework is in the DSC, `FINDINGS §7`) |
| `MobileActivationMigrator` | `mstr:L319–L341` full 23-name registry, `mig:0x6f83` service name, `NSXPCConnection` (`mig:0x186ac`) | Yes — the `*Request` names |
| `lockdownd` | `ld:L5428–L5438` service plist; `GetActivationState` (`ld:L3889`), `com.apple.private.MobileActivation` (`ld:L3888`), `InvalidActivationRecord`/`MissingActivationRecord` (`ld:L4309–L4310`) | Only the `.lockdown` channel name |
| `mobileactivationd` | implements all of the above (`ma:L18311–L18337`, `ma:L16711–L16733`) | Yes — both namespaces |

---

## §2 HTTP request map

All 14 URLs are verbatim from `ma:L16578–L16591`. URL-factor names that select them
at runtime: `ma:L16376–L16389`. **Factor→URL pairings are *(inference)* from
name/adjacency; the URL strings themselves are observed.**

| # | URL (offset) | Selecting factor (offset) | Request builder (evidence) | Body / Content-Type | Request headers | Response handling | Auth / trust |
|---|---|---|---|---|---|---|---|
| 1 | `https://init.itunes.apple.com/bag.xml?ix=5` `0x3bc9be` | `STOREBAG_URL_FACTOR` `0x3bb0c9` | plain GET *(inference)* | — | `User-Agent` `0x3b5d87`, UA `0x3bc924` | storebag plist; `Failed to retrieve Splunk base URL from iTunes storebag.` `ma:L16280` | TLS: `_evaluateAppleSSLTrust` `0x3b76cc` |
| 2 | `https://albert.apple.com/deviceservices/deviceActivation` `0x3bc9e9` | `ACTIVATION_URL_FACTOR` `0x3bb0dd`, override `ActivationOverrideURL` `0x3bde0b` | `createActivationRequest` `0x3bc353` → form key **`activation-info`** `0x3bc3d2` (dict→data→string `0x3bc36b`/`0x3bc391`, URL-encode `%@=%@` `0x3bc3bc`) | `application/x-www-form-urlencoded` `0x3bc410`, `Content-Length` `0x3bc436` | `User-Agent` `0x3b5d87` + `iOS Device Activator (MobileActivation-1145.40.5.0.4)` `0x3bc924`; `X-Apple-Signature` `0x3be8f0`, `X-Apple-Sig-Key` `0x3be8e0`; `x-jmet-serial` `0x3bc445`, `x-jmet-deviceid` `0x3b89c2` | `getActivationRecordFromData` `ma:L16537` → `Input data is missing activation ticket.` `0x3bc4bb`; keys `ActivationTicket` `0x3be534`, `ActivationRecord` `0x3bdb9a`, `ActivationResponseHeaders` `0x3bd66e`, `ServerResponseCode` `0x3be2b6`, `ServerResponseDate` `0x3be2a3`; error headers `X-Apple-Invalid-Reason` `0x3bef38`, `X-Apple-Retry-After` `0x3bef24` | TLS + `X-Apple-Signature` over request *(inference)*; `Failed to compute activation signature: %ld` `0x3b518d` |
| 3 | `http://raptor-dr.apple.com:8080/raptor/processor` `0x3bca22` | no factor name observed | *(inference)* | | | Raptor diagnostics; trust anchors `Raptor`/`Raptor Device` `FINDINGS §7.2` | plain HTTP + raptor anchors |
| 4 | `https://albert.apple.com/deviceservices/drmHandshake` `0x3bca53` | `TUNNEL1_HANDSHAKE_URL_FACTOR` `0x3bb116` *(inference)* | `HandshakeRequestMessage` `0x3be876` / `HandshakeResponseMessage` `0x3be88e`; `Failed to create handshake request message: %d` `ma:L17142` | *(inference)* | UA | `Failed to process handshake response message: %d` `ma:L17153` | FairPlay/NAC: `create_fairplay_context` `0x3b7c84` |
| 5 | `https://tbsc.apple.com/ingest/register` `0x3bca88` | `COLLECTION_URL_FACTOR` `0x3bb133` | `copyIngestData:` `ma:L15681`, `copyIngestHeaders:withError:` `ma:L15674` | `application/json` `0x3ba675` (dict→JSON `0x3b5f90`), `application/octet-stream` `0x3b5d6e` | `User-Agent` `0x3b5d87`, `X-Apple-Sig-Key` `0x3be8e0`, `X-Apple-Signature` `0x3be8f0`; body keys `IngestBody` `0x3be902`, `serial-number` `0x3be90d`, `os-version` `0x3be91b`, `udid` `0x3be926`, `os-build` `0x3be92b`, `imei` `0x3be934`, `ime2` `0x3be939`, `meid` `0x3be93e` | collection completion → `com.apple.mobile.activation.collection_performed` `0x3bd520` | device signing key: `signatureForData:error:` `ma:L15673` |
| 6 | `https://tbsc.apple.com/oob/vend` `0x3bcaaf` | `UCRT_OOB_URL_FACTOR` `0x3bb149` *(inference)* | `IssueDCRTXPC`/`IssueUCRTXPC` flow | *(inference)* | `X-Apple-Sig-Key`/`X-Apple-Signature` | XPC activity `com.apple.mobile.activation.{ucrt,dcrt,sdcrt}_oob_performed` `0x3bd551`–`0x3bd5af` | device key |
| 7 | `https://albert.apple.com/deviceservices/ucertVend` `0x3bcacf` | *(no factor observed)* | UCRT vending | *(inference)* | | | device key |
| 8 | `https://tbsc.apple.com/ucrt/vend2` `0x3bcb01` | `UCRT_OOB_HEAL_URL_FACTOR` `0x3bb15d` *(inference)*; override `UCRTOOBOverrideURL` `0x3bddaf`, `UCRTOOBHealOverrideURL` `0x3bdd98` | `verify_ucrt` counterpart flow | *(inference)* | | `Failed to verify UCRT.` `0x3b4a3e` | device key |
| 9 | `https://albert.apple.com/deviceservices/baseband` `0x3bcb23` | `BASEBAND_OOB_URL_FACTOR` `0x3bb176` *(inference)*; override `BasebandOverrideURL` `0x3bdde4` | `copy_baseband_request_info` `ma:L15555` → `BasebandRequestInfo` `0x3be96d` | *(inference)* | | `Failed to issue baseband ticket: %d.%d` `0x3b4e7d`, `deliver_baseband_ticket` `ma:L15545` | CommCenter: `Failed to connect to CommCenter.` `0x3b4e5c` |
| 10 | `https://albert.apple.com/deviceservices/certifySB` `0x3bcb54` | `CERTIFY_ME_SB_URL_FACTOR` `0x3bb18e`; overrides `CertifySBOverrideURL` `0x3bde21`, `CertifySessionOverrideURL` `0x3bde36` | form key **`certify-me-info`** `0x3bc3c2`; `XML data is missing certify-me-info.` `0x3bc4fa`; request body key `certify-me` `0x3bdb37` | `application/x-www-form-urlencoded` `0x3bc410` | UA `0x3bc924` | `getRecertInfoFromData` `ma:L16539` | `MobileRecertifyEngine recertifyDevice:` `ma:L16439` |
| 11 | `https://static.ips.apple.com/absinthe-cert/certificate.cer` `0x3bcb86` | *(no factor observed)* | plain GET *(inference)* | `application/x-pem-file` *(observed at download, `FINDINGS` §2)* | | Absinthe/NAC cert import: `Failed to import key vault: %d` `0x3b79d3` | public cert only |
| 12 | `https://albert.apple.com/deviceservices/session` `0x3bcbc1` | `SESSION_URL_FACTOR` `0x3bb1be`, `SESSION_KEY_URL_FACTOR` `0x3bb1a7`; override `SessionOverrideURL` `0x3bddf8` | NAC: `absinthe-operations` `0x3bb90e` → `create-session-info` `0x3bb922` → response `absinthe-results` `0x3bb9ca`, key `session-info` `0x3bba08`; `NACKeyEstablishment failed: %d` `0x3bba46` | JSON (`Failed to serialize json data.` `0x3bb9ab`) | UA | `Missing one drink: %@` … `Missing four drinks: %@` `0x3bb9db`–`0x3bba15` (4 response fields); `getSessionActivationRecordFromData` `0x3bc453` → `Input data is missing activation record.` `0x3bc476`; debug dumps `recert_session_request.txt`/`recert_session_response.txt` `0x3bb950`/`0x3bb96b` | NAC key establishment (FairPlay) `0x3b7c84` |
| 13 | `https://humb.apple.com/humbug/baa` `0x3bcbf1` | `BAA_URL_FACTOR` `0x3bb1d1`; override `BAAOverrideURL` `0x3bddd5` | `baa_request_create_with_body` `0x3bc336` ← `baa_request_body_create_dictionary` `0x3bc20a`; required `RKCertification` `0x3bc247`/`0x3bc2db`, `RKProperties` `0x3bc264`/`0x3bc2f4`, `RKPropertiesSignature` `0x3bc27e`/`0x3bc30a`; `createXMLRequest` `0x3bcc37` | `application/xml` `0x3bcc6d` | `User-Agent`, `X-Apple-Sig-Key`, `X-Apple-Signature` | `evaluateBAATrust` `0x3b767f`, `Failed to verify BAA certificate.` `0x3b76aa` | RK attestation: `Failed to create reference key attestation.` `0x3bb525` |
| 14 | `https://humb.apple.com/humbug/vmbaa` `0x3bcc13` | `VMBAA_URL_FACTOR` `0x3bb1e0` | same BAA builder *(inference)* | `application/xml` | | `Device is not a VM (not supported).` `0x3bbb28` | AVP host identity `0x3bff1a` |

**Common observed headers (all in `mobileactivationd`):**
`User-Agent` `0x3b5d87` · UA strings `0x3bc924` and
`Absinthe/2.0 iOS Device Activator (MobileActivation-1145.40.5.0.4 built on Oct  7 2026 at 22:49:32)` `0x3bc95a` ·
`Content-Type` (values `application/xml` `0x3bcc6d`, `application/x-www-form-urlencoded` `0x3bc410`,
`application/json` `0x3ba675`, `application/octet-stream` `0x3b5d6e`) ·
`Content-Length` `0x3bc436` · `X-Apple-Sig-Key` `0x3be8e0` · `X-Apple-Signature` `0x3be8f0` ·
`X-Apple-Retry-After` `0x3bef24` · `X-Apple-Invalid-Reason` `0x3bef38` · `X-Apple-AL-ID` `0x3bef4f` ·
`x-iservice-token` `0x3bef5d` · `x-jmet-serial` `0x3bc445` · `x-jmet-deviceid` `0x3b89c2`.

**Runtime URL overrides** (all observed, `ma:L16760–L16769`): `InFieldCollectionOverrideURL`
`0x3bdd7b`, `UCRTOOBHealOverrideURL` `0x3bdd98`, `UCRTOOBOverrideURL` `0x3bddaf`,
`DCRTOOBOverrideURL` `0x3bddc2`, `BAAOverrideURL` `0x3bddd5`, `BasebandOverrideURL` `0x3bdde4`,
`SessionOverrideURL` `0x3bddf8`, `ActivationOverrideURL` `0x3bde0b`, `CertifySBOverrideURL`
`0x3bde21`, `CertifySessionOverrideURL` `0x3bde36`, plus `_kMAActivationOverrideURL` `0x442487`.

---

## §3 ActivationInfoXML — field list

### 3a. Outer POST body (form → `activation-info=`)

| Key | Evidence |
|---|---|
| `activation-info` (form field name) | `ma:0x3bc3d2` |
| `certify-me-info` (form field name, certify-SB path) | `ma:0x3bc3c2` |
| builder: `createActivationRequest` | `ma:0x3bc353` |
| encoding: `%@=%@` over charset `*-._` | `ma:0x3bc3bc`, `ma:0x3bc3b3` |

### 3b. `ActivationInfoXML` sub-dictionaries (keys observed at `ma:0x3be943`–`0x3be9aa`)

| Sub-dict key | Offset | Likely contents *(inference from builder adjacency)* |
|---|---|---|
| `DeviceID` | `0x3be943` | serial / UDID / ECID identifiers |
| `DeviceInfo` | `0x3be94c` | hardware+OS fields from `GestaltHlpr` (`copyDeviceInfo:` `ma:L17644`, `copyDeviceIDInfo:` `ma:L17846`) |
| `ActivationRequestInfo` | `0x3be957` | from `copy_activation_request_info` `ma:0x3b588c` (nonce, activation state) |
| `BasebandRequestInfo` | `0x3be96d` | from `copy_baseband_request_info` `ma:L15555` — IMEI/MEID/SIM status/postponement (`PostponementInfo` `0x3be7c6`) |
| `RegulatoryInfo` | `0x3be981` | from `copy_regulatory_images_request_info` `ma:0x3b58db`, `RegulatoryImages` `0x3be663` |
| `SoftwareUpdateRequestInfo` | `0x3be990` | SU info (`processSUInfo:withError:` `ma:L15696`) |
| `UCRTRequestInfo` | `0x3be9aa` (+ `UCRTRequestInfoXML` `0x3be5c8`) | UCRT request blob |

### 3c. Field → validator map (all strings observed)

| Field (offset) | Validator / error string (offset) | Guarded in |
|---|---|---|
| `SerialNumber` `0x3b56a4` | `Invalid Serial.` `0x3b56b1` | `verify_ucrt` `0x3b55dc` block |
| `SerialNumber`/`UniqueDeviceID` | `Invalid Serial/UDID.` `0x3bd00e` | `verify_activation_record` `0x3bcfd8` |
| `UniqueDeviceID` `0x3b56c1` | `Invalid UDID.` `0x3b56d0` | `verify_ucrt` block |
| `MobileEquipmentIdentifier` `0x3b56de` | `Invalid MEID.` `0x3b56f8` | `verify_ucrt` block |
| `InternationalMobileEquipmentIdentity` `0x3b5029` | `Invalid IMEI.` `0x3b5706` | `verify_ucrt` block |
| `InternationalMobileEquipmentIdentity2` `0x3b5714` | `Invalid IMEI2.` `0x3b573a` | `verify_ucrt` block |
| IMEI/MEID (record) | `Invalid IMEI/MEID.` `0x3bd051` | `verify_activation_record` |
| `ProductVersion` `0x3b577f` | `Invalid ProductVersion.` `0x3b578e` | `verify_ucrt` block (OS info query `0x3b5749`) |
| `BuildVersion` `0x3b4ad4` | `Invalid BuildVersion.` `0x3b57a6` | `verify_ucrt` block |
| `nonce` (server-issued) | `Invalid nonce.` `0x3b58cc` | `copy_activation_request_info` `0x3b588c` |
| activation nonce | `Invalid activation nonce.` `0x3c0a96` | `-[MobileActivationDaemon activationNonce]` `0x45094c` path; setter `setActivationNonce:` `0x3c6ae1`, ivar `_OBJC_IVAR_$_MobileActivationDaemon._activationNonce` `0x45c5aa` |
| recert nonce | `Nonce is too big (> 32 bytes).` `0x3bc6a8` | `security_create_attestation` `0x3bc6fa`; `setRecertNonce:` `0x3c3a18` |
| record randomness | `Invalid Randomness (actual, expected): %@, %@` `0x3bd023` | `verify_activation_record`; option `SkipActivationRandomnessCheck` `0x3bdcb6` |
| product type | `activationRecordProductTypeIsValid` `ma:L16232` / `activationRecordProductTypeValid` `0x3beef0` | splunk stat `activationRecordProductTypeValid` `0x3beef0` |

### 3d. Device/hardware fields gathered into the XML (all observed)

`BluetoothAddress` `0x3b5393`, `WifiAddress` `0x3b53ca`, `EthernetMacAddress` `0x3b53f7`,
`BoardId` `0x3b5433`, `ChipID` `0x3b5458`, `DeviceClass` `0x3b6111`, `ModelNumber` `0x3b614b`,
`RegionCode` `0x3b6157`, `RegionInfo` `0x3b6162`, `RegulatoryModelNumber` `0x3b616d`,
`ReleaseType` `0x3b6183`, `UniqueChipID` (`ma:L15715`), `DeviceVariant` (`ma:L15716`),
`SigningFuse` (`ma:L15717`), `ProductName` `0x3b61b6`, `HasBaseband` `0x3b61c2`,
`ProductType` `0x3b5e1d`, `PhoneNumber`/`PhoneNumber2` `0x3be4eb`/`0x3be4f7`,
`SIMStatus`/`SIMStatus2` `0x3be504`/`0x3be50e`.

IODeviceTree-derived measurements (block at `ma:0x3b7161`–`0x3b7372`, `:/chosen`, `:/chosen/iBoot`):
`certificate-production-status` `0x3b7266` (+ `effective-production-status-ap` `0x3b7284`),
`certificate-security-mode` `0x3b72a3` (+ `effective-security-mode-sep` `0x3b72bd`),
`trusted-boot-policy-measurement` `0x3b7331`, `ucrt-enforced` `0x3b7200`,
`IsFactorySignedRestore` `0x3b720e`, `ShouldHactivate` `0x3b72d9`, `HWModelStr` `0x3b71a0`,
`soc-generation` `0x3b71e7`, `:/chosen/iBoot` `0x3b7351`.

### 3e. Response / activation-record keys (device-side, `ma:0x3be456`–`0x3be898`)

`DeviceCertificate` `0x3be456`, `CertificateInfoXML` `0x3be479`, `ActivationInfoComplete`
`0x3be48c`, `ActivationInfoErrors` `0x3be4a3`, `ActivationRandomness` `0x3be4b8`,
`ActivationTicket` `0x3be534`, `WildcardTicket` `0x3be545`, `DeviceCertRequest` `0x3be58c`,
`UniqueDeviceCertificate` `0x3be59e`, `ActivationInfoXML` `0x3be5b6`, `FairPlaySignature`
`0x3be5db`, `FairPlayCertChain` `0x3be5ed`, `AccountTokenSignature` `0x3be5ff`,
`AccountTokenCertificate` `0x3be615`, `FairPlayKeyData` `0x3be62d`, `TemporalActivationRecord`
`0x3be63d`, `AccountToken` `0x3be656`, `IdentitySignature` `0x3be690`, `ValidationData`
`0x3be6a2`, `UIKCertification` `0x3be6b9`, `RKCertification` `0x3be6ca`, `RKSignature`
`0x3be6da`, `BAACertification` `0x3be77b`, `BAASignature` `0x3be78c`, `ActivationLockToken`
`0x3be799`, `PostponementInfo` `0x3be7c6`, `serverKP` `0x3be85e`, `signActRequest` `0x3be867`.
Record-type markers: `iphone-activation` `0x3be828`, `device-activation` `0x3be83a`,
`activation-record` `0x3be84c`. Envelope keys: `ActivationRecord` `0x3bdb9a`,
`LockdownActivationRecord` `0x3bdbab`, errors `InvalidActivationRecord` `0x3bdbdb` /
`MissingActivationRecord` `0x3bdbf3` / `InternalError` `0x3bdc0b`.

---

## §4 Verification chain (on-device, `mobileactivationd`)

Ordered from observed call/error strings; step-to-step ordering is the chain as
documented in `FINDINGS §7.1` and corroborated by error adjacency.

| # | Step | Evidence | Failure string (evidence) |
|---|---|---|---|
| 1 | Receive record → `lockdownDidReceiveActivationRecord:` | `ma:0x3c636b` | `Failed to extract activation record.` `ma:L15738` |
| 2 | `load_and_validate_activation_record` | `ma:0x3b7b28` | `Could not find an activation record.` `0x3b7b4c`, `Failed to validate activation record.` `0x3b7b71` |
| 3 | `verify_activation_record` | `ma:0x3bcfd8` | `activation record is invalid` `0x3bcff1`, `Invalid Serial/UDID.` `0x3bd00e`, `Invalid IMEI/MEID.` `0x3bd051`, `Failed to verify activation record certificate.` `0x3bd064` |
| 4 | `verify_activation_record_certificates` | `ma:0x3bcd11` | `Invalid value for UCRT.` `0x3bcd37`, `Unsupported key in activation record for requested validation type (factory): %@` `0x3bcd4f`, `Failed to load activation certificate.` `0x3bcda0`, `Failed to verify account token signature.` `0x3bcfae`, `Failed to verify device certificate.` `0x3bced4` |
| 5 | `-[MobileActivationDaemon validateActivationDataSignature:activationSignature:withError:]` (CMS/PKCS#7) | `ma:0x3c021d` | `Invalid activation signature` `ma:L15740`; `_CMSVerifySignedDataWithLeaf` `0x43e2f7` |
| 6 | Chain build/check | `FINDINGS §7.1`: `X509ChainBuildPath`, `X509ChainCheckPath(WithOptions)`, `X509ChainGetAppleRootUsingKeyIdentifier`, `parseDERCertificatesFromChain` `ma:0x3b759e` | `Failed to parse certificate set: 0x%08x` `0x3b75bc` |
| 7 | Trust evaluation, per type | `evaluateUCRTTrust` `0x3b75e4`, `evaluateUCRTTrustWithCerts` `0x3b7617`, `evaluateBAATrust` `0x3b767f`, `evaluateBAATrustWithCerts` `0x3b7690`, `evaluateAppleSSLTrust` `0x3b76cc`, `evaluateAccessoryTrust` `0x3b76e2` | `Failed to evaluate trust: 0x%08x` `0x3b75f6`, `Certificate is expired.` `0x3b7632`, `Failed to verify BAA certificate.` `0x3b76aa` |
| 8 | Policy | `_SecPolicyCreateiPhoneActivation` `0x4055a8` (+ `FINDINGS §7.1`: `SecTrustEvaluate`, `X509PolicyUcrt/SEK/Savage`, `CTVerifyHostname`, `CTVerifyAppleMarkerExtension`) | — |
| 9 | Signature algorithms | `FINDINGS §7.1`: `_validateSignatureEC` / `_validateSignatureRSA` / `_validateSignaturePQCComposite`; OID tables `ECDSA_oid`/`RSA_oid`/`MLDSA87_RSA3072_draft` `ma:0x40f81f`–`0x40f8bf` | — |
| 10 | Device binding | `_certificatePublicKeyMatchesSystemPublicKey` `0x44103a`, `lockcrypto_verify_device_cert`, `valid_ucrt_and_uik` `0x3b5506`, `validate_ucrt_with_uik_pub_key_data` `0x3b55a1`, `verify_ucrt` `0x3b55dc` | `UCRT public key does not match UIK public key.` `0x3b4a0f`, `Invalid UCRT/UIK data.` `0x3b55c5`, `Invalid ucrt.` `0x3b5519`, `Invalid UIK.` `0x3b5527`, `Failed to verify UCRT with UIK pub key.` `0x3b5579` |
| 11 | Validation mode selection | options `UseFactoryCertificates` `0x3bdc76` / `UseQACertificates` `0x3bdc64` / `SkipCertificateValidation` `0x3bd6dc` / `EnforceValidActivationRecord` `0x3bdc37` / `IgnoreNetworkCertificateErrors` `0x40c5ef` (+ entitlement `com.apple.mobileactivationd.network-security-disabled` `0x3bd26a`) | `Failed to validate activation record with production certificates.` vs `…with factory certificates.` (`FINDINGS §7.1`) |
| 12 | Persist | `/private/var/mobile/Library/mad/activation_records` `ma:L16150`, `activation_record.plist` `0x3b80f2`, `data_ark.plist` `0x3b595a` / `/private/var/mobile/Library/mad/data_ark.plist` `0x3b970f`, keychain `lockdown-identities` `ma:L16329`, `/private/var/hardware/{MobileActivation,fcrt.pem,dcrt/dcrt.der,sdcrt/sdcrt.der}` `0x3ba7a2`–`0x3ba830` | `Failed to store %@ at %@.` `0x3b4950`, `Failed to commit %@.` `0x3b496a` |
| 13 | Hand back to lockdownd | `lockdownDidReceiveActivationRecord:` `0x3c636b`; notifications `com.apple.mobile.lockdown.activation_state` `0x3bd5df`, `.brick_state` `0x3bd60a`, `.activation_identity_changed` `0x3bd630` | — |

---

## §5 Options / flags table

All keys are observed strings. "Effect" column = observed adjacent string, else *(inference)*.

| Option key (offset) | Effect / evidence |
|---|---|
| `Options` (envelope key) `0x3bd666` | wrapper dictionary for all keys below |
| `SkipCertificateValidation` `0x3bd6dc` (`_kMAOptionsSkipCertificateValidation` `0x444555`) | disables cert validation step 4/10 *(inference)*; `FINDINGS §7.5` |
| `UseFactoryCertificates` `0x3bdc76` (`_kMAUseFactoryCertificates` `0x4457cd`) | selects factory anchors — `Unsupported key in activation record for requested validation type (factory)` `0x3bcd4f` |
| `UseQACertificates` `0x3bdc64` (`_kMAUseQACertificates` `0x4457e8`) | test/QA anchors (`FINDINGS §7.2`, `X509PolicySetFlagsForTestAnchor`) |
| `EnforceValidActivationRecord` `0x3bdc37` (`_kMAEnforceValidActivationRecordKey` `0x442dd1`) | require valid record; internal `_shouldEnforceValidActivationRecord` `0x446269`; bypass logged as `Allowlist bypassed for %@ via entitlement.` `0x3c8482` |
| `EnforceValidActivationRecordOverrideValue` `0x3bde6a` | override of the above (`_overrideEnforceValidActivationRecordValue` `0x44b9f6`) |
| `IgnoreNetworkCertificateErrors` `0x40c5ef` (`_kMAEntitlementIgnoreNetworkCertificateErrors` `0x442ed1`) | `-[MANetworkServiceClientVersion setAllowInvalidCert:]` (`FINDINGS §7.3`) + mach name `com.apple.mobileactivationd.network-security-disabled` `0x3bd26a` |
| `UseReverseProxy` `0x3bdc54` | route via reverse proxy *(inference)* |
| `UseEnhancedValidation` `0x3bdc8d` / `UseEnhancedValidationWithVersionCheck` `0x3bdcd4` | enhanced record checks; `EnhancedActivationValidationBootSessionUUID` `0x3be2c6`; `ignoreVersionCheck` `0x3bd8a3` |
| `SkipUCRTValidation` `0x3bdca3` | skip step 10 UCRT/UIK check *(inference)* |
| `SkipActivationRandomnessCheck` `0x3bdcb6` | skip `Invalid Randomness` `0x3bd023` check |
| `FactoryActivation` `0x3bd688` (`_kMAFactoryActivationKey` `0x442fee`) | factory-activation path; state `FactoryActivated` `0x3bd38f` |
| `BasebandWaitCount` `0x3bd69a` (`_kMAOptionsBasebandWaitCount` `0x4442de`) | retry count for BB readiness |
| `WaitForBasebandReady` `0x3bd7af` (`_kMAOptionsWaitForBasebandReady` `0x4446c2`) | block until `BasebandStatus=BBInfoAvailable` |
| `UseCommittedUIK` `0x3bd6bc` / `UseCommittedDAK` `0x3bd6cc` | use committed key material — `Failed to commit UIK.` `ma:0x3b4a92` / `UIK committed.` `ma:0x3b4aa8`; legacy check `security_committed_uik_is_legacy` (`ma:L16547`) |
| `AttestationData` `0x3bd6ac` | input attestation blob |
| `ActivationLockInfo` `0x3bd6f6` / `ActivationLockIntended` `0x3bd709` | AL state inputs (`_FindMyDeviceIsActivationLockediOS` `0x3b78a8`) |
| `ActivationLockUsername` `0x3bd869` / `ActivationLockPET` `0x3bd880` / `ActivationLockToken*` (`FINDINGS §7.4`) | AL credentials |
| `SystemMountPath` `0x3bd720` | root-mount override (ramdisk/recovery) |
| `RecoveryLogClientName` `0x3bd730` / `RecoveryLogWhitelistDisabled` `0x3bd746` | recoverylogd bridge (`com.apple.recoverylogd.bridge` `0x3beb0a`) |
| `UserAdminCredentials` `0x3bd763` | admin creds for prompt path |
| `ForceExistingUCRTRefresh` `0x3bd778` | force UCRT refresh |
| `DeleteLocalPolicy` `0x3bd791` / `LocalPolicy` `0x3bf22b` | local-policy cert handling (`DeviceLocalPolicyCertificate` `0x3bf304`, `ReturnReferenceDate` `0x3bf237`) |
| `ValidateOIK` `0x3bd7a3` | validate OIK *(inference)* |
| `IgnoreExistingDCRT` `0x3bd7c4` / `IgnoreExistingUCRT` `0x3bd7e3` / `IgnoreExistingCollection` `0x3bd7f6` / `IgnoreExistingKeychainItems` `0x3bf0f1` | skip existing-item fast paths |
| `NetworkTimeoutInterval` `0x3bd80f` | `Invalid network timeout requested: %@` `ma:L16003` |
| `UseCellularBootstrapProxy` `0x3bd826` / `UseCellularOTAProxy` `0x3bd840` | `OTAActivationProxyHost` `0x3b809b` / `OTAActivationProxyPort` `0x3b80b2`, `copyCellularProxyDictionary` `0x3b8018`, `Failed to create Telephony client.` `0x3b8078` |
| `SOCKSProxyHost` `0x3b7dcb` / `SOCKSProxyPort` `0x3b7dda` / `NetworkProxyHost` `0x3b7d8e` / `NetworkProxyPort` `0x3b7d9f` | proxy config |
| `PromptForCredentials` `0x3bd854` | UI prompt *(inference)* |
| `DEPEnrolled` `0x3bd7d7` | DEP state — `DEPEnrollmentState` `ma:0x3be117`, `GetUCRTDEPEnrollmentStateRequest` `0x3bdaab`, `_kMADEPEnrollmentState` `0x442bed` |
| `sdcrtAttestation` `0x3bd892` | SDCRT attestation input |
| `scheduleCollectionForCurrentBuild` `0x3bd8b6` | queue in-field collection |
| `CanonicalizeDcrtOIDs` `0x3bd8d8` / `ValidateCriticalDcrtOIDs` `0x3bd8ed` | DCRT OID handling (`RequestedCertificateProperties` `0x3be720`) |
| `UseSystemKeychainSharediPadOnly` `0x3bd906` | keychain scope |
| `RebootAfterDeactivation` `0x3bd926` | reboot after `DeactivateRequest` |
| `SkipNetworkRequest` `0x3bf24b` (`_kMAOptionsBAASkipNetworkRequest` `0x4441b5`) | BAA offline mode |
| `UseXPC` `0x3bf279` | use XPC transport for sub-request *(inference)* |
| `DeleteExisting{DCRT,SDCRT,UCRT,PCRT}` `0x3bdeb4`–`0x3bdeee` | wipe-before-issue |
| `ManufacturingDataOverride` `0x3bde50` | mfg data override |
| `kMAIsInPalletUpdateModeOverride` `0x3bde94` | pallet-update mode |
| URL overrides (10 keys) | `0x3bdd7b`–`0x3bde36` — see §2 final row |
| Entitlement-gated | `com.apple.mobileactivationd.device-identifiers` `0x3bd21b`, `.spi` `0x3bd1e4`, `.eda` `0x3bd24a`, `.network-security-disabled` `0x3bd26a`, `com.apple.private.MobileGestalt.AllowedProtectedKeys` `0x3bd2a0`, `com.apple.security.attestation.access` `0x3bd2d5`, `com.apple.keystore.sik.access` `ma:0x3bd2fb` |

---

## §6 Observed device values (operator's own device — `analysis\device_lockdown.json`, 71 keys, **unredacted**)

| Key | Observed value |
|---|---|
| `ActivationState` | `Unactivated` |
| `ActivationStateAcknowledged` | `false` |
| `BrickState` | `true` |
| `SerialNumber` | `<DEVICE_SERIAL>` |
| `UniqueDeviceID` (UDID) | `<DEVICE_UDID>` |
| `UniqueChipID` (ECID) | `<ECID>` |
| `DieID` | `<ECID>` |
| `ChipID` | `33025` |
| `BoardId` | `12` |
| `CertID` | `<CERT_ID>` |
| `InternationalMobileEquipmentIdentity` (IMEI) | `<IMEI>` |
| `InternationalMobileEquipmentIdentity2` (IMEI2) | `<IMEI2>` |
| `MobileEquipmentIdentifier` (MEID) | `<MEID>` |
| `BasebandCertId` | `<CERT_ID>` |
| `BasebandChipID` | `938209` |
| `BasebandMasterKeyHash` | `1B41607650EBF11C6B39F41CB267DC64C121A9BCF44DBA5D28F55ACC86361BBA366554CD57B4C466055803E1EF81C870` |
| `BasebandSerialNumber` | `$hex <CHIP_SERIAL>` |
| `BasebandStatus` | `BBInfoAvailable` |
| `BasebandVersion` | `8.10.01` |
| `BasebandActivationTicketVersion` | `V2` |
| `BasebandKeyHashInformation` | `AKeyStatus=2`, `SKeyStatus=0`, `SKeyHash=00…00` (32 B zero) |
| `BasebandRegionSKU` | 64 B zero |
| `BluetoothAddress` | `<BLUETOOTH_ADDRESS>` |
| `WiFiAddress` | `<WIFI_ADDRESS>` |
| `EthernetAddress` | `<ETHERNET_ADDRESS>` |
| `ProductType` | `iPhone13,2` |
| `ProductVersion` | `27.2.1` |
| `HumanReadableProductVersionString` | `27.2.1` |
| `BuildVersion` | `24B156` |
| `DeviceClass` | `iPhone` |
| `ModelNumber` | `MJNP3` |
| `RegionInfo` | `KH/A` |
| `HardwareModel` | `D53gAP` |
| `HardwarePlatform` | `t8101` |
| `CPUArchitecture` | `arm64e` |
| `ProductName` | `iPhone OS` |
| `FirmwareVersion` | `mBoot-20457.42.5` |
| `FusingStatus` | `3` |
| `ProductionSOC` | `true` |
| `HasSiDP` | `true` |
| `TelephonyCapability` | `true` |
| `SIMStatus` | `kCTSIMSupportSIMStatusNotInserted` |
| `SIMTrayStatus` | `kCTSIMSupportSIMTrayInsertedNoSIM` |
| `kCTPostponementStatus` | `kCTPostponementStatusReady` |
| `kCTPostponementInfoServiceProvisioningState` | `false` |
| `SoftwareBehavior` | `$hex 1d020000000000000000000000000000` |
| `PkHash` | `$hex b87d05554b0994a844983d3962eac14a9178e83fadacd6a3b3e5f817b6ba0864e5e1ffe245cc1b88907d628b85364eb6` |
| `MLBSerialNumber` | `<MLB_SERIAL>` |
| `WirelessBoardSerialNumber` | `<WIRELESS_BOARD_SERIAL>` |
| `ChipSerialNo` | `$hex <CHIP_SERIAL>` |
| `DeviceName` | `iPhone` |
| `DeviceColor` | `1` |
| `UseRaptorCerts` | `true` |
| `PairRecordProtectionClass` | `4` |
| `PasswordProtected` | `false` |
| `ProtocolVersion` | `2` |
| `BootSessionID` | `<BOOT_SESSION_ID>` |
| `HostAttached` / `TrustedHostAttached` | `true` / `true` |
| `SupportedDeviceFamilies` | `[1]` |
| `CarrierBundleInfoArray` | `[]` |
| `MobileSubscriberCountryCode` / `…NetworkCode` | `""` / `""` |
| `SoftwareBundleVersion` | `""` |
| `TimeZone` / offset | `US/Pacific` / `-28800.0` |
| `TimeIntervalSince1970` | `1797003371.226076` |
| `PartitionType` | `GUID_partition_scheme` |
| `NonVolatileRAM.fm-activation-locked` | `$hex 594553` = **"YES"** |
| `NonVolatileRAM.fm-account-masked` | `$hex 6de280a2…69636c6f75642e636f6d` = "···.icloud.com" |
| `NonVolatileRAM.obliteration` | `$hex 4541435320446f6e65…` = "EACS Done @1710135062, Caller: N/A, Reason: Dismemberbar…" |

> Matches the field names the daemon validates (§3c): `SerialNumber`,
> `UniqueDeviceID`, `InternationalMobileEquipmentIdentity{,2}`,
> `MobileEquipmentIdentifier`, `ProductVersion`, `BuildVersion` are all present and
> non-empty; `BrickState=true` + `ActivationState=Unactivated` corresponds to the
> daemon's `BrickState` key (`ma:0x3bdd70`) and `Unactivated` state (`ma:0x3bd379`).

---

## §7 Master diagram

```
                    ┌──────────────────────────────────────────────────────────────┐
                    │  HOST (usbmux / lockdown protocol, ProtocolVersion=2)        │
                    │  pymobiledevice3 / Finder / iTunes                           │
                    │  commands: GetActivationState (ld:L3889), …                  │
                    └───────────────────────────┬──────────────────────────────────┘
                                                │ USB
                    ┌───────────────────────────▼──────────────────────────────────┐
                    │  /usr/libexec/lockdownd                                       │
                    │  • com.apple.private.MobileActivation (ld:L3888)              │
                    │  • notifications: com.apple.mobile.lockdown.requestreactivation│
                    │    (ld:L2819), .host_attached, .trust … (ld:L2821–L2831)      │
                    │  • embedded service plist (ld:L5428–L5438):                   │
                    │      Label: com.apple.mobileactivationd                       │
                    │      XPCServiceName: com.apple.mobileactivationd.lockdown     │
                    │      AllowUnactivatedService: true, UserName: mobile          │
                    └───────────────────────────┬──────────────────────────────────┘
                                                │ XPC  (com.apple.mobileactivationd.lockdown)
                    ┌───────────────────────────▼──────────────────────────────────┐
                    │  Setup.app  (/Applications/Setup.app/Setup)                   │
                    │  BuddyActivationEngine / BuddyActivationRecord                │
                    │  MAE{ActivateDevice, CopyActivationRecord, CreateActivation-  │
                    │  Request, CreateSessionRequest, GetActivationState}WithError   │
                    │  (setup:L16940–L16944)                                        │
                    └───────────────────────────┬──────────────────────────────────┘
                                                │ MobileActivation.framework (DSC stub,
                                                │  setup:L97 — no XPC names in Setup itself)
                    ┌───────────────────────────▼──────────────────────────────────┐
                    │  MobileActivationMigrator  (full *Request registry mstr:L319–│
                    │  L341; NSXPCConnection mig:L957) ──────────────┐             │
                    └───────────────────────────────────────────────┼─────────────┘
                                                                    │ NSXPCConnection
                                                                    │  "com.apple.mobileactivationd"
                                                                    │  "…mobileactivationd.lockdown"
                    ┌───────────────────────────────────────────────▼─────────────┐
                    │  /usr/libexec/mobileactivationd   (4,676,944 B, arm64e)      │
                    │  -[MobileActivationDaemon listener:shouldAcceptNewConnection:]│
                    │                                                              │
                    │  ① XPC IN                                                     │
                    │     26 *XPC messages        ma:L18311–L18337 (0x3c8202…)     │
                    │     23 *Request commands    ma:L16711–L16733 (0x3bd946…)     │
                    │     bridge server           com.apple.mobileactivationd.bridge│
                    │                                                              │
                    │  ② BUILD ActivationInfoXML                                    │
                    │     createActivationInfoWithCompletionBlock:  ma:L17867       │
                    │     GestaltHlpr copyDeviceInfo/copyDeviceIDInfo/copyRegulatory │
                    │     fields §3c/d  →  sub-dicts §3b                            │
                    │                                                              │
                    │  ③ HTTP OUT  (MANetworkServiceClientVersion, UA 0x3bc924)     │
                    │     albert.apple.com  /deviceservices/{deviceActivation,      │
                    │        session, certifySB, baseband, drmHandshake, ucertVend} │
                    │     tbsc.apple.com    /ingest/register, /oob/vend, /ucrt/vend2│
                    │     humb.apple.com    /humbug/{baa,vmbaa}                     │
                    │     init.itunes.apple.com/bag.xml?ix=5  (storebag → Splunk)   │
                    │     static.ips.apple.com/absinthe-cert/certificate.cer        │
                    │     raptor-dr.apple.com:8080/raptor/processor                 │
                    │     headers: X-Apple-Signature / X-Apple-Sig-Key / X-Apple-   │
                    │       AL-ID / X-Apple-Retry-After / X-Apple-Invalid-Reason /  │
                    │       x-iservice-token / x-jmet-serial / x-jmet-deviceid      │
                    │                                                              │
                    │  ④ VERIFY (device-side)  — chain of §4                        │
                    │     load_and_validate_activation_record → verify_activation_  │
                    │     record → verify_activation_record_certificates →          │
                    │     validateActivationDataSignature (CMS) → X509Chain* →      │
                    │     evaluate{UCRT,BAA,AppleSSL}Trust →                        │
                    │     SecPolicyCreateiPhoneActivation → device-key binding      │
                    │     anchors: 26 embedded PEMs (FINDINGS §7.2) — no privkeys    │
                    │                                                              │
                    │  ⑤ PERSIST                                                    │
                    │     /private/var/mobile/Library/mad/activation_records         │
                    │     data_ark.plist · keychain lockdown-identities             │
                    │     /private/var/hardware/{fcrt.pem,dcrt,sdcrt}               │
                    │                                                              │
                    │  ⑥ NOTIFY  com.apple.mobile.lockdown.{activation_state,       │
                    │            brick_state, activation_identity_changed}          │
                    │            (ma:0x3bd5df / 0x3bd60a / 0x3bd630)               │
                    └──────────────────────────────────────────────────────────────┘
                                        ▲
                    ┌───────────────────┴──────────────────────────────────────────┐
                    │  XPC ACTIVITIES (periodic, 86400 s — FINDINGS §6/§7)          │
                    │  com.apple.mobile.activation.{collection,ucrt_oob,dcrt_oob,   │
                    │      sdcrt_oob}_performed   (ma:0x3bd520–0x3bd5af)           │
                    │  com.apple.mobileactivationd.{UCRT,DCRT,SDCRT}.OOB[.Load-     │
                    │      Spreading]  (ma:0x3be9df–0x3bea82)                      │
                    └──────────────────────────────────────────────────────────────┘

  Device state feeding all of it (§6): ActivationState=Unactivated, BrickState=true,
  IMEI <IMEI> / IMEI2 <IMEI2>, ECID <ECID>,
  serial <DEVICE_SERIAL>, Build 24B156, fm-activation-locked=YES (NVRAM).
```
