# Activation UI Map — iOS 27.2.1 (24B156), iPhone13,2/iPhone13,3

Sources: `analysis\maps\applications_list.txt` (216 unique `/Applications`
entries), `rootfs_listing.txt` (4,778 `/Applications` entries incl. all
`.appex` extensions), `analysis\maps\setup_all.txt` (Setup.app strings,
903 KB), TrustMe.app Info.plist + binary strings (extracted to
`analysis\rootfs_extract\Applications\TrustMe.app`), FINDINGS §5 (service
table) and §8 (runtime evidence).

## 1. Setup (onboarding) flow

`/Applications/Setup.app` (iPhoneSetup), `SBIsLaunchableDuringSetup=true`,
drives the activation UI. Frameworks it links (load-path order in its
binary):

| Framework | Role in setup |
|---|---|
| SetupAssistant / SetupAssistantPane / SetupAssistantPaneUI / SetupAssistantSupportUI | main buddy flow (panes, navigation) |
| MobileActivation.framework | calls mobileactivationd for activation state / createActivationInfo |
| MobileWiFi / CoreWiFi | Wi-Fi pane (`wifid: "Setup is not completed"` live pre-activation) |
| CellularPlanManager + SIMSetupUI* | eSIM/SIM pane |
| VisualPairing | device-to-device setup pairing |
| ProximityAppleIDSetupUI | Apple ID via proximity |
| SiriSetup | Siri opt-in pane |
| MobileStoreDemoSetupUI | demo-unit mode |

Activation-relevant strings in Setup.app: `softlink` entries for
MobileStoreDemoSetupUI and ProximityAppleIDSetupUI; the binary links
MobileActivation before the Wi-Fi pane — i.e. activation runs *inside* the
Setup flow, and `wifid`/SpringBoard both report "Setup is not completed"
while Unactivated (live log).

## 2. Remote-alert / view-service UI layer (216 apps)

Activation-adjacent view services (full categorized list in
`applications_list.txt`):

**Auth / trust (16):** `TrustMe.app`, `AuthKitUIService.app`,
`AMSUIAuthenticationViewService.app`, `AccountAuthenticationDialog.app`,
`AppSSOUIService.app`, `AuthenticationServicesUI.app`,
`AuthorizationPromptService.app`, `LocalAuthenticationUIService.app`,
`CredentialSharingUIViewService.app`, `SubcredentialUIService.app`,
`TrustInsightsUIService.app`, `FamilyControlsAuthenticationUI.app`,
`AccessoryNotificationsSourceSelection.app`, `AccessorySetupUI.app`,
`CTCarrierSpaceAuth.app`, `SLYahooAuth.app`.

**Setup / identity (12):** `Setup.app`, `AppleIDSetupUIService.app`,
`NewDeviceSetupUIService.app`, `Transfer to Android.app`,
`CompanionSetup.app`, `CarPlaySetup.app`, `CheckerBoardRemoteSetup.app`,
`FMDMagSafeSetupRemoteUI.app`, `GuestUserHandoverSetup.app`,
`SIMSetupUIBannerServiceApp.app`, `SIMSetupUIService.app`,
`TVSetupUIService.app`.

**Payment / wallet (3):** `ServicesPaymentAngel.app`,
`RemotePaymentPassActionsService.app`, `AppleCashStickerPackHost.app`.

**Media/store UI (14+):** `AMSEngagementViewService.app`,
`MobileStoreUI`-family, `BrowserKitViewService.app`,
`BusinessChatViewService.app`, `EventViewService.app`,
`LimitedAccessPromptView.app`, `MusicRecognition.app`, etc.

**System view services (bulk of the 216):** every `*.app` whose bundle id
is `com.apple.uikit.viewservice.*` — the RemoteAlert/`UIViewService`
machinery (`UIViewServiceUsesNSXPCConnection=true` in Info.plists),
launched by `backboardd`/SpringBoard over XPC when a privileged process
needs modal UI (permission prompts, login sheets, trust dialogs).

## 3. TrustMe.app — trust-certificate confirmation UI

Extracted from rootfs (`analysis\rootfs_extract\Applications\TrustMe.app`):

- Bundle id `com.apple.TrustMe`, executable `TrustMe` (89,952 B),
  view service id `com.apple.uikit.viewservice.com.apple.TrustMe`,
  mach-service `com.apple.certui.actual`,
  `SBIsLaunchableDuringSetup=true`, `UIViewServiceUsesNSXPCConnection=true`,
  `SBAppTags=["hidden"]`, orientations all four, build `24B104` / Xcode
  `27.2` (internal iphoneos SDK), dev region `27A225b`.
- Function: the **user-approval UI for certificates / TLS trust
  decisions** (CertUI-based) — e.g. the dialog shown when a profile or
  https endpoint presents an untrusted/expired chain. Its host mach
  service `com.apple.certui.actual` is the receiving end of the
  `certui`/TrustUI XPC pair.
- Activation relevance: **none directly** — it never touches
  MobileActivation. It *is* part of the trust surface an attacker would
  want to suppress or spoof during a MITM (see keys_map §1: `albert` is
  pinned, so a forged chain would be rejected before any UI appears).

## 4. Entitlements gating UI (from FINDINGS §7.3)

- All view services are launchable only by their entitled hosts; UI for
  activation-state errors is rendered by Setup.app / SpringBoard, not by
  mobileactivationd itself (daemon is headless — see §5 of FINDINGS.md).
- `TrustMe` mach service `com.apple.certui.actual` reachable only by
  entitled clients (com.apple.certui).
- The pre-activation UI-visible services from §5 (insecure_notification_
  proxy, preboardservice_v2, diagnostics_relay) exist so Setup can show
  progress/pairing dialogs before activation completes.

## 5. Verdict

The activation UI is a conventional remote-alert/view-service stack:
Setup.app owns the flow, MobileActivation.framework supplies state, and
TrustMe handles trust-certificate prompts. No UI-level activation bug was
found: no ungated view service exposes activation controls, TrustMe does
not talk to mobileactivationd, and the pre-activation service surface
(§5) is intentionally UI-support only. Combined with the daemon-side
entitlement gates (§7.3/§8.4), there is **no UI path to skip or alter
activation state**.
