# iOS 27 -> 27.2.1 CVE catalog

Generated from Apple CSAF JSON only. Counts are entry counts per advisory; the three advisories share no CVE, so the union is the sum.

| Release | Advisory | Entries | Document version | Source SHA-256 |
|---|---|---|---|---|
| 27.0 | [APPLE-SA-149034](https://support.apple.com/en-us/149034) | 163 | 4 | `1ac13876dd9605fc…` |
| 27.2 | [APPLE-SA-149230](https://support.apple.com/en-us/149230) | 172 | 2 | `d9c9f988bb4f2fc2…` |
| 27.2.1 | [APPLE-SA-149715](https://support.apple.com/en-us/149715) | 9 | 1 | `641e054b98f299d7…` |

**Union: 344 CVEs.**

## Counts by component

| Component | CVEs | Caveat |
|---|---|---|
| Kernel | 41 | requires an existing kernel interface / code exec |
| WebKit | 30 | requires web content in a pre-activation web view (setup web sheet) or an app |
| ImageIO | 17 |  |
| AVEVideoEncoder | 11 |  |
| SceneKit | 10 |  |
| CoreMedia | 8 |  |
| Model I/O | 8 |  |
| FontParser | 7 |  |
| Bluetooth | 6 |  |
| Security | 6 | mostly app context; trust-bypass class marked separately |
| Wi-Fi | 6 |  |
| Apple Neural Engine | 5 |  |
| CoreAudio | 5 |  |
| CoreUI | 5 |  |
| Messages | 5 |  |
| Photos Storage | 5 |  |
| Siri | 5 |  |
| Accounts | 4 |  |
| AppleAVD | 4 |  |
| CoreGraphics | 4 |  |
| Spotlight | 4 |  |
| Accelerate Framework | 3 |  |
| App Intents | 3 |  |
| App Store | 3 |  |
| Apple Intelligence | 3 |  |
| Baseband | 3 |  |
| CloudKit | 3 |  |
| CoreText | 3 |  |
| Heimdal | 3 |  |
| Mail | 3 |  |
| MediaRemote | 3 |  |
| RealityKit | 3 |  |
| Shortcuts | 3 |  |
| Storage | 3 |  |
| Accessibility | 2 |  |
| Calendar | 2 |  |
| Core Bluetooth | 2 |  |
| CoreUtils | 2 |  |
| Foundation | 2 |  |
| HomeKit | 2 |  |
| IOKit | 2 |  |
| IOMobileFrameBuffer | 2 |  |
| MobileBackup | 2 |  |
| NetworkExtension | 2 |  |
| Power Management | 2 |  |
| Sandbox Profiles | 2 |  |
| SpringBoard | 2 |  |
| TCC | 2 |  |
| Telephony | 2 |  |
| WebKit Canvas | 2 |  |
| WebKit Process Model | 2 |  |
| WebRTC | 2 |  |
| copyfile | 2 |  |
| libarchive | 2 |  |
| APFS | 1 |  |
| AccessorySetupKit | 1 |  |
| AirPlay | 1 |  |
| Apple Account | 1 |  |
| AppleDouble | 1 |  |
| AppleKeyStore | 1 |  |
| Audio | 1 |  |
| AuthKit | 1 |  |
| Authentication Services | 1 |  |
| BackgroundAssets | 1 |  |
| Camera | 1 |  |
| ColorSync | 1 |  |
| Compression | 1 |  |
| Contacts | 1 |  |
| CoreML | 1 |  |
| CoreMotion | 1 |  |
| DesktopServices | 1 |  |
| DeviceCheck | 1 |  |
| Disk Images | 1 |  |
| File Bookmark | 1 |  |
| FileProvider | 1 |  |
| Files | 1 |  |
| Filters | 1 |  |
| Graphics | 1 |  |
| HFS | 1 |  |
| IOHIDFamily | 1 |  |
| IOStorageFamily | 1 |  |
| IOSurface | 1 |  |
| IOSurfaceAccelerator | 1 |  |
| Image Capture | 1 |  |
| LinkPresentation | 1 |  |
| Managed Configuration | 1 |  |
| Maps | 1 |  |
| MediaAnalysis | 1 |  |
| MobileAccessoryUpdater | 1 |  |
| MobileGestalt | 1 |  |
| Music | 1 |  |
| Quick Look | 1 |  |
| RawCamera | 1 |  |
| Reminders | 1 |  |
| ReplayKit | 1 |  |
| Safari | 1 |  |
| Safe Browsing | 1 |  |
| Safety Check | 1 |  |
| Sandbox | 1 |  |
| Screen Time | 1 |  |
| Siri Suggestions | 1 |  |
| Software Update | 1 |  |
| SwiftUI | 1 |  |
| Symptom Framework | 1 |  |
| Sync Services | 1 |  |
| System Preferences | 1 |  |
| TextKit | 1 |  |
| Thread | 1 |  |
| Time Zone | 1 |  |
| UIKit | 1 |  |
| USB | 1 |  |
| Wallet | 1 |  |
| Watch App | 1 |  |
| WebKit JavaScript Bindings | 1 |  |
| Wi-Fi Connectivity | 1 |  |
| XPC | 1 |  |
| brotli | 1 |  |
| exFAT | 1 |  |
| file_cmds | 1 |  |
| iCloud | 1 |  |
| iWork | 1 |  |
| mDNSResponder | 1 |  |
| rapportd | 1 |  |

## All entries

| CVE | Component | Fixed in | Impact | Primitive | Surface |
|---|---|---|---|---|---|
| CVE-2026-86882 | Accelerate Framework | 27.0 | Processing a maliciously crafted image may lead to unexpected process termination | unmapped | unmapped |
| CVE-2026-86918 | Accelerate Framework | 27.0 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-86971 | Accelerate Framework | 27.2 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-43664 | Accessibility | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-64761 | Accessibility | 27.0 | An app may be able to identify what other apps a user has installed | unmapped | unmapped |
| CVE-2026-84493 | AccessorySetupKit | 27.2 | A malicious app may be able to access Bluetooth without user consent | unmapped | bt-radio |
| CVE-2026-112446 | Accounts | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112612 | Accounts | 27.2 | An attacker with physical access to a trust-paired device may be able to read and write arbitrary files | unmapped | unmapped |
| CVE-2026-113898 | Accounts | 27.2 | A malicious application may be able to bypass Privacy preferences | unmapped | unmapped |
| CVE-2026-65404 | Accounts | 27.0 | A malicious application may be able to bypass Privacy preferences | unmapped | unmapped |
| CVE-2026-113968 | AirPlay | 27.2.1 | An attacker in Bluetooth range may be able to bypass the rate limit on pairing code attempts | unmapped | bt-radio, lan |
| CVE-2026-84523 | APFS | 27.0 | An app may be able to cause unexpected system termination or write kernel memory | unmapped | unmapped |
| CVE-2026-112692 | App Intents | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-113963 | App Intents | 27.2.1 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84582 | App Intents | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112690 | App Store | 27.2 | A remote attacker may be able to break out of the WebContent sandbox | web-sandbox-escape | setup-web |
| CVE-2026-113914 | App Store | 27.2 | An app may be able to access sensitive user data | web-sandbox-escape | setup-web |
| CVE-2026-86888 | App Store | 27.0 | A local app may be able to read a persistent account identifier | web-sandbox-escape | setup-web |
| CVE-2026-20683 | Apple Account | 27.0 | An app may be able to use the Sign In With Apple authentication flow to access the user's Apple Account | unmapped | unmapped |
| CVE-2026-86920 | Apple Intelligence | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86955 | Apple Intelligence | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86987 | Apple Intelligence | 27.2 | A remote attacker may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112696 | Apple Neural Engine | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | unmapped |
| CVE-2026-65408 | Apple Neural Engine | 27.0 | An app may be able to cause unexpected system termination | unmapped | unmapped |
| CVE-2026-84494 | Apple Neural Engine | 27.2 | An app may be able to cause unexpected system termination or write kernel memory | unmapped | unmapped |
| CVE-2026-84595 | Apple Neural Engine | 27.0 | An app may be able to cause unexpected system termination | unmapped | unmapped |
| CVE-2026-84634 | Apple Neural Engine | 27.0 | An app may be able to cause unexpected system termination or write kernel memory | unmapped | unmapped |
| CVE-2026-112415 | AppleAVD | 27.2 | An app may be able to cause unexpected system termination or corrupt process memory | unmapped | app-only |
| CVE-2026-112416 | AppleAVD | 27.2 | Processing a maliciously crafted video file may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112454 | AppleAVD | 27.2 | Processing a maliciously crafted video file may lead to unexpected app termination or corrupt process memory | unmapped | app-only |
| CVE-2026-65407 | AppleAVD | 27.0 | An app may be able to cause unexpected system termination | unmapped | app-only |
| CVE-2026-84519 | AppleDouble | 27.0 | Mounting a disk image with maliciously crafted files may lead to unexpected system termination | unmapped | unmapped |
| CVE-2026-84593 | AppleKeyStore | 27.0 | An app may be able to cause unexpected system termination | unmapped | unmapped |
| CVE-2026-112546 | Audio | 27.2 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-86905 | Authentication Services | 27.0 | An app may be able to delete credentials stored in Keychain | unmapped | unmapped |
| CVE-2026-84583 | AuthKit | 27.0 | A local app may be able to read a persistent account identifier | unmapped | unmapped |
| CVE-2026-112465 | AVEVideoEncoder | 27.2 | An app may be able to cause unexpected system termination or read kernel memory | unmapped | app-only |
| CVE-2026-112466 | AVEVideoEncoder | 27.2 | An app may be able to cause unexpected system termination or read kernel memory | unmapped | app-only |
| CVE-2026-112468 | AVEVideoEncoder | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | app-only |
| CVE-2026-112469 | AVEVideoEncoder | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | app-only |
| CVE-2026-112470 | AVEVideoEncoder | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | app-only |
| CVE-2026-112689 | AVEVideoEncoder | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | app-only |
| CVE-2026-112705 | AVEVideoEncoder | 27.2 | An app may be able to cause unexpected system termination | unmapped | app-only |
| CVE-2026-114025 | AVEVideoEncoder | 27.2 | A user may be able to cause unexpected app termination or arbitrary code execution | unmapped | app-only |
| CVE-2026-65410 | AVEVideoEncoder | 27.0 | An app may be able to cause unexpected system termination | unmapped | app-only |
| CVE-2026-84607 | AVEVideoEncoder | 27.0 | A sandboxed app may be able to execute arbitrary code with kernel privileges | unmapped | app-only |
| CVE-2026-84616 | AVEVideoEncoder | 27.0 | An app may be able to cause unexpected system termination | unmapped | app-only |
| CVE-2026-65406 | BackgroundAssets | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86879 | Baseband | 27.0 | A remote attacker may be able to cause a denial-of-service | baseband-dos | baseband-radio |
| CVE-2026-86885 | Baseband | 27.0 | An attacker in radio range may be able to cause unexpected system termination | baseband-dos | baseband-radio |
| CVE-2026-86963 | Baseband | 27.0 | An attacker in a privileged network position may be able to cause a denial-of-service | baseband-dos | baseband-radio |
| CVE-2026-112566 | Bluetooth | 27.2 | An attacker in physical proximity may be able to cause a denial-of-service | bt-rce/dos | bt-radio |
| CVE-2026-113906 | Bluetooth | 27.2 | An attacker in physical proximity may be able to cause a denial-of-service | bt-rce/dos | bt-radio |
| CVE-2026-113970 | Bluetooth | 27.2.1 | An attacker in Bluetooth range may be able to corrupt process memory | bt-rce/dos | bt-radio |
| CVE-2026-65414 | Bluetooth | 27.0 | A remote attacker may be able to cause unexpected app termination or arbitrary code execution | bt-rce/dos | bt-radio |
| CVE-2026-84560 | Bluetooth | 27.0 | An app may gain unauthorized access to Bluetooth | bt-rce/dos | bt-radio |
| CVE-2026-84613 | Bluetooth | 27.0 | An attacker in radio range may be able to cause unexpected system termination | bt-rce/dos | bt-radio |
| CVE-2026-111497 | brotli | 27.2.1 | Processing maliciously crafted input may lead to memory corruption | unmapped | unmapped |
| CVE-2026-112619 | Calendar | 27.2 | Processing a maliciously crafted calendar invitation may lead to memory corruption | unmapped | unmapped |
| CVE-2026-112678 | Calendar | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86878 | Camera | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112701 | CloudKit | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86893 | CloudKit | 27.0 | An app may be able to read device name | unmapped | unmapped |
| CVE-2026-86895 | CloudKit | 27.0 | A local app may be able to read a persistent account identifier | unmapped | unmapped |
| CVE-2026-86988 | ColorSync | 27.2 | Processing a maliciously crafted image may result in disclosure of process memory | unmapped | unmapped |
| CVE-2026-113910 | Compression | 27.2 | An app may be able to disclose kernel memory | unmapped | unmapped |
| CVE-2026-113908 | Contacts | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-65399 | copyfile | 27.0 | An archive may be able to bypass Gatekeeper | quarantine-bypass | app-only |
| CVE-2026-86966 | copyfile | 27.0 | An app may be able to modify protected parts of the file system | quarantine-bypass | app-only |
| CVE-2026-112608 | Core Bluetooth | 27.0 | Processing a maliciously crafted Bluetooth packet may result in disclosure of process memory | bt-rce | bt-radio |
| CVE-2026-86919 | Core Bluetooth | 27.0 | An attacker with a paired Bluetooth device may be able to execute arbitrary code | bt-rce | bt-radio |
| CVE-2026-112638 | CoreAudio | 27.2 | An attacker in radio range may be able to cause unexpected system termination | unmapped | app-only |
| CVE-2026-113907 | CoreAudio | 27.2 | An app may be able to cause unexpected system termination or corrupt process memory | unmapped | app-only |
| CVE-2026-113912 | CoreAudio | 27.2 | Processing a maliciously crafted media file may lead to unexpected app termination or corrupt process memory | unmapped | app-only |
| CVE-2026-86969 | CoreAudio | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | app-only |
| CVE-2026-86972 | CoreAudio | 27.2 | Processing a maliciously crafted audio file may lead to memory corruption | unmapped | app-only |
| CVE-2026-112610 | CoreGraphics | 27.2 | Processing a maliciously crafted PDF file may lead to memory corruption | unmapped | app-only |
| CVE-2026-112611 | CoreGraphics | 27.2 | Processing a maliciously crafted PDF file may lead to memory corruption | unmapped | app-only |
| CVE-2026-113950 | CoreGraphics | 27.2 | Processing a maliciously crafted font may lead to unexpected app termination or corrupt process memory | unmapped | app-only |
| CVE-2026-113954 | CoreGraphics | 27.2 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112688 | CoreMedia | 27.2 | Parsing a file may lead to an unexpected app termination or arbitrary code execution | sandbox-escape | app-only |
| CVE-2026-112706 | CoreMedia | 27.2 | An app may be able to access sensitive user data | sandbox-escape | app-only |
| CVE-2026-64752 | CoreMedia | 27.0 | Processing a maliciously crafted image may lead to arbitrary code execution | sandbox-escape | app-only |
| CVE-2026-65344 | CoreMedia | 27.0 | Processing a maliciously crafted video file may lead to unexpected app termination | sandbox-escape | app-only |
| CVE-2026-86876 | CoreMedia | 27.0 | A sandboxed process may be able to circumvent sandbox restrictions | sandbox-escape | app-only |
| CVE-2026-86913 | CoreMedia | 27.0 | Processing a maliciously crafted media file may lead to unexpected app termination or corrupt process memory | sandbox-escape | app-only |
| CVE-2026-86990 | CoreMedia | 27.2 | A malicious app may be able to access the camera without user permission | sandbox-escape | app-only |
| CVE-2026-86992 | CoreMedia | 27.2 | Processing a maliciously crafted video file may lead to unexpected app termination | sandbox-escape | app-only |
| CVE-2026-84624 | CoreML | 27.0 | A sandboxed app may be able to access restricted files | unmapped | unmapped |
| CVE-2026-43737 | CoreMotion | 27.0 | An app may be able to access motion data from headphones without user consent | unmapped | unmapped |
| CVE-2026-112656 | CoreText | 27.2 | Processing a maliciously crafted font may result in the disclosure of process memory | unmapped | app-only |
| CVE-2026-65412 | CoreText | 27.0 | Processing web content may lead to a denial-of-service | unmapped | app-only |
| CVE-2026-84596 | CoreText | 27.0 | Processing a maliciously crafted font may result in the disclosure of process memory | unmapped | app-only |
| CVE-2026-43738 | CoreUI | 27.0 | Processing a maliciously crafted asset catalog may result in disclosure of process memory | unmapped | unmapped |
| CVE-2026-84489 | CoreUI | 27.0 | An app may be able to cause a denial of service | unmapped | unmapped |
| CVE-2026-84511 | CoreUI | 27.0 | Processing a maliciously crafted asset catalog may lead to unexpected process termination | unmapped | unmapped |
| CVE-2026-84571 | CoreUI | 27.0 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-84575 | CoreUI | 27.0 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-113964 | CoreUtils | 27.2.1 | An attacker in Bluetooth range may be able to bypass the rate limit on pairing code attempts and pair with a device without user interaction | unmapped | unmapped |
| CVE-2026-113965 | CoreUtils | 27.2.1 | A malicious Bluetooth device may be able to establish a pairing without user interaction | unmapped | unmapped |
| CVE-2026-112662 | DesktopServices | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84612 | DeviceCheck | 27.0 | An app may be able to read persistent device identifiers | unmapped | unmapped |
| CVE-2026-84552 | Disk Images | 27.0 | An app may be able to cause unexpected system termination | unmapped | unmapped |
| CVE-2026-84510 | exFAT | 27.0 | Mounting a maliciously crafted volume may lead to unexpected system termination | unmapped | unmapped |
| CVE-2026-43785 | File Bookmark | 27.0 | An app may be able to modify a file it only had permission to read | unmapped | unmapped |
| CVE-2026-84534 | file_cmds | 27.0 | Extracting a maliciously crafted archive may allow an attacker to write arbitrary files | unmapped | unmapped |
| CVE-2026-113896 | FileProvider | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112618 | Files | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-43688 | Filters | 27.0 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-112432 | FontParser | 27.2 | An app may be able to access sensitive user data | unmapped | app-only |
| CVE-2026-112642 | FontParser | 27.2 | Processing a maliciously crafted font may result in the disclosure of process memory | unmapped | app-only |
| CVE-2026-112683 | FontParser | 27.2 | Processing a maliciously crafted font may lead to unexpected app termination or corrupt process memory | unmapped | app-only |
| CVE-2026-114026 | FontParser | 27.2 | Processing a maliciously crafted font may result in the disclosure of process memory | unmapped | app-only |
| CVE-2026-84524 | FontParser | 27.0 | Processing a maliciously crafted font file may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-84597 | FontParser | 27.0 | Processing a maliciously crafted font may result in the disclosure of process memory | unmapped | app-only |
| CVE-2026-86970 | FontParser | 27.2 | Processing a maliciously crafted font may result in the disclosure of process memory | unmapped | app-only |
| CVE-2026-65409 | Foundation | 27.0 | An app may be able to cause a denial of service | unmapped | unmapped |
| CVE-2026-86961 | Foundation | 27.0 | A malicious app may be able to break out of its sandbox | unmapped | unmapped |
| CVE-2026-84492 | Graphics | 27.0 | An app may be able to cause unexpected system termination | unmapped | unmapped |
| CVE-2026-112518 | Heimdal | 27.2 | An attacker in a privileged network position may be able to impersonate a Kerberos KDC | unmapped | unmapped |
| CVE-2026-84533 | Heimdal | 27.0 | An attacker in a privileged network position may be able to modify network traffic | unmapped | unmapped |
| CVE-2026-86942 | Heimdal | 27.0 | An app may be able to cause a denial-of-service | unmapped | unmapped |
| CVE-2026-112456 | HFS | 27.2 | Processing a maliciously crafted file may lead to heap corruption | unmapped | unmapped |
| CVE-2026-112596 | HomeKit | 27.2 | Processing a maliciously crafted video file may lead to unexpected system termination | unmapped | unmapped |
| CVE-2026-86978 | HomeKit | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84606 | iCloud | 27.0 | An app may be able to identify a user across reinstalls | unmapped | unmapped |
| CVE-2026-64756 | Image Capture | 27.0 | An app may be able to access user-sensitive data | unmapped | unmapped |
| CVE-2026-112488 | ImageIO | 27.2 | Processing a maliciously crafted image may corrupt process memory | unmapped | app-only |
| CVE-2026-112561 | ImageIO | 27.2 | Processing a maliciously crafted image may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-112571 | ImageIO | 27.2 | Processing a maliciously crafted image may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-112614 | ImageIO | 27.2 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112625 | ImageIO | 27.2 | Processing a maliciously crafted image may result in memory corruption | unmapped | app-only |
| CVE-2026-112627 | ImageIO | 27.2 | Processing a maliciously crafted image may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-112629 | ImageIO | 27.2 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112630 | ImageIO | 27.2 | Processing a maliciously crafted image may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-112632 | ImageIO | 27.2 | Processing a maliciously crafted image may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-112633 | ImageIO | 27.2 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112634 | ImageIO | 27.2 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-64750 | ImageIO | 27.0 | Processing a maliciously crafted image may result in memory corruption | unmapped | app-only |
| CVE-2026-64759 | ImageIO | 27.0 | Processing a maliciously crafted image may lead to arbitrary code execution | unmapped | app-only |
| CVE-2026-65395 | ImageIO | 27.0 | Processing a maliciously crafted image may result in memory corruption | unmapped | app-only |
| CVE-2026-84564 | ImageIO | 27.0 | Processing a maliciously crafted image may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-86954 | ImageIO | 27.0 | Processing a maliciously crafted image may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-86975 | ImageIO | 27.0 | Processing a maliciously crafted image may lead to unexpected process termination | unmapped | app-only |
| CVE-2026-112515 | IOHIDFamily | 27.2 | An attacker may be able to cause unexpected system termination or read kernel memory | unmapped | unmapped |
| CVE-2026-28969 | IOKit | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | usb-host, kernel-interface |
| CVE-2026-65385 | IOKit | 27.2 | A buffer overflow may result in memory corruption and unexpected app termination | kernel-rw/lpe | usb-host, kernel-interface |
| CVE-2026-112459 | IOMobileFrameBuffer | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | unmapped |
| CVE-2026-65398 | IOMobileFrameBuffer | 27.0 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | unmapped |
| CVE-2026-112554 | IOStorageFamily | 27.2 | An app may be able to cause unexpected system termination or read kernel memory | unmapped | unmapped |
| CVE-2026-112477 | IOSurface | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | unmapped | unmapped |
| CVE-2026-64760 | IOSurfaceAccelerator | 27.0 | An app may be able to leak sensitive kernel state | unmapped | unmapped |
| CVE-2026-65354 | iWork | 27.0 | A malicious app may be able to break out of its sandbox | unmapped | unmapped |
| CVE-2019-5598 | Kernel | 27.0 | A remote attacker may be able to bypass firewall rules | kernel-rw/lpe | kernel-interface |
| CVE-2026-112474 | Kernel | 27.2 | An app may be able to cause unexpected system termination or write kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-112476 | Kernel | 27.2 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-112501 | Kernel | 27.2 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-112507 | Kernel | 27.2 | An app may be able to cause unexpected system termination or write kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-112514 | Kernel | 27.2 | An attacker may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-112516 | Kernel | 27.2 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-112517 | Kernel | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-112576 | Kernel | 27.2 | An app may be able to cause unexpected changes to copy-on-write memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-112606 | Kernel | 27.2 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-112624 | Kernel | 27.2 | An app may be able to bypass Privacy preferences | kernel-rw/lpe | kernel-interface |
| CVE-2026-112665 | Kernel | 27.2 | An app may be able to determine kernel memory layout | kernel-rw/lpe | kernel-interface |
| CVE-2026-112679 | Kernel | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-112698 | Kernel | 27.2 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-113987 | Kernel | 27.2 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-28968 | Kernel | 27.0 | An app may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-43686 | Kernel | 27.0 | Connecting to a malicious NFS server may lead to kernel memory corruption | kernel-rw/lpe | kernel-interface |
| CVE-2026-43687 | Kernel | 27.0 | Connecting to a malicious NFS server may disclose kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-43689 | Kernel | 27.0 | A malicious app may be able to gain root privileges | kernel-rw/lpe | kernel-interface |
| CVE-2026-65350 | Kernel | 27.2 | An app may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-65358 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-65359 | Kernel | 27.0 | A local user may be able to cause unexpected system termination or read kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-65360 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-65377 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-65402 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-65405 | Kernel | 27.0 | An app may be able to determine kernel memory layout | kernel-rw/lpe | kernel-interface |
| CVE-2026-65415 | Kernel | 27.0 | A local user may be able to cause unexpected system termination or read kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84495 | Kernel | 27.2 | An app may be able to cause unexpected system termination or write kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84507 | Kernel | 27.0 | An app may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84521 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-84530 | Kernel | 27.0 | An app may be able to disclose kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84561 | Kernel | 27.0 | An app may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84566 | Kernel | 27.0 | A local attacker may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84599 | Kernel | 27.0 | An app may be able to cause unexpected system termination or corrupt kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84602 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-84622 | Kernel | 27.0 | An app with root privileges may be able to read uninitialized kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-84630 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-86903 | Kernel | 27.0 | An app may be able to disclose kernel memory | kernel-rw/lpe | kernel-interface |
| CVE-2026-86916 | Kernel | 27.0 | An app may be able to execute arbitrary code with kernel privileges | kernel-rw/lpe | kernel-interface |
| CVE-2026-86962 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-86964 | Kernel | 27.0 | An app may be able to cause unexpected system termination | kernel-rw/lpe | kernel-interface |
| CVE-2026-112522 | libarchive | 27.2 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-86870 | libarchive | 27.0 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112621 | LinkPresentation | 27.2 | Processing a maliciously crafted image may result in memory corruption | unmapped | unmapped |
| CVE-2026-112414 | Mail | 27.2 | Processing a maliciously crafted message may lead to a denial-of-service | unmapped | unmapped |
| CVE-2026-112500 | Mail | 27.2 | The user's original email address may be leaked when using the Hide My Email feature | unmapped | unmapped |
| CVE-2026-112671 | Mail | 27.2 | A remote attacker may be able to cause a denial-of-service | unmapped | unmapped |
| CVE-2026-86883 | Managed Configuration | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112707 | Maps | 27.2 | An app may be able to identify what other apps a user has installed | unmapped | unmapped |
| CVE-2026-112607 | mDNSResponder | 27.2 | A remote attacker may be able to leak memory | unmapped | unmapped |
| CVE-2026-113915 | MediaAnalysis | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112687 | MediaRemote | 27.2 | An attacker on the local network may be able to cause unexpected system termination or corrupt process memory | unmapped | unmapped |
| CVE-2026-84628 | MediaRemote | 27.0 | A sandboxed app may be able to access the System Keychain | unmapped | unmapped |
| CVE-2026-86880 | MediaRemote | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112682 | Messages | 27.2 | A remote attacker may be able to cause unexpected app termination | unmapped | unmapped |
| CVE-2026-113960 | Messages | 27.2.1 | A user added to an iMessage group may be able to access messages sent before they joined | unmapped | unmapped |
| CVE-2026-113961 | Messages | 27.2.1 | A remote attacker may be able to join an iMessage group chat and receive its messages | unmapped | unmapped |
| CVE-2026-114024 | Messages | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86959 | Messages | 27.0 | Processing a maliciously crafted image may lead to unexpected process termination | unmapped | unmapped |
| CVE-2026-86924 | MobileAccessoryUpdater | 27.0 | Connecting a malicious accessory may cause unexpected system termination | unmapped | unmapped |
| CVE-2026-65411 | MobileBackup | 27.0 | An app may be able to modify protected parts of the file system | file-rw | app-only |
| CVE-2026-84598 | MobileBackup | 27.0 | An attacker with physical access to a trust-paired device may be able to read and write arbitrary files | file-rw | app-only |
| CVE-2026-86989 | MobileGestalt | 27.2 | An app may be able to fingerprint the user | unmapped | unmapped |
| CVE-2026-112413 | Model I/O | 27.2 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112449 | Model I/O | 27.2 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-112461 | Model I/O | 27.2 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-112485 | Model I/O | 27.2 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-112486 | Model I/O | 27.2 | Processing a 3D model may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-112565 | Model I/O | 27.2 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-113953 | Model I/O | 27.2 | Processing a maliciously crafted USD file may lead to unexpected app termination | unmapped | app-only |
| CVE-2026-84497 | Model I/O | 27.0 | Opening a maliciously crafted file may lead to unexpected process termination | unmapped | app-only |
| CVE-2026-84615 | Music | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-43695 | NetworkExtension | 27.0 | An app may be able to access sensitive user data | unmapped | lan |
| CVE-2026-84626 | NetworkExtension | 27.0 | An app may be able to identify what other apps a user has installed | unmapped | lan |
| CVE-2026-112660 | Photos Storage | 27.2 | An app may be able to bypass certain Privacy preferences | unmapped | unmapped |
| CVE-2026-112676 | Photos Storage | 27.2 | An app may be able to access a user's Photos Library | unmapped | unmapped |
| CVE-2026-65397 | Photos Storage | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84491 | Photos Storage | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84629 | Photos Storage | 27.0 | An app may be able to fingerprint the user | unmapped | unmapped |
| CVE-2026-112681 | Power Management | 27.2 | An app may be able to fingerprint the user | unmapped | unmapped |
| CVE-2026-84623 | Power Management | 27.0 | An app may be able to fingerprint the device | unmapped | unmapped |
| CVE-2026-86925 | Quick Look | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-113969 | rapportd | 27.2.1 | An attacker on the same network may be able to bypass the rate limit on AirPlay pairing code attempts | unmapped | lan |
| CVE-2026-84627 | RawCamera | 27.0 | Processing a maliciously crafted image may lead to heap corruption | unmapped | unmapped |
| CVE-2026-112491 | RealityKit | 27.2 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-28966 | RealityKit | 27.0 | Processing a maliciously crafted file may lead to unexpected app termination | unmapped | unmapped |
| CVE-2026-84532 | RealityKit | 27.0 | Opening a maliciously crafted file may cause unexpected process termination or disclose process memory | unmapped | unmapped |
| CVE-2026-65403 | Reminders | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112547 | ReplayKit | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84518 | Safari | 27.0 | A malicious website may be able to determine what apps a user has installed | unmapped | unmapped |
| CVE-2026-86897 | Safe Browsing | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112609 | Safety Check | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84551 | Sandbox | 27.0 | An app may be able to bypass network restrictions | sandbox-escape | sandbox-kernel |
| CVE-2026-84603 | Sandbox Profiles | 27.0 | An app may be able to access sensitive user data | sandbox-info | sandbox-kernel |
| CVE-2026-84625 | Sandbox Profiles | 27.0 | An app may be able to fingerprint the user | sandbox-info | sandbox-kernel |
| CVE-2026-112423 | SceneKit | 27.2 | Processing a maliciously crafted file may lead to a denial-of-service or potentially disclose memory contents | unmapped | app-only |
| CVE-2026-112425 | SceneKit | 27.2 | Processing a 3D model may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-112464 | SceneKit | 27.2 | Processing a maliciously crafted file may lead to heap corruption | unmapped | app-only |
| CVE-2026-84487 | SceneKit | 27.0 | Processing a maliciously crafted file may result in disclosure of process memory | unmapped | app-only |
| CVE-2026-84526 | SceneKit | 27.0 | Processing a maliciously crafted 3D scene may lead to unexpected process termination | unmapped | app-only |
| CVE-2026-84546 | SceneKit | 27.0 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-84611 | SceneKit | 27.0 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-84620 | SceneKit | 27.0 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-84632 | SceneKit | 27.0 | Processing a maliciously crafted 3D model may lead to memory corruption | unmapped | app-only |
| CVE-2026-86991 | SceneKit | 27.2 | Processing a maliciously crafted file may lead to unexpected process termination | unmapped | app-only |
| CVE-2026-112616 | Screen Time | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112652 | Security | 27.2 | An malicious app may be able to bypass certificate validation | trust-bypass | cert-validation, lockdown-daemon |
| CVE-2026-113913 | Security | 27.2 | Processing web content may disclose sensitive information | trust-bypass | cert-validation, lockdown-daemon |
| CVE-2026-65363 | Security | 27.0 | An app may be able to break out of its sandbox | trust-bypass | cert-validation, lockdown-daemon |
| CVE-2026-84508 | Security | 27.0 | An app may be able to access protected user data | trust-bypass | cert-validation, lockdown-daemon |
| CVE-2026-84531 | Security | 27.0 | Processing maliciously crafted NTLM input may lead to unexpected app termination | trust-bypass | cert-validation, lockdown-daemon |
| CVE-2026-86881 | Security | 27.0 | An attacker with a compromised intermediate certificate authority may be able to issue certificates with arbitrary extended key usages | trust-bypass | cert-validation, lockdown-daemon |
| CVE-2026-112455 | Shortcuts | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112559 | Shortcuts | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84600 | Shortcuts | 27.0 | A malicious shortcut may be able to send messages without user confirmation | unmapped | unmapped |
| CVE-2026-112658 | Siri | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112685 | Siri | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84614 | Siri | 27.0 | An attacker with physical access may be able to access contacts from the lock screen | unmapped | unmapped |
| CVE-2026-86884 | Siri | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86921 | Siri | 27.0 | A local attacker may be able to overwrite restricted files | unmapped | unmapped |
| CVE-2026-86890 | Siri Suggestions | 27.0 | An attacker with physical access to a locked device may be able to view sensitive user information | unmapped | unmapped |
| CVE-2026-84609 | Software Update | 27.0 | An app may be able to modify protected system files | unmapped | unmapped |
| CVE-2022-26704 | Spotlight | 27.2 | An app may be able to gain elevated privileges | unmapped | unmapped |
| CVE-2026-112567 | Spotlight | 27.2 | A malicious application may be able to bypass Privacy preferences | unmapped | unmapped |
| CVE-2026-112628 | Spotlight | 27.2 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-84621 | Spotlight | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112646 | SpringBoard | 27.2 | An app may be able to cause unexpected system termination or corrupt process memory | unmapped | unmapped |
| CVE-2026-86892 | SpringBoard | 27.0 | An app may be able to cause a denial-of-service | unmapped | unmapped |
| CVE-2026-112487 | Storage | 27.2 | An app may be able to gain root privileges | rootfs-write | app-only |
| CVE-2026-65345 | Storage | 27.0 | An app may be able to access user-sensitive data | rootfs-write | app-only |
| CVE-2026-65348 | Storage | 27.0 | An app may be able to modify protected parts of the file system | rootfs-write | app-only |
| CVE-2026-112691 | SwiftUI | 27.2 | An app may be able to cause unexpected system termination | unmapped | unmapped |
| CVE-2026-84513 | Symptom Framework | 27.0 | A malicious application may be able to determine a user's current location | unmapped | unmapped |
| CVE-2026-86976 | Sync Services | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86968 | System Preferences | 27.2 | A malicious app may be able to access restricted system interfaces or launder launch attribution | unmapped | unmapped |
| CVE-2026-84527 | TCC | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-86886 | TCC | 27.0 | An app may be able to modify protected system files | unmapped | unmapped |
| CVE-2026-65329 | Telephony | 27.0 | An attacker in a privileged network position may be able to bypass IPSec authentication and intercept network traffic | unmapped | baseband-radio |
| CVE-2026-86977 | Telephony | 27.0 | An app may be able to initiate calls or send messages | unmapped | baseband-radio |
| CVE-2026-84605 | TextKit | 27.2 | An app may be able to read the device's name | unmapped | unmapped |
| CVE-2026-112595 | Thread | 27.2 | An attacker in physical proximity may be able to craft malicious network traffic to gain access to a Thread network | thread-join | thread-radio |
| CVE-2026-86887 | Time Zone | 27.0 | An app may be able to bypass certain Privacy preferences | unmapped | unmapped |
| CVE-2026-84594 | UIKit | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
| CVE-2026-112479 | USB | 27.2 | A malicious USB device may be able to cause unexpected system termination or read kernel memory | kernel-info/panic | usb-host |
| CVE-2026-84490 | Wallet | 27.0 | An attacker with physical access to a locked device may be able to bypass Digital ID authentication when iPhone Mirroring is active | unmapped | unmapped |
| CVE-2026-86904 | Watch App | 27.0 | An app may be able to track users across apps and websites without permission | unmapped | unmapped |
| CVE-2026-112599 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process crash | web-rce | setup-web |
| CVE-2026-112615 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-112623 | WebKit | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | web-rce | setup-web |
| CVE-2026-112640 | WebKit | 27.2 | Processing maliciously crafted web content may lead to memory corruption | web-rce | setup-web |
| CVE-2026-112651 | WebKit | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | web-rce | setup-web |
| CVE-2026-112653 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-112654 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-112655 | WebKit | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | web-rce | setup-web |
| CVE-2026-112659 | WebKit | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | web-rce | setup-web |
| CVE-2026-112666 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-112669 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected Safari crash | web-rce | setup-web |
| CVE-2026-112673 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-112680 | WebKit | 27.2 | Processing maliciously crafted web content may result in the disclosure of process memory | web-rce | setup-web |
| CVE-2026-112684 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process crash | web-rce | setup-web |
| CVE-2026-112686 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-112693 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected Safari crash | web-rce | setup-web |
| CVE-2026-112695 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-112697 | WebKit | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | web-rce | setup-web |
| CVE-2026-112699 | WebKit | 27.2 | Processing maliciously crafted web content may result in the disclosure of process memory | web-rce | setup-web |
| CVE-2026-113903 | WebKit | 27.2 | Processing maliciously crafted web content may lead to unexpected memory modification | web-rce | setup-web |
| CVE-2026-113904 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process crash | web-rce | setup-web |
| CVE-2026-113949 | WebKit | 27.2 | Processing maliciously crafted web content may lead to memory corruption | web-rce | setup-web |
| CVE-2026-113952 | WebKit | 27.2 | A website may be able to use a media format that should be restricted in Lockdown Mode | web-rce | setup-web |
| CVE-2026-64753 | WebKit | 27.0 | Processing maliciously crafted web content may disclose sensitive user information | web-rce | setup-web |
| CVE-2026-84635 | WebKit | 27.0 | Processing maliciously crafted web content may lead to an unexpected process termination | web-rce | setup-web |
| CVE-2026-86898 | WebKit | 27.0 | Opening a maliciously crafted webarchive file may lead to universal cross-site scripting | web-rce | setup-web |
| CVE-2026-86922 | WebKit | 27.0 | Processing maliciously crafted web content may lead to arbitrary code execution | web-rce | setup-web |
| CVE-2026-86974 | WebKit | 27.2 | Processing maliciously crafted web content may lead to memory corruption | web-rce | setup-web |
| CVE-2026-86985 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected process crash | web-rce | setup-web |
| CVE-2026-86986 | WebKit | 27.2 | Processing maliciously crafted web content may lead to an unexpected Safari crash | web-rce | setup-web |
| CVE-2026-112637 | WebKit Canvas | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | web-uaf | setup-web |
| CVE-2026-64718 | WebKit Canvas | 27.0 | Processing maliciously crafted web content may lead to an unexpected Safari crash | web-uaf | setup-web |
| CVE-2026-112626 | WebKit JavaScript Bindings | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | unmapped | unmapped |
| CVE-2026-112639 | WebKit Process Model | 27.2 | Processing maliciously crafted web content may lead to arbitrary code execution | web-sandbox-escape | setup-web |
| CVE-2026-113897 | WebKit Process Model | 27.2 | A remote attacker may be able to break out of Web Content sandbox | web-sandbox-escape | setup-web |
| CVE-2026-113901 | WebRTC | 27.2 | Processing maliciously crafted web content may lead to an unexpected process crash | unmapped | unmapped |
| CVE-2026-86973 | WebRTC | 27.2 | Processing maliciously crafted web content may lead to an unexpected process crash | unmapped | unmapped |
| CVE-2026-112620 | Wi-Fi | 27.2 | An attacker in a privileged network position may be able to cause a denial-of-service | wifi-rce/dos | wifi-frame |
| CVE-2026-112622 | Wi-Fi | 27.2 | An attacker in radio range may be able to cause unexpected system termination | wifi-rce/dos | wifi-frame |
| CVE-2026-113909 | Wi-Fi | 27.2 | An attacker in physical proximity may be able to corrupt process memory | wifi-rce/dos | wifi-frame |
| CVE-2026-43674 | Wi-Fi | 27.0 | An attacker with physical access to an unlocked device may be able to view Wi-Fi passwords without authentication | wifi-rce/dos | wifi-frame |
| CVE-2026-86953 | Wi-Fi | 27.0 | An attacker in physical proximity may be able to cause a denial-of-service | wifi-rce/dos | wifi-frame |
| CVE-2026-86957 | Wi-Fi | 27.0 | An attacker in wireless proximity may be able to cause unexpected system termination | wifi-rce/dos | wifi-frame |
| CVE-2026-84636 | Wi-Fi Connectivity | 27.0 | An app may be able to access sensitive user data | wifi-info | wifi-frame |
| CVE-2026-84617 | XPC | 27.0 | An app may be able to access sensitive user data | unmapped | unmapped |
