import re, sys

LISTING = r"analysis\rootfs_listing.txt"
pats = [
    r"^- /usr/libexec/[A-Za-z0-9_]*(store|Store|book|Book|fairplay|FairPlay|account|Account|ams|AMS|purchase|Purchase|media|Media)[A-Za-z0-9_]* size=",
    r"^- /(private/var/staged_system_apps|Applications)/[^ ]+/(Books|MobileStore|AppStore|Music|Podcasts|StoreKitUI[A-Za-z]*) size=",
    r"^- /System/Library/PrivateFrameworks/(iTunesStore|StoreKitUI|AppStoreDaemon|StoreServices|BookDataStore|BookLibraryCore|BookFoundation|BookLibrary|BookUtility|BookCoverUtility|MediaServicesBroker|AppleMediaServices|iTunesCloud|StoreBookkeeper|AppStoreKit|AppStoreComponents|MobileStoreUI|GameStoreKit)\.framework/(Support/)?[A-Za-z0-9_]+ size=",
    r"^- /System/Library/Frameworks/StoreKit\.framework/(Support/)?[A-Za-z0-9_]+ size=",
    r"^- /usr/lib/(lib|iStore|FairPlay|MobileGestalt)[A-Za-z0-9_.-]* size=",
    r"^l /(private/var/staged_system_apps|Applications|System)/[^ ]*(Books|Store|iTunes|FairPlay|Account)[^ ]* -> ",
    r"^- /System/Library/PrivateFrameworks/[^ ]*\.framework/Support/[A-Za-z0-9_]+ size=",
    r"^- /usr/libexec/(appstored|storekitd|itunesstored|accountsd|amsaccountsd|bookassetd|bookdatastored|fairplayd|fairplaydeviceidentityd|mediaparserd|deferredmediad) size=",
    r"^- /System/Library/CoreServices/iTunesStoreURLPatterns.plist",
]
rx = [re.compile(p) for p in pats]
seen = set()
with open(LISTING, encoding='utf-8', errors='replace') as f:
    for line in f:
        for r in rx:
            if r.search(line):
                s = line.rstrip()
                if s not in seen:
                    seen.add(s)
                    print(s)
                break
print('(%d)' % len(seen))
