import re

LISTING = r"analysis\rootfs_listing.txt"
targets = [
    "/private/var/staged_system_apps/Books.app/Frameworks/",
    "/private/var/staged_system_apps/Books.app/PlugIns/",
    "/private/var/staged_system_apps/MobileStore.app/",
    "/private/var/staged_system_apps/Music.app/Frameworks/",
    "/private/var/staged_system_apps/Podcasts.app/Frameworks/",
    "/Applications/StoreKitUIService.app/",
    "/Applications/StoreKitUISceneService.app/",
    "/System/Library/PrivateFrameworks/StoreKitUI.framework/",
    "/System/Library/PrivateFrameworks/MobileStoreUI.framework/",
    "/System/Library/PrivateFrameworks/iTunesStoreUI.framework/",
    "/System/Library/PrivateFrameworks/AppStoreKit.framework/",
    "/System/Library/PrivateFrameworks/BookLibraryCore.framework/",
    "/System/Library/PrivateFrameworks/BookLibrary.framework/",
    "/System/Library/PrivateFrameworks/BookFoundation.framework/",
    "/System/Library/PrivateFrameworks/BookUtility.framework/",
    "/System/Library/PrivateFrameworks/BookDataStore.framework/",
    "/System/Library/PrivateFrameworks/StoreServices.framework/",
    "/System/Library/PrivateFrameworks/StoreBookkeeper.framework/",
    "/System/Library/PrivateFrameworks/AppleMediaServices.framework/",
    "/System/Library/PrivateFrameworks/AppStoreDaemon.framework/",
    "/System/Library/PrivateFrameworks/iTunesCloud.framework/",
    "/System/Library/PrivateFrameworks/AskPermission.framework/",
]
# a "binary" is a file whose name has no dot and is directly under a .appex/.framework/.bundle/.app
rx = re.compile(r'^- (/[^ ]+?)((?:\.appex|\.framework|\.bundle|\.app|\.xpc)/([A-Za-z0-9_]+)) size=(\d+)')
with open(LISTING, encoding='utf-8', errors='replace') as f:
    for line in f:
        m = rx.match(line)
        if not m:
            continue
        full = m.group(1) + m.group(2)
        if not any(full.startswith(t) for t in targets):
            continue
        leaf = m.group(3)
        if '.' in leaf or leaf in ('Info', 'PkgInfo', 'CodeResources'):
            continue
        print('%10s  %s' % (m.group(4), full))
