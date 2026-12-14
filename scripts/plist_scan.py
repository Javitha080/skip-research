"""Dump URL schemes, ATS policy, queries-schemes from extracted Info.plists."""
import os
import plistlib
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else r'analysis\books_extract'

KEYS = [
    'CFBundleIdentifier', 'CFBundleVersion', 'CFBundleShortVersionString',
    'CFBundleURLTypes', 'LSApplicationQueriesSchemes', 'NSAppTransportSecurity',
    'NSExtension', 'NSUserActivityTypes', 'LSRequiresIPhoneOS',
    'UIBackgroundModes', 'com.apple.developer.associated-domains',
    'NSFaceIDUsageDescription', 'WKAppBoundDomains',
]


def walk(d):
    for dirpath, _, files in os.walk(d):
        for fn in files:
            if fn == 'Info.plist':
                p = os.path.join(dirpath, fn)
                yield p


for p in walk(ROOT):
    try:
        with open(p, 'rb') as f:
            pl = plistlib.load(f)
    except Exception as e:
        print('!! %s: %s' % (p, e))
        continue
    out = {k: pl.get(k) for k in KEYS if k in pl}
    if not out:
        continue
    print('=' * 76)
    print(p.replace(ROOT, ''))
    for k, v in out.items():
        print('  %s = %r' % (k, v))
