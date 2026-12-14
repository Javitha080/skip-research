"""Scan dyld sub-caches in the SystemOS cryptex for Books/Store/iTunes strings.

Reports URLs, receipt/validation markers, URL-scheme handlers and XPC service
names with (file, offset). Offsets are real (streaming find over the file).

Usage: python dsc_books_scan.py [outfile]
"""
import re
import sys
import time

from dissect.apfs import APFS

DMG = r'D:\ios27\SystemOS_141-08646-234.dmg'

URL_RE = re.compile(rb'https?://[A-Za-z0-9\.\-_%/\\\?&=#\+~:]{4,200}')

MARKERS = [
    b'verifyReceipt', b'verifyReceiptV2', b'receipt-data', b'AppStoreReceipt',
    b'sharedSecret', b'passwordToken', b'originalTransactionId',
    b'SKPaymentTransaction', b'SKPaymentQueue', b'buyProduct',
    b'finishTransaction', b'restoreCompletedTransactions',
    b'itms-books', b'itms-apps', b'itms-itunes', b'music://' , b'books://',
    b'itms-booksservices', b'skpayment',
    b'FairPlay', b'fairplay', b'fpctx', b'FPContext',
    b'NSAllowsArbitraryLoads', b'NSAppTransportSecurity',
    b'SecTrustEvaluateWithError', b'SecTrustEvaluate(',
    b'SecTaskCreateWithAuditToken', b'SecTaskCreateFromSelf',
    b'unarchiveObjectWithData', b'NSKeyedUnarchiver',
    b'NSPropertyListSerialization',
    b'verifyOnline', b'validateRequest', b'checkStoreCredit',
    b'AMSProcess', b'AuthenticateRequest', b'bag', b'ITunesStore',
    b'XPCInterface', b'setupInterface',
]


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else r'analysis\dsc_books_hits.txt'
    fh = open(DMG, 'rb')
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in ('System', 'Library', 'Caches', 'com.apple.dyld'):
        node = node.get(part).inode

    files = []
    for de in node.iterdir():
        if not de.is_file():
            continue
        n = de.name
        if n.endswith('.symbols') or n.endswith('.atlas') or n.endswith('.77') \
           or n.endswith('.78') or n.endswith('.79') or n.endswith('.80'):
            continue
        files.append((n, de.inode))

    def key(item):
        n = item[0]
        if '.' not in n:
            return (0, 0)
        tail = n.rsplit('.', 1)[-1]
        if tail.isdigit():
            return (1, int(tail))
        return (9, 0)
    files.sort(key=key)
    print('scanning %d cache files' % len(files))

    urls = {}
    hits = []
    t0 = time.time()
    for name, inode in files:
        try:
            st = inode.open()
        except Exception as e:
            print('  skip %s: %s' % (name, e))
            continue
        pos = 0
        window = b''
        try:
            while True:
                chunk = st.read(8 << 20)
                if not chunk:
                    break
                buf = window + chunk
                base = pos - len(window)
                for m in URL_RE.finditer(buf):
                    u = m.group(0)
                    if u not in urls:
                        urls[u] = (name, base + m.start())
                for m in MARKERS:
                    i = 0
                    while True:
                        i = buf.find(m, i)
                        if i < 0:
                            break
                        hits.append((m, name, base + i))
                        i += 1
                window = buf[-256:]
                pos += len(chunk)
        except Exception as e:
            print('  !! read fail in %s at %d: %s' % (name, pos, type(e).__name__))
        st.close()
        print('  %-36s %d urls, %.1fs' % (name, len(urls), time.time() - t0))

    with open(out_path, 'w', encoding='utf-8', errors='replace') as out:
        out.write('=== URLs (%d) ===\n' % len(urls))
        for u in sorted(urls):
            n, off = urls[u]
            out.write('  %-120s  %s @%d\n' % (u.decode('latin1'), n, off))
        out.write('\n=== marker hits (%d) ===\n' % len(hits))
        for m, n, off in hits:
            out.write('  %-34s %s @%d\n' % (m.decode('latin1'), n, off))
    print('wrote %s (%d urls, %d hits)' % (out_path, len(urls), len(hits)))
    fh.close()


if __name__ == '__main__':
    sys.exit(main())
