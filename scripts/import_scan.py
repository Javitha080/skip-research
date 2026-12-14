"""Batch import scan over extracted Books/Store Mach-Os.

Flags unsafe C primitives, unarchiving sinks, trust-evaluation variants and
peer-identity helpers. Uses macho_info.parse/symtab_imports (fast, no rizin).

Usage: python import_scan.py [root-dir]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import macho_info  # noqa: E402

ROOT = sys.argv[1] if len(sys.argv) > 1 else r'analysis\books_extract'

INTEREST = {
    'unsafe-c': [
        'strcpy', '_strcpy', 'strncpy', 'strcat', 'stpcpy', 'strlcat',
        'sprintf', '_sprintf', 'vsprintf', 'gets', 'scanf', 'fscanf', 'sscanf',
        'memcpy', 'memmove', 'bcopy', 'wcscpy',
        '__strcpy_chk', '__strcat_chk', '__sprintf_chk', '__memcpy_chk',
        '__strncpy_chk', '__snprintf_chk',
    ],
    'unarchive': [
        'unarchiveObjectWithData', 'unarchiveTopLevelObjectWithData',
        'NSKeyedUnarchiver', 'unarchiveObjectWithFile',
        '_NSKeyedUnarchiveFromData',
    ],
    'plist-json': [
        'NSPropertyListSerialization', 'propertyListWithData',
        'NSJSONSerialization', 'JSONObjectWithData',
    ],
    'process': ['system', 'popen', 'execve', 'execle', 'execl', 'posix_spawn',
                'dlopen', 'dlsym'],
    'trust': ['SecTrustEvaluate', 'SecTrustEvaluateWithError',
              'SecTrustSetAnchorCertificates', 'SecTrustSetAnchorCertificatesOnly',
              'SecTrustSetPolicies', 'SecCertificateCreateWithData'],
    'peer-id': ['SecTaskCreateWithAuditToken', 'SecTaskCreateFromSelf',
                'SecTaskCopyValueForEntitlement', 'audit_token_for_pid',
                'xpc_connection_get_audit_token', 'xpc_connection_get_euid',
                'xpc_connection_get_pid', 'SecCodeCreateWithAuditToken'],
    'url': ['CFURLCreateWithFileSystemPath', 'CFURLCreateWithString',
            'CFURLGetFileSystemRepresentation', 'fileURLWithPath',
            'URLWithString', 'openURL', 'openSensitiveURL'],
    'path': ['stringByAppendingPathComponent', 'stringByAppendingString',
             'realpath', 'getattrlist', 'renamex_np', 'rename'],
}


def main():
    rows = []
    for dirpath, _, files in os.walk(ROOT):
        for fn in files:
            p = os.path.join(dirpath, fn)
            try:
                if open(p, 'rb').read(4) != b'\xcf\xfa\xed\xfe':
                    continue
            except Exception:
                continue
            r = macho_info.parse(p)
            if not r:
                continue
            d, segs, symtab, dyld_info, dylibs, uuid = r
            ext, und = macho_info.symtab_imports(d, symtab)
            names = ext | und
            canary = any('__stack_chk_fail' in n for n in names)
            hits = {}
            for cat, pats in INTEREST.items():
                got = set()
                for n in names:
                    for pat in pats:
                        if pat in n:
                            got.add(n)
                            break
                if got:
                    hits[cat] = sorted(got)
            rows.append((p.replace(ROOT, ''), canary, hits, len(names)))

    for rel, canary, hits, n in sorted(rows):
        print('=' * 76)
        print('%s  (%d imports, stack_canary=%s)' % (rel, n, canary))
        for cat in INTEREST:
            if cat in hits:
                print('  [%s]' % cat)
                for h in hits[cat]:
                    print('      %s' % h)


if __name__ == '__main__':
    main()
