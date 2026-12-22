#!/usr/bin/env python3
"""Generate THIRD-PARTY-NOTICES.md from the LICENSE/NOTICE files that are
actually tracked in git.

Re-run whenever a vendored project is added or removed:

    python scripts/gen_third_party_notices.py

The inventory it produces is what the license obligations attach to: each
entry records the path, the upstream project, the license that governs it,
and the copyright or notice text the license requires to travel with it.
"""
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(REPO, 'THIRD-PARTY-NOTICES.md')

LICENSE_FILE = re.compile(r'(^|/)(LICENSE|LICENCE|COPYING|NOTICE)(\.|[^/]*$)', re.I)

# Directories that are this repository's own work, not vendored projects.
OWN = {'scripts', 'docs', 'analysis', 'lab', 'poc', '.github', 'manifests',
       'research', 'artifacts', 'cve'}

# Projects whose license constrains how this repository as a whole may be
# used, as opposed to merely requiring that their own text travel with them.
# These are surfaced prominently rather than buried in the inventory table,
# because the obligation attaches to the repository, not to the file.
RESTRICTIONS = {
    'appleservices-family-private-master': {
        'license': 'PolyForm Noncommercial License 1.0.0',
        'obligation':
            'Redistribution is permitted, but the software may only be used '
            '**noncommercially**. The required notice '
            '`Copyright (c) 2026 wangshen233 and contributors` must stay with it.',
        'action':
            'Remove this directory before this repository feeds anything '
            'commercial. It is an unmodified clone and can be re-fetched from '
            'upstream, so removal costs nothing.',
    },
    'poc/iOS27-Research-Exploits-main': {
        'license': 'custom "educational use" notice (SKVLENT, 2026)',
        'obligation':
            'Permits forking and adapting **with the notice kept intact**. '
            'Explicitly forbids republishing as your own work, removing the '
            'attribution, or presenting the PoCs as a working exploit chain, '
            'a jailbreak, or a vulnerability disclosure.',
        'action':
            'Keep the LICENSE file verbatim, keep the SKVLENT attribution, and '
            'do not reframe these PoCs as a working chain anywhere in this '
            'repository.',
    },
}

DETECT = [
    # Order matters: MPL-2.0's text references the GPL for compatibility, so
    # it has to be matched before any GPL pattern or it is mis-detected.
    (r'PolyForm Noncommercial License 1\.0\.0', 'PolyForm-Noncommercial-1.0.0'),
    (r'Mozilla Public License Version 2\.0', 'MPL-2.0'),
    (r'CC0 1\.0 Universal', 'CC0-1.0'),
    (r'Creative Commons', 'Creative Commons (variant in file)'),
    (r'GNU AFFERO GENERAL PUBLIC LICENSE', 'AGPL'),
    (r'GNU GENERAL PUBLIC LICENSE\s*\n?\s*Version 3', 'GPL-3.0'),
    (r'GNU GENERAL PUBLIC LICENSE\s*\n?\s*Version 2', 'GPL-2.0'),
    (r'GNU GENERAL PUBLIC LICENSE', 'GPL (version not stated)'),
    (r'GNU LESSER GENERAL PUBLIC LICENSE', 'LGPL'),
    (r'Apache License,?\s*Version 2\.0', 'Apache-2.0'),
    (r'Apache License', 'Apache-2.0'),
    (r'MIT License|The MIT License \(MIT\)|MIT No Attribution', 'MIT'),
    (r'BSD 3-Clause License|Redistribution and use in source and binary forms',
     'BSD'),
    (r'ISC License', 'ISC'),
    (r'MIT Licence', 'MIT'),
]


def tracked_files():
    out = subprocess.run(['git', '-C', REPO, 'ls-files'],
                         capture_output=True, text=True, check=True)
    return [l for l in out.stdout.splitlines() if l]


def detect_license(text):
    for pattern, name in DETECT:
        if re.search(pattern, text, re.I):
            return name
    return 'custom / see file'


def first_meaningful(text, limit=3):
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith('<http') and not s.startswith('===='):
            return s
    return ''


def copyright_lines(text, limit=3):
    hits = []
    for line in text.splitlines():
        if re.search(r'copyright|©|\(c\)', line, re.I):
            s = line.strip()
            if s and s not in hits:
                hits.append(s)
        if len(hits) >= limit:
            break
    return hits


def upstream_of(path):
    """Map a license file path to the vendored project directory it belongs to."""
    parts = path.split('/')
    # research/ and artifacts/ nest one level deeper than poc/: the project
    # root is the third segment, e.g.
    # research/ios-27-sandbox/hotd0g-main/hotd0g-main/LICENSE -> .../hotd0g-main
    if parts[0] in ('research', 'artifacts'):
        return '/'.join(parts[:3]) if len(parts) >= 3 else parts[0]
    if len(parts) >= 2 and parts[0] in OWN and parts[1] not in OWN:
        # e.g. poc/record11-main/record11-main/LICENSE -> poc/record11-main
        return '/'.join(parts[:2])
    if len(parts) >= 2 and parts[0] not in OWN:
        # e.g. ghostunnel-master/ghostunnel-master/vendor/.../LICENSE
        # vendor trees belong to the top-level project
        if 'vendor' in parts:
            return parts[0]
        return parts[0] if parts[1] == parts[0].removesuffix('-main') or True else parts[0]
    return parts[0]


def main():
    files = [f for f in tracked_files() if LICENSE_FILE.search(f)]
    if not files:
        print('no tracked LICENSE/NOTICE files found', file=sys.stderr)
        return 1

    rows = []
    for path in files:
        full = os.path.join(REPO, path)
        try:
            with open(full, encoding='utf-8', errors='replace') as fh:
                head = fh.read(4000)
        except OSError:
            continue
        is_notice = os.path.basename(path).upper().startswith('NOTICE')
        rows.append({
            'path': path,
            'project': upstream_of(path),
            'license': 'NOTICE file (attribution text)' if is_notice
                       else detect_license(head),
            'notice': copyright_lines(head)[0] if copyright_lines(head) else '',
            'kind': 'notice' if is_notice else 'license',
        })

    # one row per (project, license) for licences; notices listed separately
    lic = sorted([r for r in rows if r['kind'] == 'license'],
                 key=lambda r: (r['project'].lower(), r['path'].lower()))
    ntc = sorted([r for r in rows if r['kind'] == 'notice'],
                 key=lambda r: r['path'].lower())

    by_project = {}
    for r in lic:
        by_project.setdefault(r['project'], []).append(r)

    lines = [
        '# Third-party notices',
        '',
        'Generated by `scripts/gen_third_party_notices.py` from the `LICENSE`,',
        '`COPYING` and `NOTICE` files tracked in this repository. Re-run it after',
        'adding or removing a vendored project.',
        '',
        'None of the material below is covered by this repository\'s own',
        '`LICENSE`. Each project is governed by the license recorded here and',
        'that license must be honoured as written -- including copyleft terms',
        '(GPL, MPL-2.0), the PolyForm Noncommercial restriction, and Apache-2.0\'s',
        'requirement that `NOTICE` text travel with the code.',
        '',
        f'{len(by_project)} projects, {len(lic)} license files, {len(ntc)} NOTICE files.',
        '',
        '## Restrictions that bind this repository',
        '',
        'Most entries below just require that their own license text travels',
        'with the code. These two do more than that — their terms constrain',
        'how the repository as a whole may be used, so they are called out',
        'here instead of being left in the inventory.',
        '',
    ]

    for project in sorted(RESTRICTIONS, key=str.lower):
        r = RESTRICTIONS[project]
        lines += [
            '### `%s`' % project,
            '',
            '- **License:** %s' % r['license'],
            '- **Obligation:** %s' % r['obligation'],
            '- **What to do:** %s' % r['action'],
            '',
        ]

    lines += [
        '## Projects',
        '',
        '| Project | License | License files |',
        '|---|---|---|',
    ]

    for project in sorted(by_project, key=str.lower):
        entries = by_project[project]
        licenses = sorted({e['license'] for e in entries})
        lines.append('| `{}` | {} | {} |'.format(
            project, ', '.join(licenses), len(entries)))

    lines += ['', '## License and copyright files', '',
              '| Path | License | Copyright / notice line |',
              '|---|---|---|']
    for r in lic:
        notice = r['notice'].replace('|', '\\|')[:110]
        lines.append('| `{}` | {} | {} |'.format(r['path'], r['license'], notice))

    if ntc:
        lines += ['', '## NOTICE files (Apache-2.0 attribution)', '',
                  'These carry attribution text that must accompany the code.', '']
        for r in ntc:
            lines.append('- `{}`'.format(r['path']))

    lines += [
        '',
        '## Excluded from this inventory',
        '',
        '- **Apple Inc. material** -- `analysis/rootfs_extract/`,',
        '  `analysis/books_extract/`, `analysis/bin_extract/`,',
        '  `analysis/extracted_certs/` and any decrypted or extracted firmware',
        '  image. Not licensed here; remains Apple property. See `LICENSE`.',
        '- **This repository\'s original work** -- `scripts/`, `analysis/`',
        '  findings and maps, `docs/`. Covered by the top-level `LICENSE`.',
        '',
    ]

    with open(MANIFEST, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('\n'.join(lines))

    print('wrote %s (%d projects, %d license files, %d notices)' % (
        MANIFEST, len(by_project), len(lic), len(ntc)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
