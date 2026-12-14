#!/usr/bin/env python3
"""Pre-publish untracking: stop versioning the material that should not be in
a public tree, without deleting anything from disk.

Two categories are handled:

  1. `analysis/fcs_key.pem` -- a `BEGIN PRIVATE KEY` PEM.  Supplied to CI as
     the FCS_KEY_PEM repository secret instead.

  2. Extracted Apple content under analysis/rootfs_extract/ that no document
     in this repository cites.  FINDINGS.md references that tree by directory
     (e.g. System/Library/Lockdown/) and records at line 329 that the whole
     tree is regenerable with `scripts/apfs_walk.py --extract`, so the cited
     subset is all that needs to travel with the repo.

Files are untracked, never deleted: they stay on disk for local research and
are covered by .gitignore afterwards.

    python scripts/prepublish_untrack.py            # report only
    python scripts/prepublish_untrack.py --apply    # modify the git index

IMPORTANT: this changes the tip only.  Everything already committed remains in
git history.  If the repository has been pushed, purging these files properly
requires a history rewrite (git filter-repo or BFG) followed by a force push,
and any fork or clone that already exists still holds the old objects.
"""
import argparse
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXTRACT_ROOTS = ('analysis/rootfs_extract/', 'analysis/books_extract/',
                 'analysis/bin_extract/', 'analysis/extracted_certs/')
SENSITIVE = ['analysis/fcs_key.pem']

PATHISH = re.compile(
    r'[\w.+\- ]*(?:rootfs_extract|books_extract|bin_extract|extracted_certs)'
    r'[/\\][\w.+\-/\\ ]+', re.I)


def git(*args, stdin=None):
    return subprocess.run(['git', '-C', REPO, *args],
                          input=stdin, capture_output=True, text=True,
                          check=True)


def tracked_under(prefix):
    return [l for l in git('ls-files', '--', prefix).stdout.splitlines() if l]


def md_files():
    return [l for l in git('ls-files', '*.md').stdout.splitlines() if l]


def cited_files():
    """Every tracked extract file that some .md in the repo names, expanding
    directory references to everything beneath them."""
    tracked = {t for root in EXTRACT_ROOTS for t in tracked_under(root)}
    cited = set()
    for md in md_files():
        full = os.path.join(REPO, md)
        if not os.path.exists(full):
            continue
        try:
            text = open(full, encoding='utf-8', errors='replace').read()
        except OSError:
            continue
        for m in PATHISH.finditer(text):
            raw = m.group(0).strip().strip('`').replace('\\', '/')
            hit = None
            for root in EXTRACT_ROOTS:
                key = root.split('/', 1)[1]
                i = raw.lower().find(key)
                if i >= 0:
                    hit = root + raw[i + len(key):]
                    break
            if hit is None:
                continue
            if hit.endswith('/'):
                cited.update(t for t in tracked if t.startswith(hit))
            else:
                cited.add(hit)
    return tracked, cited


def in_history(paths):
    """Which of `paths` still appear in some commit reachable from HEAD."""
    found = []
    for p in paths:
        r = subprocess.run(['git', '-C', REPO, 'log', '--oneline', '-1',
                            '--', p],
                           capture_output=True, text=True)
        if r.stdout.strip():
            found.append(p)
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--apply', action='store_true',
                    help='modify the git index (default is report only)')
    args = ap.parse_args()

    tracked, cited = cited_files()
    keep = sorted(cited & tracked)
    drop = sorted(tracked - cited)

    missing_sensitive = [s for s in SENSITIVE
                         if s not in git('ls-files').stdout.splitlines()]

    print('=== what this run would change ===')
    print('fcs_key.pem tracked          : %s' % (
        'no (already untracked)' if missing_sensitive else 'YES -> untrack'))
    print('extract files tracked        : %d' % len(tracked))
    print('  cited, will stay tracked   : %d' % len(keep))
    print('  uncited, would untrack     : %d' % len(drop))
    if missing_sensitive:
        print('\nNothing to do for the key.')
    print()

    # is any of it still in reachable history?  this is the part that
    # untracking does NOT fix.
    probe = (SENSITIVE if not missing_sensitive else []) + drop[:5]
    hist = in_history(probe) if probe else []
    if hist:
        print('=== history warning ===')
        print('These are still present in commits reachable from HEAD:')
        for h in hist:
            print('  ', h)
        if drop:
            print('  ... and up to %d more uncited extract files' % len(drop))
        print()
        print('Untracking only affects future commits. To purge them from the')
        print('repository itself you need a history rewrite, e.g.:')
        print()
        print('  git filter-repo --path analysis/fcs_key.pem \\')
        print('                   --invert-paths --force')
        print('  # plus one --path entry per extracted tree you want purged')
        print('  git push --force origin <branch>')
        print()
        print('Every existing clone and fork keeps the old objects until it is')
        print('deleted. Rewriting rewrites hashes for every commit after the')
        print('removed files, so coordinate before doing it on a shared branch.')
        print()

    if not args.apply:
        print('Dry run only. Re-run with --apply to modify the index.')
        return 0

    if not missing_sensitive:
        git('rm', '--cached', '-q', *SENSITIVE)
        print('untracked: %s' % ', '.join(SENSITIVE))

    if drop:
        # pathspec-from-file avoids Windows command-line length limits
        payload = '\n'.join(drop) + '\n'
        git('rm', '--cached', '-q', '--pathspec-from-file=-', stdin=payload)
        print('untracked: %d extract files (kept on disk)' % len(drop))

    print()
    print('Next: add the untracked paths to .gitignore, then commit.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
