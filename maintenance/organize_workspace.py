"""Reversible, metadata-only workspace organization. Requires Python 3.10+.

Applies the WORKSPACE.md layout to root-level items: an explicit
source -> destination map for directories, plus pattern-based moves for loose
root files (sessions, runtime logs, assembly exports). Every move is an
atomic rename; nothing is deleted. Two artifacts are written:

  maintenance/organization-record.json        declared and applied moves
  maintenance/organization-verification.json  counts, digests, unexplained paths

The script is re-runnable across passes: a move whose source is gone but
whose destination exists is reported as already applied, and fields written
by hand in earlier passes (post_run_corrections, local_only notes) are
preserved when the record is rewritten.

Device-identity files (SHSH2 / plist whose filenames carry ECID and serial)
are moved to artifacts/device-records/ as well, but are excluded from the
inventory and recorded by count only -- the committed record must not carry
device identifiers (see docs/CI-DECRYPT.md). Session transcripts are excluded
from the inventory because live sessions append to them.

Usage:
  python maintenance/organize_workspace.py            # apply pending moves + verify
  python maintenance/organize_workspace.py --dry-run  # show planned moves
  python maintenance/organize_workspace.py verify     # re-check state against the report
  python maintenance/organize_workspace.py restore    # move everything back (deletes nothing)
"""

import argparse
import fnmatch
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECORD = ROOT / "maintenance" / "organization-record.json"
REPORT = ROOT / "maintenance" / "organization-verification.json"

# Version-control and browser state: not workspace material, never inventoried.
SKIP_DIRS = {".git", ".playwright-mcp"}

# Written by this script; excluded from the inventory so a first run verifies.
OUTPUT_FILES = {
    "maintenance/organization-record.json",
    "maintenance/organization-verification.json",
}

# Root files whose filenames carry device identity (ECID / serial). Excluded
# from the inventory at any depth; moved by count only, never by name, in the
# committed record.
DEVICE_RECORD_PATTERNS = ("*.shsh2", "iPhone13,2_*.plist")

# Live session transcripts grow while sessions run; excluded so verification
# is not invalidated by an append unrelated to organization.
VOLATILE_PATTERNS = ("session-*.md",)

EXPLICIT_RESEARCH_MAP = {
    "github reserchers": "research/researcher-collections",
    "ios 27 reaserch": "research/ios-27",
    "ios 27 sandbox scape": "research/ios-27-sandbox",
}

# WORKSPACE.md: root export directories live under artifacts/exports/;
# only loose assembly exports go to artifacts/disassembly/.
EXPORTS = {
    "0x1002d7fe8": "artifacts/exports/0x1002d7fe8",
    "ActivationRecordFromData": "artifacts/exports/ActivationRecordFromData",
    "lockcrypto_verify_device_cert": "artifacts/exports/lockcrypto_verify_device_cert",
    "store_activation_record": "artifacts/exports/store_activation_record",
}

# Imported project folders -> collections/imports/<name>/, original names and
# internal layouts preserved. ipsw-diffs-main/ is deliberately absent:
# WORKSPACE.md records it as retained at the root because Windows denied its
# move.
IMPORTS = {
    "3uFPSync-main": "collections/imports/3uFPSync-main",
    "ApplePie-main": "collections/imports/ApplePie-main",
    "appleservices-family-private-master": "collections/imports/appleservices-family-private-master",
    "AVETemporalPoC-CVE-2026-112705-main": "collections/imports/AVETemporalPoC-CVE-2026-112705-main",
    "credentials-support-main": "collections/imports/credentials-support-main",
    "CVE-2026-112520-main": "collections/imports/CVE-2026-112520-main",
    "CVE-2026-112554-main": "collections/imports/CVE-2026-112554-main",
    "CVE-2026-112611-cg-shading-main": "collections/imports/CVE-2026-112611-cg-shading-main",
    "CVE-2026-112706-CoreMedia-fd-leak-main": "collections/imports/CVE-2026-112706-CoreMedia-fd-leak-main",
    "CVE-2026-113910-main": "collections/imports/CVE-2026-113910-main",
    "CVE-2026-114015-main": "collections/imports/CVE-2026-114015-main",
    "CVE-2026-132412-main": "collections/imports/CVE-2026-132412-main",
    "CVE-2026-145404-PoC-main": "collections/imports/CVE-2026-145404-PoC-main",
    "Dancho_Danchev_IOS_Exploit_DarkSword_iPhone_Injected": "collections/imports/Dancho_Danchev_IOS_Exploit_DarkSword_iPhone_Injected",
    "duper-cves-main": "collections/imports/duper-cves-main",
    "ghostunnel-master": "collections/imports/ghostunnel-master",
    "iActivator-main": "collections/imports/iActivator-main",
    "iCloud-bypass-via-USB-master": "collections/imports/iCloud-bypass-via-USB-master",
    "iOS-Activate-master": "collections/imports/iOS-Activate-master",
    "ios-activation-protocol-notes-main": "collections/imports/ios-activation-protocol-notes-main",
    "ios-devicecheck-research-main": "collections/imports/ios-devicecheck-research-main",
    "ios-krw2-main": "collections/imports/ios-krw2-main",
    "Legacy-iOS-Kit-main": "collections/imports/Legacy-iOS-Kit-main",
    "m2scaler-rw-main": "collections/imports/m2scaler-rw-main",
    "R1nderPest-main123": "collections/imports/R1nderPest-main123",
    "rootca-main": "collections/imports/rootca-main",
    "tr4mpass-main": "collections/imports/tr4mpass-main",
}

# Loose root notes -> docs/notes/ (WORKSPACE.md navigation table).
NOTES = {
    "ACTIVATION-LOCK-RESEARCH.md": "docs/notes/ACTIVATION-LOCK-RESEARCH.md",
    "repo-triage.md": "docs/notes/repo-triage.md",
}

# Record fields written by hand in earlier passes; preserved on rewrite.
PRESERVED_RECORD_FIELDS = (
    "device_identity_note",
    "post_run_corrections",
    "local_only",
)


def loose_root_moves() -> dict[str, str]:
    """Pattern moves for loose root files named in WORKSPACE.md."""
    moves: dict[str, str] = {}

    def add(pattern: str, destination: str) -> None:
        for path in sorted(ROOT.glob(pattern)):
            if path.is_file():
                moves[path.name] = f"{destination}/{path.name}"

    add("session-*.md", "records/sessions")
    add("*_iPhone.log", "artifacts/logs")
    add("hs_err_pid*.log", "artifacts/logs")
    add("replay_pid*.log", "artifacts/logs")
    add("*.asm", "artifacts/disassembly")
    return moves


def _excluded(relative: str) -> bool:
    if relative in OUTPUT_FILES:
        return True
    name = Path(relative).name
    for pattern in DEVICE_RECORD_PATTERNS + VOLATILE_PATTERNS:
        if fnmatch.fnmatch(name, pattern):
            return True
    return False


def inventory() -> dict[str, tuple[int, int, int]]:
    """Map of workspace-relative path -> (size, mtime_ns, file id).
    Device records, session transcripts, and output files are excluded;
    .git and browser state are skipped."""
    entries: dict[str, tuple[int, int, int]] = {}

    def visit(directory: Path) -> None:
        try:
            children = os.scandir(directory)
        except OSError:
            return
        with children:
            for child in children:
                if child.is_dir(follow_symlinks=False):
                    if child.name in SKIP_DIRS:
                        continue
                    visit(Path(child.path))
                    continue
                relative = Path(child.path).relative_to(ROOT).as_posix()
                if _excluded(relative):
                    continue
                try:
                    info = child.stat(follow_symlinks=False)
                    entries[relative] = (info.st_size, info.st_mtime_ns, info.st_ino)
                except OSError:
                    entries[relative] = (-1, 0, 0)

    visit(ROOT)
    return entries


def digest(entries: dict[str, tuple[int, int, int]]) -> str:
    hasher = hashlib.sha256()
    for path in sorted(entries):
        size, mtime_ns, ino = entries[path]
        hasher.update(f"{path}\t{size}\t{mtime_ns}\t{ino}\n".encode("utf-8", "surrogateescape"))
    return hasher.hexdigest()


def replace(source: Path, destination: Path) -> None:
    """Atomic same-volume rename, retried with backoff for transient Windows
    locks (antivirus scans, indexers, another session holding a handle)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    delays = (0.5, 2.0, 5.0, 10.0)
    for attempt in range(len(delays)):
        try:
            os.replace(source, destination)
            return
        except OSError:
            if attempt == len(delays) - 1:
                raise
            time.sleep(delays[attempt])


def move_device_records(dry_run: bool) -> int:
    """Move ECID/serial-bearing files out of the root. Returns the count;
    their names never reach the committed record."""
    moved = 0
    for pattern in DEVICE_RECORD_PATTERNS:
        for path in sorted(ROOT.glob(pattern)):
            if not path.is_file():
                continue
            destination = ROOT / "artifacts" / "device-records" / path.name
            if destination.exists():
                print(f"[skip] destination exists: artifacts/device-records/ ({pattern})")
                continue
            if dry_run:
                print(f"[dry-run] {pattern} -> artifacts/device-records/ (recorded by count only)")
                continue
            replace(path, destination)
            moved += 1
            print(f"[move] device record -> artifacts/device-records/ ({pattern})")
    return moved


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def load_json(path: Path) -> dict:
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def under(path: str, prefixes: list[str]) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in prefixes)


def build_move_map(previous: dict) -> dict[str, str]:
    """Union of the recorded move map (earlier passes, verbatim) and every
    map this version knows about, plus anything still loose at the root."""
    move_map: dict[str, str] = {}
    move_map.update(previous.get("move_map", {}))
    move_map.update(EXPLICIT_RESEARCH_MAP)
    move_map.update(EXPORTS)
    move_map.update(IMPORTS)
    move_map.update(NOTES)
    move_map.update(loose_root_moves())
    return move_map


def cmd_apply(dry_run: bool) -> int:
    previous = load_json(RECORD)
    move_map = build_move_map(previous)

    if dry_run:
        for source, destination in sorted(move_map.items()):
            source_path = ROOT / source
            destination_path = ROOT / destination
            if source_path.exists():
                state = "pending" if not destination_path.exists() else "BLOCKED (destination exists)"
            elif destination_path.exists():
                state = "already applied"
            else:
                state = "MISSING (source and destination absent)"
            print(f"[dry-run] {source} -> {destination} [{state}]")
        move_device_records(dry_run=True)
        return 0

    before_inventory = inventory()

    applied: list[dict[str, str]] = []
    already: list[str] = []
    skipped: list[dict[str, str]] = []
    missing: list[str] = []
    for source, destination in sorted(move_map.items()):
        source_path = ROOT / source
        destination_path = ROOT / destination
        if not source_path.exists():
            if destination_path.exists():
                already.append(source)
            else:
                missing.append(source)
                print(f"[missing] {source} (neither source nor destination exists)")
            continue
        if destination_path.exists():
            skipped.append({"source": source, "destination": destination})
            print(f"[skip] destination exists: {destination}")
            continue
        replace(source_path, destination_path)
        applied.append({"source": source, "destination": destination})
        print(f"[move] {source} -> {destination}")

    device_moved = move_device_records(dry_run=False)

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    record = {
        "recorded_at": now,
        "root": str(ROOT),
        "run": "python maintenance/organize_workspace.py",
        "verification": "regenerated on each apply; see organization-verification.json",
        "move_map": move_map,
        "applied_count": int(previous.get("applied_count", 0)) + len(applied),
        "applied_this_run": applied,
        "already_applied": sorted(already),
        "skipped_destination_exists": skipped,
        "sources_missing": missing,
        "device_identity_files_moved": (
            int(previous.get("device_identity_files_moved", 0)) + device_moved
        ),
        "inventory_exclusions": (
            "device records (ECID/serial filenames, counted only), session "
            "transcripts (volatile), this record + the verification report, "
            ".git, .playwright-mcp"
        ),
    }
    for field in PRESERVED_RECORD_FIELDS:
        if field in previous:
            record[field] = previous[field]
    write_json(RECORD, record)

    after_inventory = inventory()

    moved_sources = [entry["source"] for entry in applied]
    moved_destinations = [entry["destination"] for entry in applied]
    vanished = sorted(path for path in before_inventory if path not in after_inventory)
    appeared = sorted(path for path in after_inventory if path not in before_inventory)
    unexplained_vanished = [path for path in vanished if not under(path, moved_sources)]
    unexplained_appeared = [path for path in appeared if not under(path, moved_destinations)]

    count_ok = len(before_inventory) == len(after_inventory)
    status = "ok" if count_ok and not unexplained_vanished and not unexplained_appeared else "mismatch"

    report = {
        "status": status,
        "checked_at": now,
        "files_before": len(before_inventory),
        "files_after": len(after_inventory),
        "digest_before": digest(before_inventory),
        "digest_after": digest(after_inventory),
        "moves_declared": len(move_map),
        "moves_applied": len(applied),
        "moves_already_applied": len(already),
        "moves_skipped_destination_exists": skipped,
        "sources_missing": missing,
        "device_identity_files_moved": device_moved,
        "unexplained_counts": {
            "vanished": len(unexplained_vanished),
            "appeared": len(unexplained_appeared),
        },
        "unexplained_vanished_sample": unexplained_vanished[:100],
        "unexplained_appeared_sample": unexplained_appeared[:100],
    }
    write_json(REPORT, report)

    if status != "ok":
        print(
            f"Verification FAILED: {len(unexplained_vanished)} unexplained vanished, "
            f"{len(unexplained_appeared)} unexplained appeared, "
            f"count {'changed' if not count_ok else 'ok'}. "
            "Files written by another session during the run are the usual "
            "cause; re-run once the workspace is quiet."
        )
        return 1

    print(
        f"Verification ok: {len(before_inventory)} files before/after, "
        f"{len(applied)} moves applied, {len(already)} already applied, "
        f"{len(skipped)} skipped, {len(missing)} missing, "
        f"{device_moved} device records moved (by count)."
    )
    return 0


def cmd_verify() -> int:
    """Recompute the inventory and compare it to the last apply's report."""
    if not REPORT.exists():
        print("no organization-verification.json; run an apply first")
        return 1
    report = load_json(REPORT)
    current = inventory()
    expected_count = report.get("files_after")
    expected_digest = report.get("digest_after")
    if len(current) == expected_count and digest(current) == expected_digest:
        print(
            f"verify ok: {len(current)} files match the report from "
            f"{report.get('checked_at')} (status {report.get('status')})"
        )
        return 0
    print(
        f"verify FAILED: {len(current)} files vs {expected_count} in the "
        f"report from {report.get('checked_at')}, digest differs "
        "(files added, removed, or modified since that apply)"
    )
    return 1


def cmd_restore() -> int:
    """Move every recorded move back to its origin. Refuses destination
    conflicts, deletes nothing, retains grouping directories and records."""
    record = load_json(RECORD)
    if not record:
        print("no organization-record.json; nothing to restore")
        return 1

    restored = 0
    conflicts = 0
    absent = 0
    for source, destination in sorted(record.get("move_map", {}).items()):
        source_path = ROOT / source
        destination_path = ROOT / destination
        if destination_path.exists() and not source_path.exists():
            replace(destination_path, source_path)
            restored += 1
            print(f"[restore] {destination} -> {source}")
        elif destination_path.exists() and source_path.exists():
            conflicts += 1
            print(f"[conflict] both exist, left in place: {source}")
        else:
            absent += 1

    device_records = 0
    device_dir = ROOT / "artifacts" / "device-records"
    if device_dir.is_dir():
        for pattern in DEVICE_RECORD_PATTERNS:
            for path in sorted(device_dir.glob(pattern)):
                destination = ROOT / path.name
                if destination.exists():
                    conflicts += 1
                    print(f"[conflict] device record origin occupied ({pattern})")
                    continue
                replace(path, destination)
                device_records += 1
        print(f"[restore] {device_records} device records returned to root (by pattern, names not printed)")

    print(
        f"restore: {restored} moves reversed, {device_records} device records, "
        f"{conflicts} conflicts, {absent} already absent. Nothing deleted; "
        "grouping directories and maintenance records retained. Re-run apply "
        "to re-baseline verification."
    )
    return 1 if conflicts else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true",
                        help="(apply) show planned moves without changing anything")
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("apply", help="apply pending moves and verify (default)")
    subparsers.add_parser("verify", help="re-check current state against the verification report")
    subparsers.add_parser("restore", help="move every recorded move back to its origin")
    args = parser.parse_args()

    command = args.command or "apply"
    if command == "verify":
        return cmd_verify()
    if command == "restore":
        return cmd_restore()
    return cmd_apply(args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
