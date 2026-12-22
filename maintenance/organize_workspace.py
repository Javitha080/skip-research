"""Reversible, metadata-only workspace organization. Requires Python 3.10+.

Applies the WORKSPACE.md layout to root-level items: an explicit
source -> destination map for directories, plus pattern-based moves for loose
root files (sessions, runtime logs, assembly exports). Every move is an
atomic rename; nothing is deleted. Two artifacts are written:

  maintenance/organization-record.json        declared and applied moves
  maintenance/organization-verification.json  counts, digests, unexplained paths

Device-identity files (SHSH2 / plist whose filenames carry ECID and serial)
are moved to artifacts/device-records/ as well, but are excluded from the
inventory and recorded by count only -- the committed record must not carry
device identifiers (see docs/CI-DECRYPT.md).

Usage:
  python maintenance/organize_workspace.py           # apply + verify
  python maintenance/organize_workspace.py --dry-run # show planned moves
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

EXPLICIT_RESEARCH_MAP = {
    "github reserchers": "research/researcher-collections",
    "ios 27 reaserch": "research/ios-27",
    "ios 27 sandbox scape": "research/ios-27-sandbox",
}

EXPORTS = {
    "0x1002d7fe8": "artifacts/disassembly/0x1002d7fe8",
    "ActivationRecordFromData": "artifacts/disassembly/ActivationRecordFromData",
    "lockcrypto_verify_device_cert": "artifacts/disassembly/lockcrypto_verify_device_cert",
    "store_activation_record": "artifacts/disassembly/store_activation_record",
}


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
    return any(fnmatch.fnmatch(name, pattern) for pattern in DEVICE_RECORD_PATTERNS)


def inventory() -> dict[str, int]:
    """Map of workspace-relative path -> size in bytes (device records and
    output files excluded, .git and browser state skipped)."""
    entries: dict[str, int] = {}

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
                    entries[relative] = child.stat(follow_symlinks=False).st_size
                except OSError:
                    entries[relative] = -1

    visit(ROOT)
    return entries


def digest(entries: dict[str, int]) -> str:
    hasher = hashlib.sha256()
    for path in sorted(entries):
        hasher.update(f"{path}\t{entries[path]}\n".encode("utf-8", "surrogateescape"))
    return hasher.hexdigest()


def replace(source: Path, destination: Path) -> None:
    """Atomic same-volume rename, with one retry for transient Windows locks."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    for attempt in (1, 2):
        try:
            os.replace(source, destination)
            return
        except OSError:
            if attempt == 2:
                raise
            time.sleep(0.5)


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
                print(f"[skip] destination exists: artifacts/device-records/{path.name}")
                continue
            if dry_run:
                print(f"[dry-run] {path.name} -> artifacts/device-records/ (recorded by count only)")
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


def under(path: str, prefixes: list[str]) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in prefixes)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    move_map = dict(EXPLICIT_RESEARCH_MAP)
    move_map.update(EXPORTS)
    move_map.update(loose_root_moves())

    if args.dry_run:
        for source, destination in sorted(move_map.items()):
            exists = (ROOT / source).exists()
            print(f"[dry-run] {source} -> {destination}{' (source missing)' if not exists else ''}")
        move_device_records(dry_run=True)
        return 0

    before_inventory = inventory()

    applied: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    missing: list[str] = []
    for source, destination in sorted(move_map.items()):
        source_path = ROOT / source
        destination_path = ROOT / destination
        if not source_path.exists():
            missing.append(source)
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
        "move_map": move_map,
        "applied": applied,
        "skipped_destination_exists": skipped,
        "sources_missing": missing,
        "device_identity_files_moved": device_moved,
        "device_identity_note": (
            "filenames withheld from this record (ECID/serial); reverse by pattern: "
            "*.shsh2 and iPhone13,2_*.plist now under artifacts/device-records/"
        ),
    }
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
            f"count {'changed' if not count_ok else 'ok'}."
        )
        return 1

    print(
        f"Verification ok: {len(before_inventory)} files before/after, "
        f"{len(applied)} moves applied, {len(skipped)} skipped, "
        f"{missing and len(missing) or 0} sources missing, "
        f"{device_moved} device records moved (by count)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
