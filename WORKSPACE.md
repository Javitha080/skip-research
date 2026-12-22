# Research workspace

## Navigation

| Location | Contents |
| --- | --- |
| `docs/` | Existing documentation; loose root notes are in `docs/notes/` |
| `research/` | Research collections previously stored in space-containing root folders |
| `collections/imports/` | Imported project folders, preserving original names and internal layouts |
| `analysis/` | Existing analysis output |
| `cve/` | Existing CVE collection |
| `poc/` | Existing proof-of-concept collection |
| `lab/` | Existing laboratory workspace |
| `scripts/` | Existing scripts |
| `artifacts/disassembly/` | Loose assembly exports |
| `artifacts/exports/` | Root export directories |
| `artifacts/logs/` | Loose device and runtime logs |
| `artifacts/device-records/` | Loose plist and SHSH2 records |
| `records/sessions/` | Session transcripts |
| `maintenance/` | Organization utility, original metadata inventory, move map, verification report |
| `ipsw-diffs-main/` | Imported project retained at the root because Windows denied its move |

## Adding material

- Put new imported projects in `collections/imports/<original-project-name>/`.
- Keep each imported project's license, source, assets, and bundled files together.
- Put new research notes in `research/<topic>/`; use short, lowercase, hyphenated names for new folders.
- Store generated output under `artifacts/<type>/`, with a project or date subfolder as needed.
- Keep session transcripts in `records/sessions/`.
- Retain duplicate downloads until their provenance and contents have been reviewed.

## Organization record

`maintenance/organization-record.json` contains the original relative paths,
file metadata, and every old-to-new top-level path mapping. Classification was
based on names and file types, not on an assessment of project contents.
README.md contents were not read.

Imported directory trees were moved whole. Existing nested extraction wrappers
and duplicate copies were retained. Existing file contents were not edited.
Consequently, existing documents or scripts that refer to moved root paths
may need the recorded path substitution before use. Runtime compatibility
has not been assessed.

From the workspace root, verify the original entries:

```powershell
python maintenance/organize_workspace.py verify
```

Restore moved entries to their original locations:

```powershell
python maintenance/organize_workspace.py restore
```

Restore refuses destination conflicts and retains the newly created guide,
maintenance records, and empty grouping directories. It does not delete files.
Verification checks paths, entry types, file sizes, file modification times,
and filesystem identities. It does not read or hash file contents. Git internals
and the new maintenance records are outside this inventory.
