# CI/CD: decrypt the IPSW and publish the rootfs

`/.github/workflows/decrypt-ipsw.yml` downloads the AEA-wrapped rootfs out of
an IPSW, decrypts it with the tooling already in `scripts/`, verifies the
result, and publishes it. Only a small manifest is committed to the repo.

```
aea_url ──▶ download ──▶ ci_unwrap_key.py ──▶ aea_decrypt.py ──▶ rootfs.dmg
                            (HPKE unwrap)        (cluster loop)        │
                                │                                      ├──▶ chunk ──▶ GitHub Release
                          root-HMAC oracle                              └──▶ manifests/<build>.json
```

## The part that decides the design: GitHub cannot hold this file

The decrypted rootfs for **24B156 is 9,804,185,600 bytes (9.13 GiB)**
(`file_size` out of the AEA root header — see `analysis/aea_keys.txt`).

| Channel | Limit | Holds 9.13 GiB? |
|---|---|---|
| Git object in the repo | 100 MB hard block on push | **No** |
| Git LFS (free) | 1 GB storage / 1 GB bandwidth | **No** |
| GitHub Release asset | 2 GiB per file | **No** — as one file |
| GitHub Actions artifact | expires (90 d default), repo quota | **No** as a durable home |
| Chunked release assets (<2 GiB each) | 2 GiB per file, 5 parts | **Yes** |
| Object storage (R2/B2/S3) | effectively unlimited | **Yes** |

So the workflow **never commits the DMG**. It splits it into parts under the
2 GiB ceiling and attaches them to a tag (`ipsw-<build>`), then commits only
`manifests/<build>.json` — sizes, hashes, part list. The repo stays small and
cloneable; `scripts/fetch_decrypted.sh` puts the image back together.

If you would rather not use GitHub Releases at all, set `target: r2` and the
workflow uploads to Cloudflare R2 / any S3-compatible endpoint instead, using
repository secrets. R2's free tier is 10 GB with **zero egress fees**, which
fits this artifact comfortably and serves it publicly.

## Prerequisites

### Secrets

| Secret | Required | Notes |
|---|---|---|
| `FCS_KEY_PEM` | **Yes**, unless Apple's endpoint is reachable from your runner | The EC private key behind `com.apple.wkms.fcs-key-url`. `ci_unwrap_key.py` tries to fetch it from the AEA itself first and only falls back to this secret. |
| `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET` | Only for `target: r2` | Standard S3-compatible credentials. |

Set it as a **repository secret**, not a variable:

```
gh secret set FCS_KEY_PEM --repo Javitha080/skip-research < analysis/fcs_key.pem
```

### Runner and disk

The job needs roughly **22 GiB free** at peak (8.4 GB AEA + 9.13 GiB DMG +
chunk copies). GitHub-hosted `ubuntu-latest` has ~14 GB total, so a **full**
build will not fit there — the workflow checks `df` and fails early with a
clear message rather than running out of space halfway through.

Set the `DECRYPT_RUNNER` repository variable to a runner that has the room:

```sh
gh variable set DECRYPT_RUNNER --repo Javitha080/skip-research --body "self-hosted,linux,x64"
```

A self-hosted runner on the machine that already has the IPSW is the natural
fit. GitHub-hosted `ubuntu-latest` is still fine for a `clusters: 4` smoke
test, which exercises download → unwrap → decrypt → verify end to end in a
couple of minutes.

## Running it

Smoke test first — a few clusters, no publishing, no big disk:

```sh
gh workflow run decrypt-ipsw --repo Javitha080/skip-research \
  -f aea_url="https://.../141-10105-224.dmg.aea" \
  -f build=24B156 \
  -f target=none \
  -f clusters=4
```

Full build and publish:

```sh
gh workflow run decrypt-ipsw --repo Javitha080/skip-research \
  -f aea_url="https://.../141-10105-224.dmg.aea" \
  -f build=24B156 \
  -f target=release \
  -f chunk_gib=1.9 \
  -f source_ipsw="https://.../iPhone13,2_27.2.1_24B156_Restore.ipsw"
```

`aea_url` should point straight at the `.dmg.aea`, not the whole `.ipsw` — the
rootfs is the only component being decrypted, and pulling the full IPSW just
burns disk and bandwidth. `source_ipsw` is recorded for provenance only.

## Consuming the output

```sh
./scripts/fetch_decrypted.sh 24B156
# -> ./rootfs.dmg, sha256-verified end to end
```

The script reads `manifests/24B156.json`, downloads each part from
`ipsw-24B156`, checks the per-part hash, concatenates, then checks the whole
image. Resumable: already-downloaded parts of the right size are skipped.

## Pre-flight before making the repo public

Status as of the redaction pass (commit `7240987a`):

1. **DONE — `analysis/fcs_key.pem` is no longer tracked.**
   Untracked, added to `.gitignore`, still on disk, and purged from every
   commit including the pushed history:

   ```sh
   gh secret set FCS_KEY_PEM --repo Javitha080/skip-research < analysis/fcs_key.pem
   ```

   The secret is set. Supply the key as a secret, never as a file.

2. **DONE — identifier scan run and acted on.** 115 tracked files held
   device identity (UDID, ECID, serial, IMEI/IMEI2, MEID, MLB serial, three
   MAC addresses, chip serial, wireless-board serial, boot session ID, cert
   ID). All replaced with `<PLACEHOLDER>` tokens, and the literals purged
   from history with `git filter-repo --replace-text`.

   The lab probes now read the target from the environment instead of a
   hardcoded literal:

   ```sh
   export DEVICE_UDID=00008101-...
   ```

   Re-run the scan any time with:

   ```sh
   git grep -l -E '00008101-|QRPFW54KG9|353361732117|7354367023382558' -- $(git rev-list --all)
   ```

   **Still open — 18 untracked scratch files under `lab/tools/` carry
   identifiers** (`record_craft4.py` holds five at once, `net_discover.py`
   holds the WiFi MAC, the rest hold only the UDID). They are not tracked so
   they are not published, but a future `git add -A` would commit all of
   them. Redact before any bulk `git add`.

3. **DONE — history rewritten twice.** First for the PEM and the uncited
   extract trees, then for the identifiers. Removing a file from the tip is
   not enough; it stays in old commits until `filter-repo` rewrites them.

4. **OPEN — redistribute-of-Apple-firmware risk.** Publishing a decrypted
   Apple firmware image publicly is the kind of thing that draws a DMCA
   notice, and GitHub acts on those. `target: r2` behind your own bucket is
   easier to take down or move quietly than a GitHub Release, and keeps the
   repo itself unencumbered. Weigh that before choosing `release`.

## Files

| Path | Role |
|---|---|
| `.github/workflows/decrypt-ipsw.yml` | The pipeline: download, unwrap, decrypt, verify, publish, manifest |
| `scripts/ci_unwrap_key.py` | Path-free HPKE unwrap + root-HMAC oracle; emits the 32-byte key |
| `scripts/aea_decrypt.py` | Existing cluster-loop decryptor (already takes `aea out --key`) |
| `scripts/fetch_decrypted.sh` | Consumer-side download, verify, reassemble |
| `manifests/<build>.json` | Committed per-build record: size, sha256, parts |
| `docs/CI-DECRYPT.md` | This file |
