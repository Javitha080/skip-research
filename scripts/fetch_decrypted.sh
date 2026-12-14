#!/usr/bin/env bash
# Download, verify and reassemble a decrypted rootfs published by
# .github/workflows/decrypt-ipsw.yml
#
#   ./scripts/fetch_decrypted.sh 24B156 [outdir]
#
# Reads manifests/<build>.json from the repo to learn the part layout and the
# expected hashes, pulls each part from the matching GitHub Release, checks it,
# concatenates, then checks the whole image.
set -euo pipefail

BUILD="${1:-}"
OUTDIR="${2:-.}"
[ -n "$BUILD" ] || { echo "usage: $0 <build> [outdir]" >&2; exit 2; }

REPO="${SKIP_RESEARCH_REPO:-Javitha080/skip-research}"
RAW="https://raw.githubusercontent.com/${REPO}/HEAD"
API="https://api.github.com/repos/${REPO}"
TAG="ipsw-${BUILD}"

command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "sha256sum is required" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "==> fetching manifest for ${BUILD}"
curl -fsSL "$RAW/manifests/${BUILD}.json" -o "$tmp/manifest.json" || {
  echo "no manifest at manifests/${BUILD}.json in ${REPO}" >&2
  exit 1
}

python3 - "$tmp/manifest.json" <<'PY' > "$tmp/parts.tsv"
import json, sys
m = json.load(open(sys.argv[1]))
if m.get('release_tag') is None:
    sys.exit(f"manifest target is {m.get('target')}, not a release; "
             "this script only fetches release-published images")
print(m['raw_size'], m['sha256'], m['release_tag'])
for p in m['parts']:
    print(p['name'], p['size'], p['sha256'])
PY

{
  read -r RAW_SIZE EXPECTED_SHA TAG_NAME
  PARTS=()
  while read -r name size sha; do
    PARTS+=("$name|$size|$sha")
  done
} < "$tmp/parts.tsv"

echo "==> ${#PARTS[@]} part(s), total ${RAW_SIZE} bytes, sha256 ${EXPECTED_SHA}"
echo "==> release ${TAG_NAME}"

mkdir -p "$OUTDIR"
cd "$OUTDIR"

for entry in "${PARTS[@]}"; do
  IFS='|' read -r name size sha <<< "$entry"
  echo "==> $name"
  if [ ! -f "$name" ] || [ "$(stat -c%s "$name")" != "$size" ]; then
    curl -fL --retry 5 --retry-delay 5 --retry-all-errors -C - \
      -o "$name" "https://github.com/${REPO}/releases/download/${TAG_NAME}/${name}"
  fi
  actual_size=$(stat -c%s "$name")
  [ "$actual_size" = "$size" ] || { echo "size mismatch on $name" >&2; exit 1; }
  echo "     sha256 checking $name ..."
  echo "$sha  $name" | sha256sum -c - >/dev/null \
    || { echo "sha256 mismatch on $name" >&2; exit 1; }
done

echo "==> reassembling rootfs.dmg"
: > rootfs.dmg
for entry in "${PARTS[@]}"; do
  IFS='|' read -r name _ _ <<< "$entry"
  cat "$name" >> rootfs.dmg
done

got_size=$(stat -c%s rootfs.dmg)
[ "$got_size" = "$RAW_SIZE" ] || {
  echo "reassembled size ${got_size} != expected ${RAW_SIZE}" >&2; exit 1; }

echo "==> verifying whole image"
echo "$EXPECTED_SHA  rootfs.dmg" | sha256sum -c - || {
  echo "final sha256 mismatch" >&2; exit 1; }

# sanity: APFS container superblock
if ! head -c 4096 rootfs.dmg | grep -aq NXSB; then
  echo "warning: no APFS NXSB superblock in the first 4 KiB" >&2
fi

echo "OK: $(pwd)/rootfs.dmg  sha256=${EXPECTED_SHA}"
