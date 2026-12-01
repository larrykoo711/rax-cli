#!/usr/bin/env bash
set -euo pipefail

# Build release tarballs, checksums.txt, and release-policy.json for rax-cli.
# Every release MUST explicitly declare whether it is a regular (backwards-compatible)
# or mandatory (breaking / deprecating older binaries) upgrade.
#
# Usage:
#   ./scripts/release.sh v0.8.1 --policy regular --min-version 0.8.0 --reason "..." [--commit <sha>]
#   ./scripts/release.sh v0.9.0 --policy mandatory [--min-version 0.9.0] --reason "..." [--commit <sha>]

if [ $# -lt 1 ]; then
  echo "Usage: $0 <vX.Y.Z> --policy <regular|mandatory> [--min-version <X.Y.Z>] [--reason <text>] [--commit <sha>]" >&2
  exit 2
fi

VERSION="$1"
shift

POLICY=""
MIN_VERSION=""
REASON=""
COMMIT_OVERRIDE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --policy)
      POLICY="${2:-}"
      shift 2
      ;;
    --min-version)
      MIN_VERSION="${2:-}"
      shift 2
      ;;
    --reason)
      REASON="${2:-}"
      shift 2
      ;;
    --commit)
      COMMIT_OVERRIDE="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$POLICY" != "regular" ] && [ "$POLICY" != "mandatory" ]; then
  echo "Error: --policy must be explicitly set to 'regular' or 'mandatory'." >&2
  echo "  regular   = compatible upgrade (older binaries show a non-blocking update hint)" >&2
  echo "  mandatory = breaking upgrade (older binaries below --min-version must upgrade before running)" >&2
  exit 2
fi

CLEAN_VERSION="${VERSION#v}"
if [ "$POLICY" = "mandatory" ] && [ -z "$MIN_VERSION" ]; then
  MIN_VERSION="$CLEAN_VERSION"
fi
if [ "$POLICY" = "regular" ] && [ -z "$MIN_VERSION" ]; then
  echo "Error: --min-version <X.Y.Z> is required for --policy regular (specify the oldest still-compatible version)." >&2
  exit 2
fi
MIN_VERSION="${MIN_VERSION#v}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist/${VERSION}"
if [ -n "$COMMIT_OVERRIDE" ]; then
  COMMIT="$COMMIT_OVERRIDE"
else
  COMMIT="$(git -C "$ROOT_DIR" rev-parse --short HEAD 2>/dev/null || echo 'dev')"
fi
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

TARGETS=(
  "darwin arm64"
  "darwin amd64"
  "linux amd64"
  "linux arm64"
)

LDFLAGS="-s -w -X main.version=${CLEAN_VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_DATE}"

for target in "${TARGETS[@]}"; do
  read -r GOOS GOARCH <<<"$target"
  STAGE="${DIST_DIR}/stage-${GOOS}-${GOARCH}"
  mkdir -p "$STAGE"
  echo "Building rax ${VERSION} (${COMMIT}) for ${GOOS}/${GOARCH}..."
  (
    cd "$ROOT_DIR"
    CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" \
      go build -trimpath -ldflags="$LDFLAGS" -o "${STAGE}/rax" ./cmd/rax
  )
  TARBALL="rax-${VERSION}-${GOOS}-${GOARCH}.tar.gz"
  tar -C "$STAGE" -czf "${DIST_DIR}/${TARBALL}" rax
  rm -rf "$STAGE"
done

(
  cd "$DIST_DIR"
  shasum -a 256 rax-${VERSION}-*.tar.gz > checksums.txt
)

python3 - "$DIST_DIR/release-policy.json" "$CLEAN_VERSION" "$MIN_VERSION" "$POLICY" "$REASON" "$BUILD_DATE" <<'PY'
import json, sys
out, latest, min_ver, policy, reason, published = sys.argv[1:]
doc = {
    "schemaVersion": 1,
    "latestVersion": latest,
    "minSupportedVersion": min_ver,
    "upgradePolicy": policy,
    "reason": reason,
    "publishedAt": published,
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(doc, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY

echo "Built release artifacts in ${DIST_DIR}:"
cat "${DIST_DIR}/checksums.txt"
echo "--- release-policy.json ---"
cat "${DIST_DIR}/release-policy.json"
