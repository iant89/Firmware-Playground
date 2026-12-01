#!/usr/bin/env bash
# Builds ENTERPRISE-UI at a pinned commit and packs it as a tarball that the
# frontend depends on (`file:.vendor/...`). ENTERPRISE-UI is not published to
# npm and its repository has no built dist/, so this is the reproducible path.
#
# Usage: scripts/vendor-enterprise-ui.sh [commit]
set -euo pipefail

REPO_URL="https://github.com/iant89/ENTERPRISE-UI.git"
PINNED_COMMIT="${1:-ee4e12fb1e376436453dc05f37953f5989929ec5}"

root="$(cd "$(dirname "$0")/.." && pwd)"
vendor="$root/frontend/.vendor"
checkout="$vendor/ENTERPRISE-UI"

mkdir -p "$vendor"
if [ ! -d "$checkout/.git" ]; then
  git clone --quiet "$REPO_URL" "$checkout"
fi
git -C "$checkout" fetch --quiet origin
git -C "$checkout" checkout --quiet --detach "$PINNED_COMMIT"

(
  cd "$checkout"
  npm ci --no-audit --no-fund
  npm run build:lib
  rm -f "$vendor"/enterprise-ui-react-*.tgz
  npm pack --pack-destination "$vendor" --quiet
)

echo "ENTERPRISE-UI $PINNED_COMMIT packed into $vendor"
ls "$vendor"/enterprise-ui-react-*.tgz
