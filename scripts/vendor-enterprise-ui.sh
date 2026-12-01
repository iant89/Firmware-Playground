#!/usr/bin/env bash
# Builds ENTERPRISE-UI at a pinned commit and writes the tarball the frontend depends on
# (frontend/vendor/enterprise-ui-react-0.1.0.tgz). ENTERPRISE-UI is not published to npm,
# so this is how the tarball is refreshed. Commit the result when it changes.
#
# Usage: scripts/vendor-enterprise-ui.sh [commit]
set -euo pipefail

REPO_URL="https://github.com/iant89/ENTERPRISE-UI.git"
PINNED_COMMIT="${1:-ee4e12fb1e376436453dc05f37953f5989929ec5}"

root="$(cd "$(dirname "$0")/.." && pwd)"
vendor="$root/frontend/vendor"
workdir="$root/frontend/.vendor-build"
checkout="$workdir/ENTERPRISE-UI"

mkdir -p "$vendor" "$workdir"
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

echo "ENTERPRISE-UI $PINNED_COMMIT packed into $vendor (checkout kept in $workdir)"
ls "$vendor"/enterprise-ui-react-*.tgz
