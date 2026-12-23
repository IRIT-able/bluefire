#!/usr/bin/env bash
# The toolkitHash that results.ndjson records for a round, computed for any commit of the hardening scripts: use it to
# check which commit a row played. A row with an overlay matches no commit.
#   lab/proxmox/tools/toolkit-hash.sh [commit] [checkout]      (default: HEAD of ~/cp-linux-hardening)
set -euo pipefail
commit=${1:-HEAD} repo=${2:-$HOME/cp-linux-hardening}
sha=$(git -C "$repo" rev-parse --verify "$commit^{commit}")
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git -C "$repo" archive "$sha" | tar -x -C "$tmp"
hash=$(cd "$tmp" && find . -type f -print0 | xargs -0 sha256sum | sed 's/^\([0-9a-f]*\) [ *]\.\//\1 /' | LC_ALL=C sort | sha256sum)
echo "$sha ${hash%% *}"
