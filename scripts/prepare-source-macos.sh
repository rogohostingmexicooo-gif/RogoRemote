#!/usr/bin/env bash
set -Eeuo pipefail

test "$#" = 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$1"

bash "$ROOT/prepare-source-macos-base.sh" "$DEST"

bash "$ROOT/apply-branding.sh" "$DEST"
