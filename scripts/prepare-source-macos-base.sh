#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
export GIT_TERMINAL_PROMPT=0

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${1:?Specify a new source directory}"

REV=c8fcee54fa301850cbe22190e0c2dc38ba4f67bf
HBB=4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae

test ! -e "$DEST"

git clone --no-checkout \
    https://github.com/rustdesk/rustdesk.git \
    "$DEST"

git -C "$DEST" checkout --detach "$REV"

git -C "$DEST" submodule update \
    --init --recursive

test "$(git -C "$DEST" rev-parse HEAD)" = "$REV"

test "$(git -C "$DEST/libs/hbb_common" \
    rev-parse HEAD)" = "$HBB"

git -C "$DEST" apply --check \
    "$ROOT/patches-macos/rogoremote-main.patch"

git -C "$DEST/libs/hbb_common" apply --check \
    "$ROOT/patches-macos/rogoremote-hbb-common.patch"

git -C "$DEST" apply \
    "$ROOT/patches-macos/rogoremote-main.patch"

git -C "$DEST/libs/hbb_common" apply \
    "$ROOT/patches-macos/rogoremote-hbb-common.patch"

git -C "$DEST" apply --reverse --check \
    "$ROOT/patches-macos/rogoremote-main.patch"

git -C "$DEST/libs/hbb_common" \
    apply --reverse --check \
    "$ROOT/patches-macos/rogoremote-hbb-common.patch"

echo "ROGOREMOTE_SOURCE_PREPARED"
