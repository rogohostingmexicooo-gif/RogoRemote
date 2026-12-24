#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BASE=c8fcee54fa301850cbe22190e0c2dc38ba4f67bf
SUB=4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae

test "$#" -eq 1

DEST="$1"

test ! -e "$DEST"
test ! -L "$DEST"

echo "===== VERIFY X86 PATCHES ====="

(
    cd "$ROOT/patches-x86"

    if command -v sha256sum >/dev/null 2>&1
    then
        sha256sum --strict -c SHA256SUMS
    else
        shasum -a 256 -c SHA256SUMS
    fi
)

echo "===== PREPARE UPSTREAM SOURCE ====="

git clone --no-checkout \
https://github.com/rustdesk/rustdesk.git \
"$DEST"

git -C "$DEST" checkout --detach "$BASE"

test "$(git -C "$DEST" rev-parse HEAD)" = "$BASE"

git -C "$DEST" submodule update --init --recursive

HBB="$DEST/libs/hbb_common"

test "$(git -C "$HBB" rev-parse HEAD)" = "$SUB"

test -z "$(git -C "$DEST" status --porcelain)"
test -z "$(git -C "$HBB" status --porcelain)"

echo "===== VALIDATE PATCHES ====="

git -C "$DEST" apply --check \
"$ROOT/patches-x86/rogoremote-main.patch"

git -C "$HBB" apply --check \
"$ROOT/patches-x86/rogoremote-hbb-common.patch"

echo "===== APPLY PATCHES ====="

git -C "$DEST" apply \
"$ROOT/patches-x86/rogoremote-main.patch"

git -C "$HBB" apply \
"$ROOT/patches-x86/rogoremote-hbb-common.patch"

echo "===== VERIFY REVERSIBILITY ====="

git -C "$DEST" apply --reverse --check \
"$ROOT/patches-x86/rogoremote-main.patch"

git -C "$HBB" apply --reverse --check \
"$ROOT/patches-x86/rogoremote-hbb-common.patch"

echo "===== APPLY BRANDING ====="

bash "$ROOT/scripts/apply-branding.sh" "$DEST"

echo "===== VALIDATE SOURCE ====="

git -C "$DEST" diff --check
git -C "$HBB" diff --check

echo "ROGOREMOTE X86 SOURCE PREPARED"
