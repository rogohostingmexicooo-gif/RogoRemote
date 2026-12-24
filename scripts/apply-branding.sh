#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C

test "$#" = 1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$(cd "$1" && pwd -P)"

test -d "$DEST/res"
test -d "$DEST/flutter/windows/runner/resources"

(
    cd "$ROOT/branding"

    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c SHA256SUMS
    else
        shasum -a 256 -c SHA256SUMS
    fi
)

install_asset() {
    local source="$1"
    local target="$2"

    test -f "$source"
    test -f "$target"
    test ! -L "$target"

    cp "$source" "$target"

    cmp "$source" "$target"

    echo "RECURSO INTEGRADO: $target"
}

install_asset \
    "$ROOT/branding/windows/icon.ico" \
    "$DEST/res/icon.ico"

install_asset \
    "$ROOT/branding/windows/tray-icon.ico" \
    "$DEST/res/tray-icon.ico"

install_asset \
    "$ROOT/branding/png/icon.png" \
    "$DEST/res/icon.png"

install_asset \
    "$ROOT/branding/windows/app_icon.ico" \
    "$DEST/flutter/windows/runner/resources/app_icon.ico"


test -d "$DEST/flutter/assets"

install_new_asset() {
    local source="$1"
    local target="$2"

    test -f "$source"
    test ! -e "$target"
    test ! -L "$target"

    cp "$source" "$target"
    cmp "$source" "$target"

    echo "RECURSO FLUTTER INTEGRADO: $target"
}

install_new_asset \
    "$ROOT/branding/png/flutter-icon.png" \
    "$DEST/flutter/assets/icon.png"

install_new_asset \
    "$ROOT/branding/windows/app_icon.ico" \
    "$DEST/flutter/assets/icon.ico"

install_new_asset \
    "$ROOT/branding/png/logo.png" \
    "$DEST/flutter/assets/logo.png"

echo "IDENTIDAD GRAFICA ROGOREMOTE: OK"
