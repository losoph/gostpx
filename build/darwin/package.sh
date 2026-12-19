#!/usr/bin/env bash
set -euo pipefail

# Usage: package.sh <binary_path> <version> [output_app_dir] [build_number] [output_zip]
BIN_PATH="${1:-work/gostpx}"
VERSION="${2:-v0.2.0-alpha.1}"
APP_DEST="${3:-work/gostpx.app}"
BUILD_NUM="${4:-${GITHUB_RUN_NUMBER:-1}}"
ZIP_DEST="${5:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [ ! -f "$BIN_PATH" ]; then
  echo "Error: binary not found at $BIN_PATH" >&2
  exit 1
fi

# Google Drive and other cloud filesystems add extended attributes that make
# codesign verification fail. Assemble and sign in a clean local staging
# directory, then export the verified bundle from there.
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gostpx-package.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT
STAGE_APP="$STAGE_DIR/$(basename "$APP_DEST")"

mkdir -p "$STAGE_APP/Contents/MacOS"
cp "$BIN_PATH" "$STAGE_APP/Contents/MacOS/gostpx"
chmod +x "$STAGE_APP/Contents/MacOS/gostpx"

# CFBundleShortVersionString must be numeric: v0.2.0-alpha.1 -> 0.2.0
SHORT_VER="${VERSION#v}"
SHORT_VER="${SHORT_VER%%-*}"

sed -e "s/__SHORT_VERSION__/$SHORT_VER/" -e "s/__BUILD__/$BUILD_NUM/" \
  "$SCRIPT_DIR/Info.plist" > "$STAGE_APP/Contents/Info.plist"

plutil -lint "$STAGE_APP/Contents/Info.plist"

# Remove extended attributes (resource fork/Finder information/cloud metadata)
# before signing. Staging on the local filesystem keeps them from reappearing.
xattr -cr "$STAGE_APP" 2>/dev/null || true
xattr -c "$STAGE_APP" 2>/dev/null || true
xattr -dr com.apple.FinderInfo "$STAGE_APP" 2>/dev/null || true
xattr -d com.apple.FinderInfo "$STAGE_APP" 2>/dev/null || true
dot_clean "$STAGE_APP" 2>/dev/null || true

# Ad-hoc signature: no Developer ID (ADR-005), but required for macOS execution
codesign --force --deep --sign - "$STAGE_APP"
codesign --verify --verbose "$STAGE_APP"

if [ -n "$ZIP_DEST" ]; then
  mkdir -p "$(dirname "$ZIP_DEST")"
  ditto -c -k --keepParent --norsrc --noextattr --noqtn --noacl "$STAGE_APP" "$ZIP_DEST"
  VERIFY_DIR="$STAGE_DIR/verify"
  mkdir -p "$VERIFY_DIR"
  unzip -q "$ZIP_DEST" -d "$VERIFY_DIR"
  codesign --verify --verbose "$VERIFY_DIR/$(basename "$APP_DEST")"
  echo "Created archive $ZIP_DEST"
fi

# Keep the caller-visible .app path for local runs and CI smoke tests. The
# signed zip above is produced from the clean staging bundle, not this copy.
rm -rf "$APP_DEST"
mkdir -p "$(dirname "$APP_DEST")"
ditto --norsrc --noextattr --noqtn --noacl "$STAGE_APP" "$APP_DEST"
xattr -cr "$APP_DEST" 2>/dev/null || true

echo "Successfully assembled $APP_DEST"
