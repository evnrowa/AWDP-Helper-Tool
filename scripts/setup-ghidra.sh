#!/usr/bin/env bash
set -euo pipefail

# Downloads the latest Ghidra release and unpacks it into ./ghidra,
# stripping the top-level directory so ghidra/ contains ghidra.jar and lib/.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GHIDRA_DIR="$ROOT_DIR/ghidra"

if [[ -d "$GHIDRA_DIR" ]]; then
  echo "ghidra/ already present; skipping download."
  exit 0
fi

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

echo "Fetching latest Ghidra release metadata..."
ASSET_URL=$(python3 - <<'PY'
import json, sys, urllib.request
api = "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest"
with urllib.request.urlopen(api) as resp:
    data = json.load(resp)
assets = data.get("assets", [])
for a in assets:
    name = a.get("name","")
    if name.lower().endswith(".zip") and "ghidra" in name:
        print(a.get("browser_download_url"))
        sys.exit(0)
raise SystemExit("No ghidra zip asset found in latest release")
PY
)

echo "Downloading $ASSET_URL ..."
ZIP_PATH="$TMP_DIR/ghidra.zip"
curl -L "$ASSET_URL" -o "$ZIP_PATH"

echo "Extracting..."
unzip -q "$ZIP_PATH" -d "$TMP_DIR"
EXTRACTED_DIR=$(find "$TMP_DIR" -maxdepth 1 -type d -name "ghidra_*" -print -quit)
if [[ -z "$EXTRACTED_DIR" ]]; then
  echo "Failed to locate extracted Ghidra directory" >&2
  exit 1
fi

mkdir -p "$GHIDRA_DIR"
rsync -a "$EXTRACTED_DIR"/ "$GHIDRA_DIR"/

echo "Ghidra unpacked into $GHIDRA_DIR"
