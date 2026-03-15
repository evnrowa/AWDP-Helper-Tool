#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TOOL_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"

JAVA_BIN="java"
if [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/java" ]]; then
  JAVA_BIN="${JAVA_HOME}/bin/java"
fi

read_java_major_version() {
  local raw_version major_version
  raw_version="$("$JAVA_BIN" -XshowSettings:properties -version 2>&1 | awk -F'= ' '/^[[:space:]]*java.version = / { print $2; exit }')"
  if [[ -z "$raw_version" ]]; then
    return 1
  fi

  major_version="${raw_version%%.*}"
  if [[ "$raw_version" == 1.* ]]; then
    major_version="$(printf '%s' "$raw_version" | cut -d. -f2)"
  fi

  if [[ "$major_version" =~ ^[0-9]+$ ]]; then
    printf '%s' "$major_version"
    return 0
  fi

  return 1
}

require_java_21() {
  local java_major
  if ! java_major="$(read_java_major_version)"; then
    echo "ERROR: Failed to detect Java version from $JAVA_BIN. Please use JDK 21 or newer." >&2
    exit 2
  fi

  if (( java_major < 21 )); then
    echo "ERROR: Java 21 or newer is required, but found Java $java_major at $JAVA_BIN." >&2
    echo "Please set JAVA_HOME to a JDK 21+ installation or put a compatible java on your PATH." >&2
    exit 2
  fi
}

read_required_ghidra_version() {
  local f="$TOOL_ROOT/ghidra-version.txt"
  if [[ -f "$f" ]]; then
    local v
    v="$(tr -d '\r\n' <"$f" | xargs || true)"
    if [[ -n "$v" ]]; then
      printf '%s' "$v"
      return 0
    fi
  fi
  printf '%s' "latest"
}

find_ghidra_home() {
  local candidate=""

  if [[ -n "${GHIDRA_HOME:-}" && -f "${GHIDRA_HOME}/Ghidra/application.properties" ]]; then
    printf '%s' "$GHIDRA_HOME"
    return 0
  fi

  # Prefer <tool_root>/ghidra (dev layout).
  if [[ -f "$TOOL_ROOT/ghidra/Ghidra/application.properties" ]]; then
    printf '%s' "$TOOL_ROOT/ghidra"
    return 0
  fi

  # Prefer <tool_root>/ghidra/ghidra_* (downloaded layout).
  for candidate in "$TOOL_ROOT/ghidra"/ghidra_*; do
    if [[ -f "$candidate/Ghidra/application.properties" ]]; then
      printf '%s' "$candidate"
      return 0
    fi
  done

  return 1
}

download_ghidra() {
  local version="$1"
  local install_dir="$TOOL_ROOT/ghidra"

  if command -v python3 >/dev/null 2>&1; then
    :
  else
    echo "ERROR: python3 not found (needed to resolve Ghidra download URL). Please install python3 or set GHIDRA_HOME." >&2
    exit 2
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: curl not found. Please install curl or set GHIDRA_HOME." >&2
    exit 2
  fi
  if ! command -v unzip >/dev/null 2>&1; then
    echo "ERROR: unzip not found. Please install unzip or set GHIDRA_HOME." >&2
    exit 2
  fi

  mkdir -p "$install_dir"

  local tmp_dir zip_path extract_root extracted_dir asset_url
  tmp_dir="$(mktemp -d)"
  zip_path="$tmp_dir/ghidra.zip"
  extract_root="$tmp_dir/extract"
  mkdir -p "$extract_root"

  asset_url="$(python3 - <<'PY'
import json, os, sys, urllib.request

version = (os.environ.get("GHIDRA_VERSION") or "latest").strip()
repo = "https://api.github.com/repos/NationalSecurityAgency/ghidra"

def pick_asset(release):
    for a in release.get("assets", []) or []:
        name = (a.get("name") or "").lower()
        if name.endswith(".zip") and "ghidra_" in name and "public" in name:
            return a.get("browser_download_url")
    for a in release.get("assets", []) or []:
        name = (a.get("name") or "").lower()
        if name.endswith(".zip") and "ghidra_" in name:
            return a.get("browser_download_url")
    return None

def read_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "AWDP-Helper-Tool"})
    with urllib.request.urlopen(req) as resp:
        return json.load(resp)

if version.lower() in ("", "latest"):
    rel = read_json(f"{repo}/releases/latest")
    url = pick_asset(rel)
    if not url:
        raise SystemExit("No ghidra zip asset found in latest release")
    print(url)
    raise SystemExit(0)

releases = read_json(f"{repo}/releases?per_page=100")
target = version.lower()
for rel in releases:
    for a in rel.get("assets", []) or []:
        name = (a.get("name") or "").lower()
        if name.startswith(f"ghidra_{target}") and name.endswith(".zip"):
            print(a.get("browser_download_url"))
            raise SystemExit(0)
    rel_name = (rel.get("name") or "").lower()
    if target in rel_name:
        url = pick_asset(rel)
        if url:
            print(url)
            raise SystemExit(0)

raise SystemExit(f"No ghidra zip asset found for version={version!r} (try setting ghidra-version.txt to 'latest')")
PY
  )"

  echo "Ghidra not found; downloading ($version)..." >&2
  curl -L "$asset_url" -o "$zip_path"
  unzip -q "$zip_path" -d "$extract_root"

  extracted_dir="$(find "$extract_root" -maxdepth 2 -type d -name "ghidra_*" -print -quit)"
  if [[ -z "$extracted_dir" ]]; then
    echo "ERROR: Failed to locate extracted Ghidra directory" >&2
    exit 2
  fi

  # Move into install_dir/ghidra_xx (keeps upstream directory name).
  local dest="$install_dir/$(basename "$extracted_dir")"
  if [[ -d "$dest" ]]; then
    echo "Ghidra already present at $dest; skipping install." >&2
    return 0
  fi
  mv "$extracted_dir" "$dest"
  echo "Ghidra installed at $dest" >&2
}

GHIDRA_HOME=""
if GHIDRA_HOME="$(find_ghidra_home)"; then
  :
else
  GHIDRA_VERSION="$(read_required_ghidra_version)"
  export GHIDRA_VERSION
  download_ghidra "$GHIDRA_VERSION"
  GHIDRA_HOME="$(find_ghidra_home)"
fi

if [[ -z "$GHIDRA_HOME" ]]; then
  echo "ERROR: Ghidra not found; set GHIDRA_HOME or ensure it exists under $TOOL_ROOT/ghidra" >&2
  exit 2
fi

require_java_21

JVM_OPTS=(
  "-Xmx${AWDP_MAX_HEAP:-2G}"
  "-Dghidra.home=$GHIDRA_HOME"
  "--add-opens=java.base/java.lang=ALL-UNNAMED"
  "--add-opens=java.base/java.lang.reflect=ALL-UNNAMED"
  "--add-opens=java.base/java.io=ALL-UNNAMED"
  "--add-opens=java.base/java.nio=ALL-UNNAMED"
  "--add-opens=java.base/java.util=ALL-UNNAMED"
  "--add-opens=java.desktop/java.awt=ALL-UNNAMED"
  "--add-opens=java.desktop/javax.swing=ALL-UNNAMED"
)

if [[ -n "${AWDP_JAVA_OPTS:-}" ]]; then
  # shellcheck disable=SC2206
  EXTRA_JVM_OPTS=( ${AWDP_JAVA_OPTS} )
  JVM_OPTS+=("${EXTRA_JVM_OPTS[@]}")
fi

exec "$JAVA_BIN" "${JVM_OPTS[@]}" -jar "$TOOL_ROOT/lib/awdp-helper-tool-all.jar" "$@"
