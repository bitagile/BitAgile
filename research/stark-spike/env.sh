#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if [[ "$(uname -s)" == "Darwin" ]]; then
  CPU_BRAND="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo 'Apple Silicon')"
  CPU_CORES="$(sysctl -n hw.ncpu 2>/dev/null || echo '?')"
  MEM_BYTES="$(sysctl -n hw.memsize 2>/dev/null || echo '0')"
  MEM_GIB="$(( MEM_BYTES / 1073741824 ))"
  HARDWARE="${CPU_BRAND} (${CPU_CORES}c, ${MEM_GIB}GiB)"
  OS_VER="macOS $(sw_vers -productVersion 2>/dev/null || uname -r) ($(uname -m))"
else
  CPU_BRAND="$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | xargs || uname -p)"
  CPU_CORES="$(nproc 2>/dev/null || echo '?')"
  MEM_KIB="$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo '0')"
  MEM_GIB="$(( MEM_KIB / 1048576 ))"
  HARDWARE="${CPU_BRAND} (${CPU_CORES}c, ${MEM_GIB}GiB)"
  OS_VER="$(uname -sr) ($(uname -m))"
fi

RUSTC_VER="$(rustc --version 2>/dev/null || echo 'rustc unknown')"
RZ_VER="$(cargo risczero --version 2>/dev/null | tr '\n' ' ' | xargs || echo 'not-installed')"

if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  HEAD_SHORT="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo 'none')"
  DIFF_LINES="$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null || true)"
  if [[ -n "$DIFF_LINES" ]]; then
    DIFF_HASH="$( (git -C "$REPO_ROOT" diff HEAD 2>/dev/null; echo "$DIFF_LINES") | shasum -a 256 | cut -c1-8 )"
    GIT_COMMIT="uncommitted+${HEAD_SHORT}-${DIFF_HASH}"
  else
    GIT_COMMIT="${HEAD_SHORT}"
  fi
else
  GIT_COMMIT="unknown"
fi

if [[ "${1:-}" == "--export" ]]; then
  printf 'HARDWARE=%q\n' "$HARDWARE"
  printf 'OS_VER=%q\n' "$OS_VER"
  printf 'RUSTC_VER=%q\n' "$RUSTC_VER"
  printf 'RZ_VER=%q\n' "$RZ_VER"
  printf 'GIT_COMMIT=%q\n' "$GIT_COMMIT"
else
  echo "hardware: ${HARDWARE}"
  echo "os: ${OS_VER}"
  echo "rustc: ${RUSTC_VER}"
  echo "risczero: ${RZ_VER}"
  echo "git_commit: ${GIT_COMMIT}"
fi
