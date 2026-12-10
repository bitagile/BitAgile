#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

BITAGILE_PROVER_DEVICE="$(printf '%s' "${BITAGILE_PROVER_DEVICE:-${PROVER_DEVICE:-cpu}}" | tr '[:upper:]' '[:lower:]')"
PROVER_DEVICE="$BITAGILE_PROVER_DEVICE"
case "$PROVER_DEVICE" in
  cpu|cuda|metal) ;;
  *)
    echo "ERROR: Invalid BITAGILE_PROVER_DEVICE='${PROVER_DEVICE}'. Expected one of: cpu, cuda, metal." >&2
    exit 2
    ;;
esac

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

GPU_MODEL="none"
if [[ "$PROVER_DEVICE" == "cuda" ]]; then
  if command -v nvidia-smi >/dev/null 2>&1; then
    GPU_NAME="$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -n1 | xargs || true)"
    GPU_MEM="$(nvidia-smi --query-gpu=memory.total --format=csv,noheader 2>/dev/null | head -n1 | xargs || true)"
    if [[ -n "$GPU_NAME" && -n "$GPU_MEM" ]]; then
      GPU_MODEL="${GPU_NAME} (${GPU_MEM})"
    elif [[ -n "$GPU_NAME" ]]; then
      GPU_MODEL="${GPU_NAME}"
    else
      GPU_MODEL="unknown-nvidia-gpu"
    fi
  else
    GPU_MODEL="unknown-nvidia-gpu"
  fi
elif [[ "$PROVER_DEVICE" == "metal" ]]; then
  if [[ "$(uname -s)" == "Darwin" ]] && command -v system_profiler >/dev/null 2>&1; then
    METAL_CHIP="$(system_profiler SPDisplaysDataType 2>/dev/null | awk -F': ' '/Chipset Model/ {print $2; exit}' | xargs || true)"
    METAL_CORES="$(system_profiler SPDisplaysDataType 2>/dev/null | awk -F': ' '/Total Number of Cores/ {print $2; exit}' | xargs || true)"
    if [[ -n "$METAL_CHIP" && -n "$METAL_CORES" ]]; then
      GPU_MODEL="${METAL_CHIP} (${METAL_CORES}-core Metal)"
    elif [[ -n "$METAL_CHIP" ]]; then
      GPU_MODEL="${METAL_CHIP} (Metal)"
    else
      GPU_MODEL="${CPU_BRAND} (Metal)"
    fi
  else
    GPU_MODEL="metal-gpu"
  fi
fi

if [[ "$PROVER_DEVICE" == "cpu" ]]; then
  HARDWARE_WITH_DEVICE="${HARDWARE}"
else
  HARDWARE_WITH_DEVICE="${HARDWARE} + ${GPU_MODEL}"
fi

RUSTC_VER="$(rustc --version 2>/dev/null || echo 'rustc unknown')"
RZ_VER="$(cargo risczero --version 2>/dev/null | tr '\n' ' ' | xargs || echo 'not-installed')"

if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  HEAD_SHORT="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo 'none')"
  DIFF_LINES="$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null || true)"
  if [[ -n "$DIFF_LINES" ]]; then
    if command -v shasum >/dev/null 2>&1; then
      DIFF_HASH="$( (git -C "$REPO_ROOT" diff HEAD 2>/dev/null; echo "$DIFF_LINES") | shasum -a 256 | cut -c1-8 )"
    else
      DIFF_HASH="$( (git -C "$REPO_ROOT" diff HEAD 2>/dev/null; echo "$DIFF_LINES") | sha256sum | cut -c1-8 )"
    fi
    GIT_COMMIT="uncommitted+${HEAD_SHORT}-${DIFF_HASH}"
  else
    GIT_COMMIT="${HEAD_SHORT}"
  fi
else
  GIT_COMMIT="unknown"
fi

if [[ "${1:-}" == "--export" ]]; then
  printf 'PROVER_DEVICE=%q\n' "$PROVER_DEVICE"
  printf 'GPU_MODEL=%q\n' "$GPU_MODEL"
  printf 'HARDWARE=%q\n' "$HARDWARE"
  printf 'HARDWARE_WITH_DEVICE=%q\n' "$HARDWARE_WITH_DEVICE"
  printf 'OS_VER=%q\n' "$OS_VER"
  printf 'RUSTC_VER=%q\n' "$RUSTC_VER"
  printf 'RZ_VER=%q\n' "$RZ_VER"
  printf 'GIT_COMMIT=%q\n' "$GIT_COMMIT"
else
  echo "prover_device: ${PROVER_DEVICE}"
  echo "gpu_model: ${GPU_MODEL}"
  echo "hardware: ${HARDWARE_WITH_DEVICE}"
  echo "os: ${OS_VER}"
  echo "rustc: ${RUSTC_VER}"
  echo "risczero: ${RZ_VER}"
  echo "git_commit: ${GIT_COMMIT}"
fi
