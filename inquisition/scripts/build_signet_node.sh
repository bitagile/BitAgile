#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INQUISITION_PINNED_COMMIT="3db09a1b5821b049af295091055c39e0f80846c7"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/bitagile-target-signet}"
export CARGO_TARGET_DIR

MODE="check-only"
MANIFEST_OUT="${MANIFEST_OUT:-/tmp/bitagile-signet-build-manifest.json}"
IMAGE_TAG="${IMAGE_TAG:-bitagile/inquisition-signet:v0.3.1}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check-only)
      MODE="check-only"
      shift
      ;;
    --docker)
      MODE="docker"
      shift
      ;;
    --manifest-out)
      MANIFEST_OUT="$2"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--check-only | --docker] [--manifest-out <path>]" >&2
      exit 2
      ;;
  esac
done

echo "=== [1/3] Building locked libbitagile_verify.a and recording SHA-256 ==="
CARGO_EXTRA_ARGS=()
if [[ "${BITAGILE_CARGO_OFFLINE:-0}" == "1" ]]; then
  CARGO_EXTRA_ARGS+=(--offline)
fi
cargo build --release --locked "${CARGO_EXTRA_ARGS[@]}" -p bitagile-ffi --manifest-path "${REPO_ROOT}/Cargo.toml"
STATIC_LIB="${CARGO_TARGET_DIR}/release/libbitagile_verify.a"
LIB_SHA256="$(shasum -a 256 "${STATIC_LIB}" | awk '{print $1}')"
GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD)"

P1="${REPO_ROOT}/inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch"
P2="${REPO_ROOT}/inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch"
P3="${REPO_ROOT}/inquisition/patches/0003-bitagile-signet-runtime-params.patch"
DOCKERFILE="${REPO_ROOT}/inquisition/docker/Dockerfile.signet"

for f in "${P1}" "${P2}" "${P3}" "${DOCKERFILE}"; do
  if [[ ! -s "${f}" ]]; then
    echo "ERROR: missing required Signet build artifact: ${f}" >&2
    exit 1
  fi
done

P1_SHA="$(shasum -a 256 "${P1}" | awk '{print $1}')"
P2_SHA="$(shasum -a 256 "${P2}" | awk '{print $1}')"
P3_SHA="$(shasum -a 256 "${P3}" | awk '{print $1}')"
DF_SHA="$(shasum -a 256 "${DOCKERFILE}" | awk '{print $1}')"

grep -q "ARG INQUISITION_COMMIT=${INQUISITION_PINNED_COMMIT}" "${DOCKERFILE}"

echo "=== [2/3] Verifying sequential 0001 -> 0002 -> 0003 patch application ==="
INQ_SRC="${INQUISITION_DIR:-/tmp/inq-ext/inquisition}"
PATCH_CHECK_STATUS="skipped_no_local_clone"
if [[ -d "${INQ_SRC}/.git" ]]; then
  VERIFY_TMP="$(mktemp -d "${TMPDIR:-/tmp}/bitagile-s4a-patchcheck.XXXXXX")"
  trap 'rm -rf "${VERIFY_TMP}"' EXIT
  cp -R "${INQ_SRC}" "${VERIFY_TMP}/inq"
  git -C "${VERIFY_TMP}/inq" apply --check "${P1}"
  git -C "${VERIFY_TMP}/inq" apply "${P1}"
  git -C "${VERIFY_TMP}/inq" apply --check "${P2}"
  git -C "${VERIFY_TMP}/inq" apply "${P2}"
  git -C "${VERIFY_TMP}/inq" apply --check "${P3}"
  git -C "${VERIFY_TMP}/inq" apply "${P3}"
  PATCH_CHECK_STATUS="verified_against_${INQUISITION_PINNED_COMMIT}"
  echo "  -> PASS (0001 + 0002 + 0003 apply cleanly onto Bitcoin Inquisition ${INQUISITION_PINNED_COMMIT})"
fi

if [[ "${MODE}" == "docker" ]]; then
  echo "=== [3/3] Building reproducible Docker image ${IMAGE_TAG} ==="
  docker build -f "${DOCKERFILE}" -t "${IMAGE_TAG}" "${REPO_ROOT}"
else
  echo "=== [3/3] Emitting reproducible build manifest (${MANIFEST_OUT}) ==="
fi

cat > "${MANIFEST_OUT}" <<EOF
{
  "bitagile_git_commit": "${GIT_COMMIT}",
  "inquisition_base_commit": "${INQUISITION_PINNED_COMMIT}",
  "libbitagile_verify_sha256": "${LIB_SHA256}",
  "dockerfile_signet_sha256": "${DF_SHA}",
  "patches": {
    "0001_bip360_p2mr_sha256": "${P1_SHA}",
    "0002_bitagile_ffi_vcu_sha256": "${P2_SHA}",
    "0003_signet_runtime_params_sha256": "${P3_SHA}"
  },
  "patch_apply_status": "${PATCH_CHECK_STATUS}"
}
EOF

cat "${MANIFEST_OUT}"
