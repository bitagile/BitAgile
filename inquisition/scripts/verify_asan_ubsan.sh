#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:$PATH"

if [[ "$(uname -s)" == "Darwin" ]]; then
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-$(sw_vers -productVersion | cut -d. -f1,2)}"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_TMP="${TMPDIR:-/tmp}/bitagile-sprint3-asan"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/bitagile-target-asan}"
export CARGO_TARGET_DIR

mkdir -p "${WORK_TMP}"

echo "=== [1/4] Building reproducible static verifier libbitagile_verify.a ==="
cargo build --release --locked --offline -p bitagile-ffi --manifest-path "${REPO_ROOT}/Cargo.toml"
STATIC_LIB="${CARGO_TARGET_DIR}/release/libbitagile_verify.a"
shasum -a 256 "${STATIC_LIB}"

echo "=== [2/4] Exporting real FIPS 204 / FIPS 205 / BIP-340 signed Signet drill fixtures ==="
DRILL_JSON="${WORK_TMP}/signet_drill_vectors.json"
cargo run --release --locked --offline -p bitagile-ffi \
  --manifest-path "${REPO_ROOT}/Cargo.toml" \
  --example export_signet_drill_vectors > "${DRILL_JSON}"

INQ_SRC="${INQUISITION_DIR:-/tmp/inq-ext/inquisition}"
if [[ -d "${INQ_SRC}/.git" ]]; then
  echo "=== [3/4] Verifying patches (0001..0003) + binana.py codegen against Bitcoin Inquisition 29.x ==="
  PATCH_VERIFY_DIR="${WORK_TMP}/inq-apply-check"
  rm -rf "${PATCH_VERIFY_DIR}"
  cp -R "${INQ_SRC}" "${PATCH_VERIFY_DIR}"
  git -C "${PATCH_VERIFY_DIR}" apply --check "${REPO_ROOT}/inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch"
  git -C "${PATCH_VERIFY_DIR}" apply "${REPO_ROOT}/inquisition/patches/0001-bip360-p2mr-v0.13-heretical.patch"
  git -C "${PATCH_VERIFY_DIR}" apply --check "${REPO_ROOT}/inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch"
  git -C "${PATCH_VERIFY_DIR}" apply "${REPO_ROOT}/inquisition/patches/0002-bitagile-ffi-lifecycle-vcu.patch"
  if [[ -f "${REPO_ROOT}/inquisition/patches/0003-bitagile-signet-runtime-params.patch" ]]; then
    git -C "${PATCH_VERIFY_DIR}" apply --check "${REPO_ROOT}/inquisition/patches/0003-bitagile-signet-runtime-params.patch"
    git -C "${PATCH_VERIFY_DIR}" apply "${REPO_ROOT}/inquisition/patches/0003-bitagile-signet-runtime-params.patch"
  fi
  python3 "${PATCH_VERIFY_DIR}/src/binana.py" \
    "${PATCH_VERIFY_DIR}/src/binana" \
    "${WORK_TMP}/binana_generated.h" \
    "${WORK_TMP}/deployments_generated.json"
  grep -q "DEPLOYMENT_P2MR" "${WORK_TMP}/binana_generated.h"
  grep -q "DEPLOYMENT_BITAGILE" "${WORK_TMP}/binana_generated.h"
  echo "  -> PASS (all patches apply cleanly onto Inquisition 29.x and binana.py generates P2MR + BITAGILE)"
else
  echo "=== [3/4] Skipping live Inquisition git apply check (INQUISITION_DIR not present at ${INQ_SRC}) ==="
fi

echo "=== [4/4] Compiling & executing C++20 AddressSanitizer + UndefinedBehaviorSanitizer harness ==="
CXX_BIN="${CXX:-clang++}"
TEST_BIN="${WORK_TMP}/inquisition_consensus_asan_test"
EXTRA_LIBS=()
if [[ "$(uname -s)" == "Linux" ]]; then
  EXTRA_LIBS+=(-lpthread -ldl)
  export ASAN_OPTIONS="detect_leaks=1:halt_on_error=1:strict_string_checks=1:check_initialization_order=1"
else
  export ASAN_OPTIONS="halt_on_error=1:strict_string_checks=1:check_initialization_order=1"
fi
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

"${CXX_BIN}" -std=c++20 -O1 -g \
  -fsanitize=address,undefined \
  -fno-omit-frame-pointer \
  -Wall -Wextra -Werror \
  -I"${REPO_ROOT}/inquisition/include" \
  "${REPO_ROOT}/inquisition/tests/inquisition_consensus_asan_test.cpp" \
  "${STATIC_LIB}" \
  "${EXTRA_LIBS[@]+"${EXTRA_LIBS[@]}"}" \
  -o "${TEST_BIN}"

"${TEST_BIN}" \
  "${REPO_ROOT}/tests/vectors/bip360" \
  "${REPO_ROOT}/tests/vectors/sprint1_p2mr_vectors.json" \
  "${DRILL_JSON}"
