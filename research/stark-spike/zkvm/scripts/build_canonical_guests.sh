#!/usr/bin/env bash
set -euo pipefail

# Canonical cross-platform reproducible guest build using RISC Zero's Docker builder
# (risczero/risc0-guest-builder:r0.1.97.0, --platform=linux/amd64).
# Run on any machine with Docker (aarch64 macOS or x86_64 Linux) to build all four
# guest ELFs, export them to research/stark-spike/zkvm/guest-elfs/ with SHA256SUMS.txt,
# and update research/stark-spike/results/raw/zkvm_image_ids.json.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZKVM_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SPIKE_DIR="$(cd "$ZKVM_DIR/.." && pwd)"
ELF_DIR="$ZKVM_DIR/guest-elfs"
IDS_JSON="$SPIKE_DIR/results/raw/zkvm_image_ids.json"

export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:$PATH"
export RISC0_USE_DOCKER=1
export RISC0_BUILD_LOCKED=1
export RISC0_DOCKER_CONTAINER_TAG="${RISC0_DOCKER_CONTAINER_TAG:-r0.1.97.0}"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker CLI not found on PATH. Install/start Docker Desktop first." >&2
  exit 1
fi
docker info >/dev/null

echo "Building canonical Docker guests (tag=$RISC0_DOCKER_CONTAINER_TAG)..."
(cd "$ZKVM_DIR" && cargo build --release --locked -p host)

HOST_BIN="$ZKVM_DIR/target/release/host"
mkdir -p "$ELF_DIR"
"$HOST_BIN" export-elfs "$ELF_DIR"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$ELF_DIR" && sha256sum mldsa_verify.bin mldsa_verify_accel.bin seed_lift.bin seed_lift_accel.bin > SHA256SUMS.txt)
else
  (cd "$ELF_DIR" && shasum -a 256 mldsa_verify.bin mldsa_verify_accel.bin seed_lift.bin seed_lift_accel.bin > SHA256SUMS.txt)
fi

"$HOST_BIN" image-id > "$IDS_JSON"
echo "Updated $IDS_JSON:"
cat "$IDS_JSON"
echo ""
echo "Updated $ELF_DIR/SHA256SUMS.txt:"
cat "$ELF_DIR/SHA256SUMS.txt"
