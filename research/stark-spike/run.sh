#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.risc0/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export CARGO_NET_GIT_FETCH_WITH_CLI=true

SPIKE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZKVM_DIR="$SPIKE_DIR/zkvm"
P3_SCRIPT="$SPIKE_DIR/plonky3-probe/run.sh"
RESULTS_DIR="$SPIKE_DIR/results"
RAW_DIR="$RESULTS_DIR/raw"
CSV_PATH="$RESULTS_DIR/results.csv"

MODE="${1:-}"
if [[ -z "$MODE" ]]; then
  echo "Usage: BITAGILE_PROVER_DEVICE={cpu|cuda|metal} $0 {a|b|c|p3|all}" >&2
  exit 2
fi

BITAGILE_PROVER_DEVICE="$(printf '%s' "${BITAGILE_PROVER_DEVICE:-${PROVER_DEVICE:-cpu}}" | tr '[:upper:]' '[:lower:]')"
PROVER_DEVICE="$BITAGILE_PROVER_DEVICE"
case "$PROVER_DEVICE" in
  cpu|cuda|metal) ;;
  *)
    echo "ERROR: Invalid BITAGILE_PROVER_DEVICE='${PROVER_DEVICE}'. Expected one of: cpu, cuda, metal." >&2
    exit 2
    ;;
esac
export BITAGILE_PROVER_DEVICE PROVER_DEVICE

mkdir -p "$RESULTS_DIR" "$RAW_DIR"
if [[ ! -f "$CSV_PATH" ]]; then
  echo "bench_id,variant,stack,stack_version,proof_kind,n_items,cycles_or_rows,prove_s,verify_ms,proof_bytes,journal_bytes,verifier_peak_rss_mib,verifier_baseline_rss_mib,hash_in_commitments,security_bits_claimed,fri_params,accelerators,hardware,os,git_commit,notes" > "$CSV_PATH"
fi

measure_rss_bytes() {
  local time_log="$1"
  shift
  if [[ "$(uname -s)" == "Darwin" ]]; then
    /usr/bin/time -l "$@" 2>"$time_log" >/dev/null
    awk '/maximum resident set size/ {print $1}' "$time_log"
  else
    /usr/bin/time -v "$@" 2>"$time_log" >/dev/null
    awk -F: '/Maximum resident set size/ {gsub(/ /,"",$2); print $2 * 1024}' "$time_log"
  fi
}

clear_rows_for_bench_device() {
  local bench_upper="$1"
  python3 - "$CSV_PATH" "$bench_upper" "$PROVER_DEVICE" <<'PY'
import csv, pathlib, re, sys

p = pathlib.Path(sys.argv[1])
bid = sys.argv[2]
target_dev = sys.argv[3]

def extract_device(row_dict):
    accel = row_dict.get("accelerators", "")
    m = re.search(r"device=([^;,\s]+)", accel)
    if m:
        return m.group(1).lower()
    notes = row_dict.get("notes", "")
    m = re.search(r"prover_device=([^;,\s]+)", notes)
    if m:
        return m.group(1).lower()
    if "cpu-only" in notes:
        return "cpu"
    variant = row_dict.get("variant", "")
    for dev in ("cuda", "metal"):
        if variant.endswith(f"_{dev}"):
            return dev
    return "cpu"

with p.open("r", newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    fieldnames = reader.fieldnames
    kept = [
        r for r in reader
        if not (r.get("bench_id") == bid and extract_device(r) == target_dev)
    ]

with p.open("w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=fieldnames)
    w.writeheader()
    w.writerows(kept)
PY
}

# Run a command with timeout; on CUDA OOM retry with --segment-limit-po2 19 then 18.
# Sets global PROVE_CMD_RC and PROVE_USED_PO2.
run_prove_with_timeout_and_oom_retry() {
  local timeout_s="$1"
  local out_json="$2"
  local err_log="$3"
  shift 3

  PROVE_CMD_RC=0
  PROVE_USED_PO2=""

  local po2_candidates=("default")
  if [[ "$PROVER_DEVICE" == "cuda" ]]; then
    po2_candidates=("default" "19" "18")
  fi

  for po2 in "${po2_candidates[@]}"; do
    local extra_args=()
    if [[ "$po2" != "default" ]]; then
      extra_args=(--segment-limit-po2 "$po2")
      echo "RETRY: CUDA OOM detected; retrying with --segment-limit-po2 ${po2}" >&2
    fi
    set +e
    python3 -c '
import subprocess, sys
timeout_s = int(sys.argv[1])
try:
    subprocess.run(sys.argv[2:], check=True, timeout=timeout_s)
except subprocess.TimeoutExpired:
    sys.exit(124)
' "$timeout_s" "$@" ${extra_args[@]+"${extra_args[@]}"} > "$out_json" 2> "$err_log"
    local rc=$?
    set -e

    if [[ "$rc" -eq 0 ]]; then
      PROVE_CMD_RC=0
      if [[ "$po2" != "default" ]]; then
        PROVE_USED_PO2="$po2"
      fi
      return 0
    fi

    if [[ "$rc" -eq 124 ]]; then
      PROVE_CMD_RC=124
      return 0
    fi

    if [[ "$PROVER_DEVICE" == "cuda" ]] && grep -qiE "out of memory|CUDA_ERROR_OUT_OF_MEMORY|cudaMalloc|OOM" "$err_log"; then
      PROVE_CMD_RC="$rc"
      continue
    fi

    PROVE_CMD_RC="$rc"
    cat "$err_log" >&2
    return 0
  done
}

run_zkvm_bench() {
  local bench_upper="$1"  # A or B
  eval "$("$SPIKE_DIR/env.sh" --export)"

  local default_target="/tmp/bitagile-zkvm-target"
  if [[ "$PROVER_DEVICE" != "cpu" ]]; then
    default_target="/tmp/bitagile-zkvm-target-${PROVER_DEVICE}"
  fi
  export CARGO_TARGET_DIR="${BITAGILE_ZKVM_TARGET_DIR:-$default_target}"
  local work_dir="/tmp/bitagile-zkvm-work-${bench_upper}-${PROVER_DEVICE}"
  mkdir -p "$CARGO_TARGET_DIR" "$work_dir"

  if [[ -n "${BITAGILE_KEEP_RECEIPTS_DIR:-}" ]]; then
    mkdir -p "$BITAGILE_KEEP_RECEIPTS_DIR"
  fi

  local raw_prefix="zkvm"
  if [[ "$PROVER_DEVICE" != "cpu" ]]; then
    raw_prefix="zkvm_${PROVER_DEVICE}"
  fi

  clear_rows_for_bench_device "$bench_upper"

  local host_feature_args=()
  if [[ "$PROVER_DEVICE" == "cuda" ]]; then
    host_feature_args=(--features cuda)
    echo "=== [P1a/P1b] Building zkvm host (BITAGILE_PROVER_DEVICE=cuda, --features cuda, GPU=${GPU_MODEL}) ==="
  elif [[ "$PROVER_DEVICE" == "metal" ]]; then
    host_feature_args=(--features metal)
    echo "=== [P1a/P1b] Building zkvm host (BITAGILE_PROVER_DEVICE=metal, --features metal, GPU=${GPU_MODEL}) ==="
  else
    echo "=== [P1a/P1b] Building zkvm host & guest ELFs (BITAGILE_PROVER_DEVICE=${PROVER_DEVICE}, GPU=${GPU_MODEL}) ==="
  fi
  (cd "$ZKVM_DIR" && cargo build --release -p host ${host_feature_args[@]+"${host_feature_args[@]}"})
  local host_bin="$CARGO_TARGET_DIR/release/host"

  "$host_bin" image-id > "$RAW_DIR/${raw_prefix}_image_ids.json"
  echo "Guest image IDs:"
  cat "$RAW_DIR/${raw_prefix}_image_ids.json"

  local base_rss_bytes
  base_rss_bytes="$(measure_rss_bytes "$work_dir/noop.time" "$host_bin" noop)"
  echo "Baseline host noop RSS: ${base_rss_bytes} bytes"

  for accel_mode in "accel" "sw"; do
    local accel_flags=()
    if [[ "$accel_mode" == "accel" ]]; then
      accel_flags=(--accel)
    fi

    # 1. Executor cycle count check
    "$host_bin" execute "$bench_upper" ${accel_flags[@]+"${accel_flags[@]}"} > "$RAW_DIR/${raw_prefix}_${bench_upper}_${accel_mode}_exec.json"

    # 2. Negative tamper test
    local neg_extra=()
    if [[ "$bench_upper" == "A" && "$accel_mode" == "accel" ]]; then
      neg_extra=(--prove-receipt)
    fi
    set +e
    "$host_bin" negative "$bench_upper" ${accel_flags[@]+"${accel_flags[@]}"} ${neg_extra[@]+"${neg_extra[@]}"} \
      > "$RAW_DIR/${raw_prefix}_${bench_upper}_${accel_mode}_neg.out" \
      2> "$RAW_DIR/${raw_prefix}_${bench_upper}_${accel_mode}_neg.err"
    local neg_rc=$?
    set -e
    if [[ "$neg_rc" -eq 0 ]] || ! grep -q "NEGATIVE_TEST_REJECTED" "$RAW_DIR/${raw_prefix}_${bench_upper}_${accel_mode}_neg.err"; then
      echo "ERROR: negative tamper test failed to reject for bench=${bench_upper} mode=${accel_mode} (rc=${neg_rc})" >&2
      exit 1
    fi

    # 3. Prove & verify modes
    local timeout_s="${BITAGILE_PROVE_TIMEOUT_S:-3600}"
    local comp_stem="${bench_upper}_composite_${accel_mode}"
    local comp_receipt="$work_dir/${comp_stem}.receipt"
    local comp_prove_json="$RAW_DIR/${raw_prefix}_${comp_stem}_prove.json"
    local comp_timed_out=0

    for kind in composite succinct; do
      local kind_slug="${kind//-/_}"
      local stem="${bench_upper}_${kind_slug}_${accel_mode}"
      local prove_json="$RAW_DIR/${raw_prefix}_${stem}_prove.json"
      local prove_err="$RAW_DIR/${raw_prefix}_${stem}_prove.err"
      local receipt_file="$work_dir/${stem}.receipt"

      if [[ "$kind" == "succinct" && "$comp_timed_out" -eq 1 ]]; then
        echo "--- Skipping bench=${bench_upper} kind=succinct mode=${accel_mode} device=${PROVER_DEVICE} (composite already exceeded ${timeout_s}s cap) ---"
        python3 - "$CSV_PATH" "$RAW_DIR/${raw_prefix}_${bench_upper}_${accel_mode}_exec.json" "$kind" "$accel_mode" "$base_rss_bytes" "$HARDWARE_WITH_DEVICE" "$OS_VER" "$GIT_COMMIT" "$timeout_s" "$PROVER_DEVICE" "$GPU_MODEL" <<'PY'
import csv, json, sys
csv_path, exec_p, kind, accel_mode, base_b, hw, os_ver, git_c, timeout_s, dev, gpu = sys.argv[1:]
ex = json.load(open(exec_p, encoding="utf-8"))
base_mib = int(base_b) / (1024.0 * 1024.0)
n = ex["n_items"]
guest_accel = ex["accelerators"]
variant = f"mldsa44_{n}x_{kind}_{accel_mode}" if dev == "cpu" else f"mldsa44_{n}x_{kind}_{accel_mode}_{dev}"
accel_col = f"{guest_accel};device={dev}"
notes = (
    f"prover_device={dev};gpu_model={gpu};image_id={ex.get('image_id', 'unknown')};"
    f"segments={ex['segments']};exec_cycles={ex['total_cycles']};timeout_cap_s={timeout_s};"
    f"reason=composite_exceeded_{timeout_s}s_cap_per_design_3.7;neg_tamper_rejected=true"
)
row = [
    ex["bench_id"], variant, "risc0-zkvm", "3.1.0", kind,
    n, ex["total_cycles"], f"timeout(>{timeout_s}s)", "n/a", "n/a", ex["journal_bytes"],
    "n/a", f"{base_mib:.2f}", "poseidon2",
    "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)",
    "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51",
    accel_col, hw, os_ver, git_c, notes
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
        python3 "$SPIKE_DIR/gen_report.py"
        continue
      fi

      echo "--- Proving bench=${bench_upper} kind=${kind} mode=${accel_mode} device=${PROVER_DEVICE} (cap=${timeout_s}s) ---"
      if [[ "$kind" == "succinct" && "$bench_upper" == "B" && -f "$comp_receipt" && -s "$comp_prove_json" ]]; then
        run_prove_with_timeout_and_oom_retry "$timeout_s" "$prove_json" "$prove_err" \
          "$host_bin" compress "$bench_upper" "$comp_receipt" --prove-json "$comp_prove_json" --out "$work_dir" ${accel_flags[@]+"${accel_flags[@]}"}
      else
        run_prove_with_timeout_and_oom_retry "$timeout_s" "$prove_json" "$prove_err" \
          "$host_bin" prove "$bench_upper" "$kind" ${accel_flags[@]+"${accel_flags[@]}"} --out "$work_dir" --runs "${BITAGILE_PROVE_RUNS:-3}"
      fi
      local prove_rc="$PROVE_CMD_RC"

      if [[ "$prove_rc" -eq 124 ]]; then
        echo "TIMEOUT: bench=${bench_upper} kind=${kind} mode=${accel_mode} device=${PROVER_DEVICE} exceeded ${timeout_s}s cap (design.md §3.7)" >&2
        rm -f "$prove_json" "$receipt_file"
        if [[ "$kind" == "composite" ]]; then
          comp_timed_out=1
        fi
        python3 - "$CSV_PATH" "$RAW_DIR/${raw_prefix}_${bench_upper}_${accel_mode}_exec.json" "$kind" "$accel_mode" "$base_rss_bytes" "$HARDWARE_WITH_DEVICE" "$OS_VER" "$GIT_COMMIT" "$timeout_s" "$PROVER_DEVICE" "$GPU_MODEL" <<'PY'
import csv, json, sys
csv_path, exec_p, kind, accel_mode, base_b, hw, os_ver, git_c, timeout_s, dev, gpu = sys.argv[1:]
ex = json.load(open(exec_p, encoding="utf-8"))
base_mib = int(base_b) / (1024.0 * 1024.0)
n = ex["n_items"]
guest_accel = ex["accelerators"]
variant = f"mldsa44_{n}x_{kind}_{accel_mode}" if dev == "cpu" else f"mldsa44_{n}x_{kind}_{accel_mode}_{dev}"
accel_col = f"{guest_accel};device={dev}"
notes = (
    f"prover_device={dev};gpu_model={gpu};image_id={ex.get('image_id', 'unknown')};"
    f"segments={ex['segments']};exec_cycles={ex['total_cycles']};timeout_cap_s={timeout_s};"
    f"reason=hit_{timeout_s}s_cap_per_design_3.7;neg_tamper_rejected=true"
)
row = [
    ex["bench_id"], variant, "risc0-zkvm", "3.1.0", kind,
    n, ex["total_cycles"], f"timeout(>{timeout_s}s)", "n/a", "n/a", ex["journal_bytes"],
    "n/a", f"{base_mib:.2f}", "poseidon2",
    "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)",
    "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51",
    accel_col, hw, os_ver, git_c, notes
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
        python3 "$SPIKE_DIR/gen_report.py"
        continue
      elif [[ "$prove_rc" -ne 0 ]]; then
        echo "ERROR: prove failed with exit code ${prove_rc} for bench=${bench_upper} kind=${kind} mode=${accel_mode} device=${PROVER_DEVICE}" >&2
        exit "$prove_rc"
      fi

      if [[ "$kind" == "succinct" && -n "${BITAGILE_KEEP_RECEIPTS_DIR:-}" && -f "$receipt_file" ]]; then
        cp "$receipt_file" "$BITAGILE_KEEP_RECEIPTS_DIR/${raw_prefix}_${stem}.receipt"
      fi

      "$host_bin" verify "$receipt_file" ${accel_flags[@]+"${accel_flags[@]}"} --iters 10 \
        > "$RAW_DIR/${raw_prefix}_${stem}_verify.json"

      local raw_rss_bytes
      raw_rss_bytes="$(measure_rss_bytes "$RAW_DIR/${raw_prefix}_${stem}_rss.log" "$host_bin" verify "$receipt_file" ${accel_flags[@]+"${accel_flags[@]}"} --iters 1)"

      python3 - "$CSV_PATH" "$prove_json" "$RAW_DIR/${raw_prefix}_${stem}_verify.json" "$raw_rss_bytes" "$base_rss_bytes" "$HARDWARE_WITH_DEVICE" "$OS_VER" "$GIT_COMMIT" "$PROVER_DEVICE" "$GPU_MODEL" "$PROVE_USED_PO2" <<'PY'
import csv, json, sys

csv_path, prove_p, verify_p, raw_b, base_b, hw, os_ver, git_c, dev, gpu, used_po2 = sys.argv[1:]
pm = json.load(open(prove_p, encoding="utf-8"))
vm = json.load(open(verify_p, encoding="utf-8"))

raw_mib = int(raw_b) / (1024.0 * 1024.0)
base_mib = int(base_b) / (1024.0 * 1024.0)
net_mib = max(0.0, raw_mib - base_mib)

fri_params = "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51"
sec_bits = "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)"

guest_accel = pm["accelerators"]
variant = pm["variant"] if dev == "cpu" else f"{pm['variant']}_{dev}"
accel_col = f"{guest_accel};device={dev}"
po2_note = f"segment_limit_po2={used_po2};" if used_po2 else ""

notes = (
    f"prover_device={dev};gpu_model={gpu};prover={pm['prover_backend']};"
    f"image_id={pm.get('image_id', 'unknown')};{po2_note}segments={pm['segments']};"
    f"user_cycles={pm['user_cycles']};seal_bytes={pm['seal_only_bytes']};"
    f"raw_rss_mib={raw_mib:.2f};net_rss_mib={net_mib:.2f};neg_tamper_rejected=true;"
    f"receipt_sha256={pm['receipt_sha256'][:16]}"
)

row = [
    pm["bench_id"],
    variant,
    pm["stack"],
    pm["stack_version"],
    pm["proof_kind"],
    pm["n_items"],
    pm["total_cycles"],
    f"{pm['prove_median_s']:.4f}",
    f"{vm['verify_median_ms']:.4f}",
    pm["proof_bytes"],
    pm["journal_bytes"],
    f"{net_mib:.2f}",
    f"{base_mib:.2f}",
    pm["hash_in_commitments"],
    sec_bits,
    fri_params,
    accel_col,
    hw,
    os_ver,
    git_c,
    notes,
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
      python3 "$SPIKE_DIR/gen_report.py"
    done
    rm -f "$work_dir/${bench_upper}_composite_${accel_mode}.receipt" "$work_dir/${bench_upper}_succinct_${accel_mode}.receipt"
  done

  rm -rf "$work_dir"
}

run_zkvm_bench_c() {
  eval "$("$SPIKE_DIR/env.sh" --export)"

  local default_target="/tmp/bitagile-zkvm-target"
  if [[ "$PROVER_DEVICE" != "cpu" ]]; then
    default_target="/tmp/bitagile-zkvm-target-${PROVER_DEVICE}"
  fi
  export CARGO_TARGET_DIR="${BITAGILE_ZKVM_TARGET_DIR:-$default_target}"
  local work_dir="/tmp/bitagile-zkvm-work-C-${PROVER_DEVICE}"
  mkdir -p "$CARGO_TARGET_DIR" "$work_dir"

  if [[ -n "${BITAGILE_KEEP_RECEIPTS_DIR:-}" ]]; then
    mkdir -p "$BITAGILE_KEEP_RECEIPTS_DIR"
  fi

  local raw_prefix="zkvm"
  if [[ "$PROVER_DEVICE" != "cpu" ]]; then
    raw_prefix="zkvm_${PROVER_DEVICE}"
  fi

  clear_rows_for_bench_device "C"

  local host_feature_args=()
  if [[ "$PROVER_DEVICE" == "cuda" ]]; then
    host_feature_args=(--features cuda)
    echo "=== [P1b] Building zkvm host (BITAGILE_PROVER_DEVICE=cuda, --features cuda, GPU=${GPU_MODEL}) ==="
  elif [[ "$PROVER_DEVICE" == "metal" ]]; then
    host_feature_args=(--features metal)
    echo "=== [P1b] Building zkvm host (BITAGILE_PROVER_DEVICE=metal, --features metal, GPU=${GPU_MODEL}) ==="
  else
    echo "=== [P1b] Building zkvm host & seed_lift guest ELFs (BITAGILE_PROVER_DEVICE=${PROVER_DEVICE}, GPU=${GPU_MODEL}) ==="
  fi
  (cd "$ZKVM_DIR" && cargo build --release -p host ${host_feature_args[@]+"${host_feature_args[@]}"})
  local host_bin="$CARGO_TARGET_DIR/release/host"

  "$host_bin" image-id > "$RAW_DIR/${raw_prefix}_image_ids.json"
  echo "Guest image IDs:"
  cat "$RAW_DIR/${raw_prefix}_image_ids.json"

  local base_rss_bytes
  base_rss_bytes="$(measure_rss_bytes "$work_dir/noop.time" "$host_bin" noop)"
  echo "Baseline host noop RSS: ${base_rss_bytes} bytes"

  # Negative tamper tests for C (both accel and sw must reject and exit non-zero)
  for neg_mode in "accel" "sw"; do
    local neg_flags=()
    if [[ "$neg_mode" == "accel" ]]; then
      neg_flags=(--accel)
    fi
    set +e
    "$host_bin" negative C ${neg_flags[@]+"${neg_flags[@]}"} \
      > "$RAW_DIR/${raw_prefix}_C_${neg_mode}_neg.out" \
      2> "$RAW_DIR/${raw_prefix}_C_${neg_mode}_neg.err"
    local neg_rc=$?
    set -e
    if [[ "$neg_rc" -eq 0 ]] || ! grep -q "NEGATIVE_TEST_REJECTED" "$RAW_DIR/${raw_prefix}_C_${neg_mode}_neg.err"; then
      echo "ERROR: negative tamper test failed to reject for bench=C mode=${neg_mode} (rc=${neg_rc})" >&2
      exit 1
    fi
  done
  echo "Negative tamper tests for C (accel & sw): REJECTED as expected."

  # Ordered cheapest -> most expensive per implement.md step 5
  local variants_spec="${BITAGILE_C_VARIANTS:-C2-pbkdf-1:accel C2-pbkdf-64:accel C1-seed:accel C1-seed:sw C2-pbkdf-512:accel C2-mnemonic:accel}"
  local timeout_s="${BITAGILE_PROVE_TIMEOUT_S:-3600}"
  local prove_runs="${BITAGILE_C_PROVE_RUNS:-1}"

  for spec in $variants_spec; do
    local var_name="${spec%%:*}"
    local accel_mode="${spec##*:}"
    local accel_flags=()
    if [[ "$accel_mode" == "accel" ]]; then
      accel_flags=(--accel)
    fi

    local exec_json="$RAW_DIR/${raw_prefix}_C_${var_name}_${accel_mode}_exec.json"
    echo "--- [P1b] Executing bench=C variant=${var_name} mode=${accel_mode} ---"
    "$host_bin" execute C "$var_name" ${accel_flags[@]+"${accel_flags[@]}"} > "$exec_json"

    # Decide whether to prove this variant on the current device
    local should_prove=0
    if [[ "$PROVER_DEVICE" == "cpu" && "${BITAGILE_PROVE_ALL_C:-0}" != "1" ]]; then
      if [[ "$var_name" == "C2-pbkdf-1" || "$var_name" == "C2-pbkdf-64" ]]; then
        should_prove=1
      fi
    else
      should_prove=1
    fi

    if [[ "$should_prove" -eq 0 ]]; then
      echo "--- [P1b] Recording executor-only row for C ${var_name} (${accel_mode}) on CPU sandbox ---"
      python3 - "$CSV_PATH" "$exec_json" "$accel_mode" "$base_rss_bytes" "$HARDWARE_WITH_DEVICE" "$OS_VER" "$GIT_COMMIT" "$PROVER_DEVICE" "$GPU_MODEL" <<'PY'
import csv, json, sys
csv_path, exec_p, accel_mode, base_b, hw, os_ver, git_c, dev, gpu = sys.argv[1:]
ex = json.load(open(exec_p, encoding="utf-8"))
base_mib = int(base_b) / (1024.0 * 1024.0)
guest_accel = ex["accelerators"]
var = ex["variant"]
variant_col = f"{var}_executor_{accel_mode}"
accel_col = f"{guest_accel};device={dev}"
non_std = "true" if ex.get("non_standard") else "false"
notes = (
    f"prover_device={dev};gpu_model={gpu};image_id={ex.get('image_id', 'unknown')};"
    f"segments={ex['segments']};non_standard={non_std};"
    f"target_output_key={ex.get('target_output_key', '')[:16]};"
    f"reason=executor_only_in_cpu_sandbox_prove_on_colab_gpu;neg_tamper_rejected=true"
)
row = [
    "C", variant_col, "risc0-zkvm", "3.1.0", "executor-only",
    1, ex["total_cycles"], "executor-only", "n/a", "n/a", ex["journal_bytes"],
    "n/a", f"{base_mib:.2f}", "poseidon2",
    "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)",
    "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51",
    accel_col, hw, os_ver, git_c, notes
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
      python3 "$SPIKE_DIR/gen_report.py"
      continue
    fi

    local kind="succinct"
    local stem="C_${var_name}_${kind}_${accel_mode}"
    local prove_json="$RAW_DIR/${raw_prefix}_${stem}_prove.json"
    local prove_err="$RAW_DIR/${raw_prefix}_${stem}_prove.err"
    local receipt_file="$work_dir/${stem}.receipt"

    echo "--- [P1b] Proving bench=C variant=${var_name} kind=${kind} mode=${accel_mode} device=${PROVER_DEVICE} (cap=${timeout_s}s) ---"
    run_prove_with_timeout_and_oom_retry "$timeout_s" "$prove_json" "$prove_err" \
      "$host_bin" prove C "$var_name" "$kind" ${accel_flags[@]+"${accel_flags[@]}"} --out "$work_dir" --runs "$prove_runs"
    local prove_rc="$PROVE_CMD_RC"

    if [[ "$prove_rc" -eq 124 ]]; then
      echo "TIMEOUT: bench=C variant=${var_name} kind=${kind} mode=${accel_mode} exceeded ${timeout_s}s cap" >&2
      rm -f "$prove_json" "$receipt_file"
      python3 - "$CSV_PATH" "$exec_json" "$kind" "$accel_mode" "$base_rss_bytes" "$HARDWARE_WITH_DEVICE" "$OS_VER" "$GIT_COMMIT" "$timeout_s" "$PROVER_DEVICE" "$GPU_MODEL" <<'PY'
import csv, json, sys
csv_path, exec_p, kind, accel_mode, base_b, hw, os_ver, git_c, timeout_s, dev, gpu = sys.argv[1:]
ex = json.load(open(exec_p, encoding="utf-8"))
base_mib = int(base_b) / (1024.0 * 1024.0)
guest_accel = ex["accelerators"]
var = ex["variant"]
variant_col = f"{var}_{kind}_{accel_mode}" if dev == "cpu" else f"{var}_{kind}_{accel_mode}_{dev}"
accel_col = f"{guest_accel};device={dev}"
non_std = "true" if ex.get("non_standard") else "false"
notes = (
    f"prover_device={dev};gpu_model={gpu};image_id={ex.get('image_id', 'unknown')};"
    f"segments={ex['segments']};non_standard={non_std};exec_cycles={ex['total_cycles']};"
    f"timeout_cap_s={timeout_s};reason=hit_{timeout_s}s_cap_per_design_3.7;neg_tamper_rejected=true"
)
row = [
    "C", variant_col, "risc0-zkvm", "3.1.0", kind,
    1, ex["total_cycles"], f"timeout(>{timeout_s}s)", "n/a", "n/a", ex["journal_bytes"],
    "n/a", f"{base_mib:.2f}", "poseidon2",
    "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)",
    "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51",
    accel_col, hw, os_ver, git_c, notes
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
      python3 "$SPIKE_DIR/gen_report.py"
      continue
    elif [[ "$prove_rc" -ne 0 ]]; then
      echo "ERROR: prove failed with exit code ${prove_rc} for bench=C variant=${var_name} mode=${accel_mode} device=${PROVER_DEVICE}" >&2
      exit "$prove_rc"
    fi

    if [[ -n "${BITAGILE_KEEP_RECEIPTS_DIR:-}" && -f "$receipt_file" ]]; then
      cp "$receipt_file" "$BITAGILE_KEEP_RECEIPTS_DIR/${raw_prefix}_${stem}.receipt"
    fi

    "$host_bin" verify "$receipt_file" --bench C --variant "$var_name" ${accel_flags[@]+"${accel_flags[@]}"} --iters 10 \
      > "$RAW_DIR/${raw_prefix}_${stem}_verify.json"

    local raw_rss_bytes
    raw_rss_bytes="$(measure_rss_bytes "$RAW_DIR/${raw_prefix}_${stem}_rss.log" "$host_bin" verify "$receipt_file" --bench C --variant "$var_name" ${accel_flags[@]+"${accel_flags[@]}"} --iters 1)"

    python3 - "$CSV_PATH" "$prove_json" "$RAW_DIR/${raw_prefix}_${stem}_verify.json" "$raw_rss_bytes" "$base_rss_bytes" "$HARDWARE_WITH_DEVICE" "$OS_VER" "$GIT_COMMIT" "$PROVER_DEVICE" "$GPU_MODEL" "$PROVE_USED_PO2" <<'PY'
import csv, json, sys

csv_path, prove_p, verify_p, raw_b, base_b, hw, os_ver, git_c, dev, gpu, used_po2 = sys.argv[1:]
pm = json.load(open(prove_p, encoding="utf-8"))
vm = json.load(open(verify_p, encoding="utf-8"))

raw_mib = int(raw_b) / (1024.0 * 1024.0)
base_mib = int(base_b) / (1024.0 * 1024.0)
net_mib = max(0.0, raw_mib - base_mib)

fri_params = "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51"
sec_bits = "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)"

guest_accel = pm["accelerators"]
variant = pm["variant"] if dev == "cpu" else f"{pm['variant']}_{dev}"
accel_col = f"{guest_accel};device={dev}"
non_std = "true" if pm.get("non_standard") else "false"
po2_note = f"segment_limit_po2={used_po2};" if used_po2 else ""

notes = (
    f"prover_device={dev};gpu_model={gpu};prover={pm['prover_backend']};"
    f"image_id={pm.get('image_id', 'unknown')};{po2_note}segments={pm['segments']};"
    f"user_cycles={pm['user_cycles']};seal_bytes={pm['seal_only_bytes']};"
    f"non_standard={non_std};target_output_key={pm.get('target_output_key', '')[:16]};"
    f"raw_rss_mib={raw_mib:.2f};net_rss_mib={net_mib:.2f};neg_tamper_rejected=true;"
    f"receipt_sha256={pm['receipt_sha256'][:16]}"
)

row = [
    pm["bench_id"],
    variant,
    pm["stack"],
    pm["stack_version"],
    pm["proof_kind"],
    pm["n_items"],
    pm["total_cycles"],
    f"{pm['prove_median_s']:.4f}",
    f"{vm['verify_median_ms']:.4f}",
    pm["proof_bytes"],
    pm["journal_bytes"],
    f"{net_mib:.2f}",
    f"{base_mib:.2f}",
    pm["hash_in_commitments"],
    sec_bits,
    fri_params,
    accel_col,
    hw,
    os_ver,
    git_c,
    notes,
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
    python3 "$SPIKE_DIR/gen_report.py"
    rm -f "$receipt_file"
  done

  rm -rf "$work_dir"
}

case "$MODE" in
  a|A)
    run_zkvm_bench A
    ;;
  b|B)
    run_zkvm_bench B
    ;;
  c|C)
    run_zkvm_bench_c
    ;;
  p3|P3)
    if [[ -x "$P3_SCRIPT" ]] || [[ -f "$P3_SCRIPT" ]]; then
      bash "$P3_SCRIPT"
    else
      echo "not implemented (P1c)"
      exit 0
    fi
    ;;
  all|ALL)
    run_zkvm_bench A
    run_zkvm_bench B
    run_zkvm_bench_c
    if [[ -x "$P3_SCRIPT" ]] || [[ -f "$P3_SCRIPT" ]]; then
      bash "$P3_SCRIPT"
    else
      echo "not implemented (P1c)"
    fi
    ;;
  *)
    echo "Unknown target '$MODE'. Expected: a | b | c | p3 | all" >&2
    exit 2
    ;;
esac
