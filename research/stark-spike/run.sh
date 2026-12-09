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
  echo "Usage: $0 {a|b|c|p3|all}" >&2
  exit 2
fi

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

run_zkvm_bench() {
  local bench_upper="$1"  # A or B
  eval "$("$SPIKE_DIR/env.sh" --export)"

  export CARGO_TARGET_DIR="${BITAGILE_ZKVM_TARGET_DIR:-/tmp/bitagile-zkvm-target}"
  local work_dir="/tmp/bitagile-zkvm-work-${bench_upper}"
  mkdir -p "$CARGO_TARGET_DIR" "$work_dir"

  # Remove previous rows for this bench_id so re-runs stay idempotent
  python3 - "$CSV_PATH" "$bench_upper" <<'PY'
import csv, pathlib, sys
p = pathlib.Path(sys.argv[1])
bid = sys.argv[2]
with p.open("r", newline="", encoding="utf-8") as f:
    reader = csv.reader(f)
    header = next(reader)
    kept = [r for r in reader if r and r[0] != bid]
with p.open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(header)
    w.writerows(kept)
PY

  echo "=== [P1a] Building zkvm host & both guest ELFs (release, lto=thin, codegen-units=1) ==="
  (cd "$ZKVM_DIR" && cargo build --release -p host)
  local host_bin="$CARGO_TARGET_DIR/release/host"

  local base_rss_bytes
  base_rss_bytes="$(measure_rss_bytes "$work_dir/noop.time" "$host_bin" noop)"
  echo "Baseline host noop RSS: ${base_rss_bytes} bytes"

  for accel_mode in "accel" "sw"; do
    local accel_flags=()
    if [[ "$accel_mode" == "accel" ]]; then
      accel_flags=(--accel)
    fi

    # 1. Executor cycle count check
    "$host_bin" execute "$bench_upper" ${accel_flags[@]+"${accel_flags[@]}"} > "$RAW_DIR/zkvm_${bench_upper}_${accel_mode}_exec.json"

    # 2. Negative tamper test (proves a real composite receipt for A to verify cryptographic journal rejection, executor + proven check)
    local neg_extra=()
    if [[ "$bench_upper" == "A" && "$accel_mode" == "accel" ]]; then
      neg_extra=(--prove-receipt)
    fi
    set +e
    "$host_bin" negative "$bench_upper" ${accel_flags[@]+"${accel_flags[@]}"} ${neg_extra[@]+"${neg_extra[@]}"} \
      > "$RAW_DIR/zkvm_${bench_upper}_${accel_mode}_neg.out" \
      2> "$RAW_DIR/zkvm_${bench_upper}_${accel_mode}_neg.err"
    local neg_rc=$?
    set -e
    if [[ "$neg_rc" -eq 0 ]] || ! grep -q "NEGATIVE_TEST_REJECTED" "$RAW_DIR/zkvm_${bench_upper}_${accel_mode}_neg.err"; then
      echo "ERROR: negative tamper test failed to reject for bench=${bench_upper} mode=${accel_mode} (rc=${neg_rc})" >&2
      exit 1
    fi

    # 3. Prove & verify modes:
    # Note: In risc0-zkvm 3.1.0, ProverOpts rejects hashfn="sha-256" ("supported hashfn values are: poseidon2").
    # Both composite and succinct receipts therefore use Poseidon2 commitments (recorded in hash_in_commitments & handoff).
    local timeout_s="${BITAGILE_PROVE_TIMEOUT_S:-3600}"
    local comp_stem="${bench_upper}_composite_${accel_mode}"
    local comp_receipt="$work_dir/${comp_stem}.receipt"
    local comp_prove_json="$RAW_DIR/zkvm_${comp_stem}_prove.json"
    local comp_timed_out=0

    for kind in composite succinct; do
      local kind_slug="${kind//-/_}"
      local stem="${bench_upper}_${kind_slug}_${accel_mode}"
      local prove_json="$RAW_DIR/zkvm_${stem}_prove.json"
      local receipt_file="$work_dir/${stem}.receipt"

      if [[ "$kind" == "succinct" && "$comp_timed_out" -eq 1 ]]; then
        echo "--- [P1a] Skipping bench=${bench_upper} kind=succinct mode=${accel_mode} (composite already exceeded ${timeout_s}s cap) ---"
        python3 - "$CSV_PATH" "$RAW_DIR/zkvm_${bench_upper}_${accel_mode}_exec.json" "$kind" "$accel_mode" "$base_rss_bytes" "$HARDWARE" "$OS_VER" "$GIT_COMMIT" "$timeout_s" <<'PY'
import csv, json, os, sys
csv_path, exec_p, kind, accel_mode, base_b, hw, os_ver, git_c, timeout_s = sys.argv[1:]
ex = json.load(open(exec_p, encoding="utf-8"))
base_mib = int(base_b) / (1024.0 * 1024.0)
n = ex["n_items"]
prover_dev = os.environ.get("BITAGILE_PROVER_DEVICE", "cpu-only;metal-unavailable-in-sandbox")
accel_col = ex["accelerators"]
notes = (
    f"prover=ipc(r0vm-3.1.0,{prover_dev});segments={ex['segments']};"
    f"exec_cycles={ex['total_cycles']};timeout_cap_s={timeout_s};"
    f"reason=composite_exceeded_{timeout_s}s_cap_per_design_3.7;neg_tamper_rejected=true"
)
row = [
    ex["bench_id"], f"mldsa44_{n}x_{kind}_{accel_mode}", "risc0-zkvm", "3.1.0", kind,
    n, ex["total_cycles"], f"timeout(>{timeout_s}s)", "n/a", "n/a", ex["journal_bytes"],
    "n/a", f"{base_mib:.2f}", "poseidon2",
    "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)",
    "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51",
    accel_col, hw, os_ver, git_c, notes
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
        continue
      fi

      echo "--- [P1a] Proving bench=${bench_upper} kind=${kind} mode=${accel_mode} (cap=${timeout_s}s) ---"
      set +e
      if [[ "$kind" == "succinct" && "$bench_upper" == "B" && -f "$comp_receipt" && -s "$comp_prove_json" ]]; then
        python3 -c '
import subprocess, sys
timeout_s = int(sys.argv[1])
try:
    subprocess.run(sys.argv[2:], check=True, timeout=timeout_s)
except subprocess.TimeoutExpired:
    sys.exit(124)
' "$timeout_s" "$host_bin" compress "$bench_upper" "$comp_receipt" --prove-json "$comp_prove_json" --out "$work_dir" ${accel_flags[@]+"${accel_flags[@]}"} \
          > "$prove_json"
      else
        python3 -c '
import subprocess, sys
timeout_s = int(sys.argv[1])
try:
    subprocess.run(sys.argv[2:], check=True, timeout=timeout_s)
except subprocess.TimeoutExpired:
    sys.exit(124)
' "$timeout_s" "$host_bin" prove "$bench_upper" "$kind" ${accel_flags[@]+"${accel_flags[@]}"} --out "$work_dir" --runs 3 \
          > "$prove_json"
      fi
      local prove_rc=$?
      set -e

      if [[ "$prove_rc" -eq 124 ]]; then
        echo "TIMEOUT: bench=${bench_upper} kind=${kind} mode=${accel_mode} exceeded ${timeout_s}s cap (design.md §3.7)" >&2
        rm -f "$prove_json" "$receipt_file"
        if [[ "$kind" == "composite" ]]; then
          comp_timed_out=1
        fi
        python3 - "$CSV_PATH" "$RAW_DIR/zkvm_${bench_upper}_${accel_mode}_exec.json" "$kind" "$accel_mode" "$base_rss_bytes" "$HARDWARE" "$OS_VER" "$GIT_COMMIT" "$timeout_s" <<'PY'
import csv, json, os, sys
csv_path, exec_p, kind, accel_mode, base_b, hw, os_ver, git_c, timeout_s = sys.argv[1:]
ex = json.load(open(exec_p, encoding="utf-8"))
base_mib = int(base_b) / (1024.0 * 1024.0)
n = ex["n_items"]
prover_dev = os.environ.get("BITAGILE_PROVER_DEVICE", "cpu-only;metal-unavailable-in-sandbox")
accel_col = ex["accelerators"]
notes = (
    f"prover=ipc(r0vm-3.1.0,{prover_dev});segments={ex['segments']};"
    f"exec_cycles={ex['total_cycles']};timeout_cap_s={timeout_s};"
    f"reason=hit_{timeout_s}s_cap_per_design_3.7;neg_tamper_rejected=true"
)
row = [
    ex["bench_id"], f"mldsa44_{n}x_{kind}_{accel_mode}", "risc0-zkvm", "3.1.0", kind,
    n, ex["total_cycles"], f"timeout(>{timeout_s}s)", "n/a", "n/a", ex["journal_bytes"],
    "n/a", f"{base_mib:.2f}", "poseidon2",
    "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)",
    "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51",
    accel_col, hw, os_ver, git_c, notes
]
with open(csv_path, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
        continue
      elif [[ "$prove_rc" -ne 0 ]]; then
        echo "ERROR: prove failed with exit code ${prove_rc} for bench=${bench_upper} kind=${kind} mode=${accel_mode}" >&2
        exit "$prove_rc"
      fi

      # In-process median of 10 verifications
      "$host_bin" verify "$receipt_file" ${accel_flags[@]+"${accel_flags[@]}"} --iters 10 \
        > "$RAW_DIR/zkvm_${stem}_verify.json"

      # Separate process peak RSS under /usr/bin/time -l (1 verify iteration)
      local raw_rss_bytes
      raw_rss_bytes="$(measure_rss_bytes "$RAW_DIR/zkvm_${stem}_rss.log" "$host_bin" verify "$receipt_file" ${accel_flags[@]+"${accel_flags[@]}"} --iters 1)"

      python3 - "$CSV_PATH" "$prove_json" "$RAW_DIR/zkvm_${stem}_verify.json" "$raw_rss_bytes" "$base_rss_bytes" "$HARDWARE" "$OS_VER" "$GIT_COMMIT" <<'PY'
import csv, json, os, sys

csv_path, prove_p, verify_p, raw_b, base_b, hw, os_ver, git_c = sys.argv[1:]
pm = json.load(open(prove_p, encoding="utf-8"))
vm = json.load(open(verify_p, encoding="utf-8"))

raw_mib = int(raw_b) / (1024.0 * 1024.0)
base_mib = int(base_b) / (1024.0 * 1024.0)
net_mib = max(0.0, raw_mib - base_mib)

fri_params = "field=BabyBear(ext=4);blowup=4(INV_RATE);fold=16(FRI_FOLD);queries=50(QUERIES);src=risc0-zkp@3.0.6:src/lib.rs:40-51"
sec_bits = "97.14 (toy-model; strict=74.88, proven=41.57; src=risc0-zkvm@3.1.0:prove/tests.rs:1100-1134)"

prover_dev = os.environ.get("BITAGILE_PROVER_DEVICE", "cpu-only;metal-unavailable-in-sandbox")
accel_col = pm["accelerators"]

notes = (
    f"prover={pm['prover_backend']}(r0vm-3.1.0,{prover_dev});segments={pm['segments']};"
    f"user_cycles={pm['user_cycles']};seal_bytes={pm['seal_only_bytes']};"
    f"raw_rss_mib={raw_mib:.2f};net_rss_mib={net_mib:.2f};neg_tamper_rejected=true;"
    f"receipt_sha256={pm['receipt_sha256'][:16]}"
)

row = [
    pm["bench_id"],
    pm["variant"],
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
    done
    rm -f "$work_dir/${bench_upper}_composite_${accel_mode}.receipt" "$work_dir/${bench_upper}_succinct_${accel_mode}.receipt"
  done

  python3 "$SPIKE_DIR/gen_report.py"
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
    echo "not implemented (P1b)"
    exit 0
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
    echo "not implemented (P1b)"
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
