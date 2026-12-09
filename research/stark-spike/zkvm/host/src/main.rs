mod vectors;

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use methods::{
    MLDSA_VERIFY_ACCEL_ELF, MLDSA_VERIFY_ACCEL_ID, MLDSA_VERIFY_ELF, MLDSA_VERIFY_ID,
};
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ProverOpts, Receipt};
use serde::Serialize;
use sha2::{Digest, Sha256};
use vectors::{expected_hashes, generate_batch, GuestJournal, MLDSA44_NATIVE_WITNESS_BYTES};

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum BenchId {
    #[value(name = "A", alias = "a")]
    A,
    #[value(name = "B", alias = "b")]
    B,
}

impl BenchId {
    fn n_items(self) -> usize {
        match self {
            Self::A => 1,
            Self::B => 16,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ProofMode {
    Composite,
    CompositeSha256,
    Succinct,
}

impl ProofMode {
    fn kind_str(self) -> &'static str {
        match self {
            Self::Composite | Self::CompositeSha256 => "composite",
            Self::Succinct => "succinct",
        }
    }

    fn tag_str(self) -> &'static str {
        match self {
            Self::Composite => "composite",
            Self::CompositeSha256 => "composite_sha256",
            Self::Succinct => "succinct",
        }
    }

    fn hash_label(self) -> &'static str {
        match self {
            Self::Composite => "poseidon2",
            Self::CompositeSha256 => "sha-256",
            Self::Succinct => "poseidon2",
        }
    }

    fn opts(self) -> ProverOpts {
        match self {
            Self::Composite => ProverOpts::composite(),
            Self::CompositeSha256 => ProverOpts::composite().with_hashfn("sha-256".to_string()),
            Self::Succinct => ProverOpts::succinct(),
        }
    }
}

fn decode_packed_journal(raw: &[u8]) -> Result<GuestJournal, String> {
    if raw.len() < 5 {
        return Err(format!("journal too short: {} bytes", raw.len()));
    }
    let n = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let expected_len = 4 + (n as usize) * 32 + 1;
    if raw.len() != expected_len {
        return Err(format!(
            "journal byte length mismatch: got {}, expected {} for n={}",
            raw.len(),
            expected_len,
            n
        ));
    }
    let mut item_hashes = Vec::with_capacity(n as usize);
    for i in 0..(n as usize) {
        let start = 4 + i * 32;
        let mut h = [0u8; 32];
        h.copy_from_slice(&raw[start..start + 32]);
        item_hashes.push(h);
    }
    let flag = raw[expected_len - 1];
    let all_valid = match flag {
        0 => false,
        1 => true,
        other => return Err(format!("invalid all_valid byte: {other}")),
    };
    Ok(GuestJournal {
        n,
        item_hashes,
        all_valid,
    })
}

fn select_guest(accel: bool) -> (&'static [u8], [u32; 8], &'static str) {
    if accel {
        (
            MLDSA_VERIFY_ACCEL_ELF,
            MLDSA_VERIFY_ACCEL_ID,
            "keccak+sha2-precompile",
        )
    } else {
        (MLDSA_VERIFY_ELF, MLDSA_VERIFY_ID, "none")
    }
}

#[derive(Parser, Debug)]
#[command(name = "host")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Minimal no-op command to measure baseline binary RSS under /usr/bin/time -l
    Noop,
    /// Run guest in executor only (no proving) and report cycle counts
    Execute {
        bench: BenchId,
        #[arg(long, default_value_t = false)]
        accel: bool,
    },
    /// Prove Benchmark A (1x) or B (16x) in composite, composite-sha256, or succinct mode
    Prove {
        bench: BenchId,
        kind: ProofMode,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 3)]
        runs: usize,
        #[arg(long, default_value_t = false)]
        accel: bool,
    },
    /// Compress an existing composite receipt into a succinct receipt (avoids duplicating segment proving)
    Compress {
        bench: BenchId,
        composite_receipt: PathBuf,
        #[arg(long)]
        prove_json: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = false)]
        accel: bool,
    },
    /// Verify a saved receipt (median of N in-process verify calls)
    Verify {
        receipt: PathBuf,
        #[arg(long, default_value_t = 10)]
        iters: usize,
        #[arg(long, default_value_t = false)]
        accel: bool,
    },
    /// Negative test: flip 1 bit in sig_0, verify all_valid == false, and exit non-zero
    Negative {
        bench: BenchId,
        #[arg(long, default_value_t = false)]
        accel: bool,
        #[arg(long, default_value_t = false)]
        prove_receipt: bool,
    },
}

#[derive(Serialize)]
struct ProveReport {
    bench_id: &'static str,
    variant: String,
    stack: &'static str,
    stack_version: &'static str,
    prover_backend: String,
    proof_kind: &'static str,
    hash_in_commitments: &'static str,
    n_items: usize,
    total_cycles: u64,
    user_cycles: u64,
    paging_cycles: u64,
    reserved_cycles: u64,
    segments: usize,
    runs: usize,
    prove_times_s: Vec<f64>,
    prove_median_s: f64,
    proof_bytes: usize,
    seal_only_bytes: usize,
    journal_bytes: usize,
    receipt_sha256: String,
    native_mldsa44_witness_bytes_per_input: usize,
    accelerators: &'static str,
}

fn median(mut vals: Vec<f64>) -> f64 {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        vals[mid]
    } else {
        (vals[mid - 1] + vals[mid]) / 2.0
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Command::Noop => {}
        Command::Execute { bench, accel } => {
            let (elf, _id, accel_str) = select_guest(accel);
            let n = bench.n_items();
            let input = generate_batch(n);
            let exp_hashes = expected_hashes(&input);
            let env = ExecutorEnv::builder()
                .write(&input)
                .unwrap()
                .build()
                .unwrap();
            let session = default_executor().execute(env, elf).unwrap();
            let journal = decode_packed_journal(&session.journal.bytes).unwrap();
            assert_eq!(journal.n, n as u32);
            assert_eq!(journal.item_hashes, exp_hashes);
            assert!(journal.all_valid, "expected all_valid == true in positive run");

            let out = serde_json::json!({
                "bench_id": bench.as_str(),
                "n_items": n,
                "total_cycles": session.cycles(),
                "segments": session.segments.len(),
                "journal_bytes": session.journal.bytes.len(),
                "all_valid": journal.all_valid,
                "accelerators": accel_str,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        Command::Prove {
            bench,
            kind,
            out,
            runs,
            accel,
        } => {
            fs::create_dir_all(&out).expect("create output dir");
            let (elf, image_id, accel_str) = select_guest(accel);
            let n = bench.n_items();
            let input = generate_batch(n);
            let exp_hashes = expected_hashes(&input);
            let prover = default_prover();
            let prover_name = prover.get_name();
            let opts = kind.opts();

            let mut prove_times = Vec::with_capacity(runs);
            let mut final_prove_info = None;

            for run_idx in 0..runs {
                let env = ExecutorEnv::builder()
                    .write(&input)
                    .unwrap()
                    .build()
                    .unwrap();
                let t0 = Instant::now();
                let info = prover
                    .prove_with_opts(env, elf, &opts)
                    .expect("RISC Zero prove_with_opts failed");
                let elapsed = t0.elapsed().as_secs_f64();
                prove_times.push(elapsed);
                final_prove_info = Some(info);

                // Design §3.2: median of 3 runs if under 10 minutes (600s), else 1 run
                if run_idx == 0 && elapsed >= 600.0 {
                    break;
                }
            }

            let info = final_prove_info.unwrap();
            let receipt = info.receipt;
            receipt
                .verify(image_id)
                .expect("freshly generated receipt failed verification");
            let journal = decode_packed_journal(&receipt.journal.bytes).unwrap();
            assert_eq!(journal.n, n as u32);
            assert_eq!(journal.item_hashes, exp_hashes);
            assert!(journal.all_valid, "positive prove run produced all_valid == false");

            let receipt_bytes = bincode::serialize(&receipt).expect("serialize receipt");
            let seal_only_bytes = receipt.inner.seal_size();
            let journal_bytes = receipt.journal.bytes.len();
            let receipt_sha256 = hex::encode(Sha256::digest(&receipt_bytes));

            let accel_slug = if accel { "accel" } else { "sw" };
            let stem = format!("{}_{}_{}", bench.as_str(), kind.tag_str(), accel_slug);
            let receipt_path = out.join(format!("{stem}.receipt"));
            fs::write(&receipt_path, &receipt_bytes).expect("write receipt");

            let stats = info.stats;
            let report = ProveReport {
                bench_id: bench.as_str(),
                variant: format!("mldsa44_{}x_{}_{}", n, kind.tag_str(), accel_slug),
                stack: "risc0-zkvm",
                stack_version: "3.1.0",
                prover_backend: prover_name,
                proof_kind: kind.kind_str(),
                hash_in_commitments: kind.hash_label(),
                n_items: n,
                total_cycles: stats.total_cycles,
                user_cycles: stats.user_cycles,
                paging_cycles: stats.paging_cycles,
                reserved_cycles: stats.reserved_cycles,
                segments: stats.segments,
                runs: prove_times.len(),
                prove_times_s: prove_times.clone(),
                prove_median_s: median(prove_times),
                proof_bytes: receipt_bytes.len(),
                seal_only_bytes,
                journal_bytes,
                receipt_sha256,
                native_mldsa44_witness_bytes_per_input: MLDSA44_NATIVE_WITNESS_BYTES,
                accelerators: accel_str,
            };
            let json_str = serde_json::to_string_pretty(&report).unwrap();
            fs::write(out.join(format!("{stem}.json")), &json_str).expect("write report json");
            println!("{json_str}");
        }
        Command::Compress {
            bench,
            composite_receipt,
            prove_json,
            out,
            accel,
        } => {
            fs::create_dir_all(&out).expect("create output dir");
            let (_elf, image_id, accel_str) = select_guest(accel);
            let n = bench.n_items();
            let input = generate_batch(n);
            let exp_hashes = expected_hashes(&input);

            let raw_comp = fs::read(&composite_receipt).expect("read composite receipt");
            let comp_rec: Receipt =
                bincode::deserialize(&raw_comp).expect("deserialize composite receipt");
            let base_report: serde_json::Value =
                serde_json::from_str(&fs::read_to_string(&prove_json).expect("read prove json"))
                    .expect("parse prove json");

            let prover = default_prover();
            let prover_name = prover.get_name();
            let t0 = Instant::now();
            let succ_rec = prover
                .compress(&ProverOpts::succinct(), &comp_rec)
                .expect("RISC Zero compress to succinct failed");
            let compress_s = t0.elapsed().as_secs_f64();

            succ_rec
                .verify(image_id)
                .expect("freshly compressed succinct receipt failed verification");
            let journal = decode_packed_journal(&succ_rec.journal.bytes).unwrap();
            assert_eq!(journal.n, n as u32);
            assert_eq!(journal.item_hashes, exp_hashes);
            assert!(journal.all_valid, "compressed receipt produced all_valid == false");

            let receipt_bytes = bincode::serialize(&succ_rec).expect("serialize succinct receipt");
            let seal_only_bytes = succ_rec.inner.seal_size();
            let journal_bytes = succ_rec.journal.bytes.len();
            let receipt_sha256 = hex::encode(Sha256::digest(&receipt_bytes));

            let accel_slug = if accel { "accel" } else { "sw" };
            let stem = format!("{}_succinct_{}", bench.as_str(), accel_slug);
            let receipt_path = out.join(format!("{stem}.receipt"));
            fs::write(&receipt_path, &receipt_bytes).expect("write succinct receipt");

            let base_prove_s = base_report["prove_median_s"].as_f64().unwrap_or(0.0);
            let total_s = base_prove_s + compress_s;
            let report = ProveReport {
                bench_id: bench.as_str(),
                variant: format!("mldsa44_{}x_succinct_{}", n, accel_slug),
                stack: "risc0-zkvm",
                stack_version: "3.1.0",
                prover_backend: prover_name,
                proof_kind: "succinct",
                hash_in_commitments: "poseidon2",
                n_items: n,
                total_cycles: base_report["total_cycles"].as_u64().unwrap_or(0),
                user_cycles: base_report["user_cycles"].as_u64().unwrap_or(0),
                paging_cycles: base_report["paging_cycles"].as_u64().unwrap_or(0),
                reserved_cycles: base_report["reserved_cycles"].as_u64().unwrap_or(0),
                segments: base_report["segments"].as_u64().unwrap_or(0) as usize,
                runs: 1,
                prove_times_s: vec![total_s],
                prove_median_s: total_s,
                proof_bytes: receipt_bytes.len(),
                seal_only_bytes,
                journal_bytes,
                receipt_sha256,
                native_mldsa44_witness_bytes_per_input: MLDSA44_NATIVE_WITNESS_BYTES,
                accelerators: accel_str,
            };
            let json_str = serde_json::to_string_pretty(&report).unwrap();
            fs::write(out.join(format!("{stem}.json")), &json_str).expect("write report json");
            println!("{json_str}");
        }
        Command::Verify {
            receipt,
            iters,
            accel,
        } => {
            let (_elf, image_id, _accel_str) = select_guest(accel);
            let raw = fs::read(&receipt).expect("read receipt file");
            let rec: Receipt = bincode::deserialize(&raw).expect("deserialize receipt");
            let expected_n = decode_packed_journal(&rec.journal.bytes).unwrap().n as usize;
            let exp_hashes = expected_hashes(&generate_batch(expected_n));

            let mut samples_ms = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t0 = Instant::now();
                rec.verify(image_id)
                    .expect("receipt cryptographic verification failed");
                let journal =
                    decode_packed_journal(&rec.journal.bytes).expect("journal decode failed");
                assert!(journal.all_valid, "verified journal reports invalid signatures");
                assert_eq!(journal.item_hashes, exp_hashes);
                samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            let med_ms = median(samples_ms.clone());
            let out = serde_json::json!({
                "receipt": receipt.display().to_string(),
                "n_items": expected_n,
                "iters": iters,
                "verify_median_ms": med_ms,
                "verify_samples_ms": samples_ms,
                "proof_bytes": raw.len(),
                "seal_only_bytes": rec.inner.seal_size(),
                "journal_bytes": rec.journal.bytes.len(),
            });
            println!("{}", serde_json::to_string(&out).unwrap());
        }
        Command::Negative {
            bench,
            accel,
            prove_receipt,
        } => {
            let (elf, image_id, accel_str) = select_guest(accel);
            let n = bench.n_items();
            let mut input = generate_batch(n);
            let exp_hashes = expected_hashes(&input);
            // PRD R5: Flip 1 bit of sig_0
            input.items[0].sig[0] ^= 0x01;

            let journal: GuestJournal = if prove_receipt {
                let env = ExecutorEnv::builder()
                    .write(&input)
                    .unwrap()
                    .build()
                    .unwrap();
                let prover = default_prover();
                let info = prover
                    .prove_with_opts(env, elf, &ProverOpts::composite())
                    .expect("proving tampered input must still produce a receipt reporting false");
                info.receipt
                    .verify(image_id)
                    .expect("receipt itself must verify");
                decode_packed_journal(&info.receipt.journal.bytes).unwrap()
            } else {
                let env = ExecutorEnv::builder()
                    .write(&input)
                    .unwrap()
                    .build()
                    .unwrap();
                let session = default_executor().execute(env, elf).unwrap();
                decode_packed_journal(&session.journal.bytes).unwrap()
            };

            assert_eq!(journal.n, n as u32);
            assert_eq!(journal.item_hashes, exp_hashes);

            if !journal.all_valid {
                eprintln!(
                    "NEGATIVE_TEST_REJECTED bench={} n={} accel={} proved={} all_valid=false (tampered sig_0 detected)",
                    bench.as_str(),
                    n,
                    accel_str,
                    prove_receipt
                );
                std::process::exit(1);
            } else {
                eprintln!(
                    "CRITICAL_SOUNDNESS_ERROR: tampered sig_0 produced all_valid=true!"
                );
                std::process::exit(0);
            }
        }
    }
}
