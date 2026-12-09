use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use clap::{Parser, Subcommand};
use p3_air::BaseAir;
use p3_keccak_air::KeccakAir;
use p3_matrix::Matrix;
use p3_uni_stark::prove;
use plonky3_probe::{
    make_keccak_config, make_poseidon2_config, make_sha256_config, verify_by_kind, FriPreset,
    FriSummary, HashKind, Val, PLONKY3_REV, PLONKY3_VERSION,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Parser, Debug)]
#[command(name = "plonky3-probe")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// No-op command to measure baseline process RSS under /usr/bin/time -l
    Noop,
    /// Generate a Plonky3 STARK proof for KeccakAir over KoalaBear
    Prove {
        #[arg(long, default_value = "koala-bear")]
        field: String,
        #[arg(long, default_value = "keccak")]
        air: String,
        #[arg(long)]
        log_rows: usize,
        #[arg(long, value_enum)]
        hash: HashKind,
        #[arg(long, value_enum, default_value_t = FriPreset::Default)]
        fri_preset: FriPreset,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 3)]
        runs: usize,
    },
    /// Verify a serialized Plonky3 proof (median of N in-process runs, optional tamper test)
    Verify {
        proof: PathBuf,
        #[arg(long)]
        log_rows: usize,
        #[arg(long, value_enum)]
        hash: HashKind,
        #[arg(long, value_enum, default_value_t = FriPreset::Default)]
        fri_preset: FriPreset,
        #[arg(long, default_value_t = 10)]
        iters: usize,
        #[arg(long, default_value_t = false)]
        tamper: bool,
    },
}

#[derive(Serialize)]
struct ProveMetadata {
    stack: &'static str,
    stack_version: &'static str,
    plonky3_rev: &'static str,
    field: String,
    air: String,
    air_width: usize,
    log_rows: usize,
    rows: usize,
    num_permutations: usize,
    hash: String,
    fri_preset: String,
    fri_params: String,
    fri_summary: FriSummary,
    runs: usize,
    prove_times_s: Vec<f64>,
    prove_median_s: f64,
    proof_bytes: usize,
    proof_sha256: String,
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

fn prove_once(hash: HashKind, preset: FriPreset, log_rows: usize) -> (Vec<u8>, FriSummary, usize, f64) {
    let target_rows = 1usize << log_rows;
    // Each Keccak-f permutation uses 24 rows in p3-keccak-air; floor(2^k / 24) * 24 pads to 2^k.
    let num_hashes = target_rows / 24;
    let air = KeccakAir {};

    match hash {
        HashKind::Sha256 => {
            let (cfg, summary) = make_sha256_config(preset, log_rows);
            let trace = air.generate_random_trace_rows::<Val>(num_hashes, summary.log_blowup);
            assert_eq!(trace.height(), target_rows, "unexpected padded trace height");
            let t0 = Instant::now();
            let proof = prove(&cfg, &air, trace, &[]).expect("SHA-256 STARK prove failed");
            let elapsed = t0.elapsed().as_secs_f64();
            let bytes = postcard::to_allocvec(&proof).expect("postcard serialize failed");
            (bytes, summary, num_hashes, elapsed)
        }
        HashKind::Keccak256 => {
            let (cfg, summary) = make_keccak_config(preset, log_rows);
            let trace = air.generate_random_trace_rows::<Val>(num_hashes, summary.log_blowup);
            assert_eq!(trace.height(), target_rows, "unexpected padded trace height");
            let t0 = Instant::now();
            let proof = prove(&cfg, &air, trace, &[]).expect("Keccak-256 STARK prove failed");
            let elapsed = t0.elapsed().as_secs_f64();
            let bytes = postcard::to_allocvec(&proof).expect("postcard serialize failed");
            (bytes, summary, num_hashes, elapsed)
        }
        HashKind::Poseidon2 => {
            let (cfg, summary) = make_poseidon2_config(preset, log_rows);
            let trace = air.generate_random_trace_rows::<Val>(num_hashes, summary.log_blowup);
            assert_eq!(trace.height(), target_rows, "unexpected padded trace height");
            let t0 = Instant::now();
            let proof = prove(&cfg, &air, trace, &[]).expect("Poseidon2 STARK prove failed");
            let elapsed = t0.elapsed().as_secs_f64();
            let bytes = postcard::to_allocvec(&proof).expect("postcard serialize failed");
            (bytes, summary, num_hashes, elapsed)
        }
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Noop => {}
        Command::Prove {
            field,
            air,
            log_rows,
            hash,
            fri_preset,
            out,
            runs,
        } => {
            assert_eq!(field.to_lowercase(), "koala-bear", "only koala-bear supported");
            assert_eq!(air.to_lowercase(), "keccak", "only keccak AIR supported");
            fs::create_dir_all(&out).expect("create out dir");

            let mut prove_times = Vec::with_capacity(runs);
            let mut last_bytes = Vec::new();
            let mut last_summary = None;
            let mut perms = 0usize;

            for i in 0..runs {
                let (bytes, summary, num_hashes, elapsed) = prove_once(hash, fri_preset, log_rows);
                prove_times.push(elapsed);
                last_bytes = bytes;
                last_summary = Some(summary);
                perms = num_hashes;
                // If single run already exceeds 600s (10 min), design §3.2 permits 1 run
                if i == 0 && elapsed >= 600.0 {
                    break;
                }
            }

            // Sanity verify once before writing
            verify_by_kind(hash, fri_preset, log_rows, &last_bytes)
                .expect("freshly generated proof failed self-verification");

            let digest = Sha256::digest(&last_bytes);
            let proof_sha256 = hex::encode(digest);
            let summary = last_summary.unwrap();
            let med_s = median(prove_times.clone());
            let air_width = <KeccakAir as BaseAir<Val>>::width(&KeccakAir {});

            let proof_path = out.join("proof.bin");
            fs::write(&proof_path, &last_bytes).expect("write proof.bin");

            let meta = ProveMetadata {
                stack: "plonky3",
                stack_version: PLONKY3_VERSION,
                plonky3_rev: PLONKY3_REV,
                field,
                air,
                air_width,
                log_rows,
                rows: 1usize << log_rows,
                num_permutations: perms,
                hash: hash.as_str().to_string(),
                fri_preset: fri_preset.as_str().to_string(),
                fri_params: summary.format_compact(),
                fri_summary: summary,
                runs: prove_times.len(),
                prove_times_s: prove_times,
                prove_median_s: med_s,
                proof_bytes: last_bytes.len(),
                proof_sha256,
            };
            let meta_json = serde_json::to_string_pretty(&meta).unwrap();
            fs::write(out.join("prove_meta.json"), &meta_json).expect("write prove_meta.json");
            println!("{meta_json}");
        }
        Command::Verify {
            proof,
            log_rows,
            hash,
            fri_preset,
            iters,
            tamper,
        } => {
            let mut proof_bytes = fs::read(&proof).expect("failed to read proof file");
            if tamper {
                assert!(
                    proof_bytes.len() > 64,
                    "proof too short to tamper inside FRI query region"
                );
                // Flip a byte inside the latter quarter (FRI query opening region)
                let tamper_offset = (proof_bytes.len() * 3) / 4;
                proof_bytes[tamper_offset] ^= 0xA5;
                match verify_by_kind(hash, fri_preset, log_rows, &proof_bytes) {
                    Err(reason) => {
                        eprintln!(
                            "TAMPER_REJECTED hash={} offset={} len={} reason={}",
                            hash.as_str(),
                            tamper_offset,
                            proof_bytes.len(),
                            reason
                        );
                        std::process::exit(1);
                    }
                    Ok(()) => {
                        eprintln!("CRITICAL_SOUNDNESS_ERROR: tampered proof unexpectedly verified!");
                        // Exit 0 would mask failure in `must be non-zero` checks, so abort with 101 after distinct message
                        std::process::exit(101);
                    }
                }
            }

            let mut durations_ms = Vec::with_capacity(iters);
            for _ in 0..iters {
                let t0 = Instant::now();
                verify_by_kind(hash, fri_preset, log_rows, &proof_bytes)
                    .expect("valid proof failed verification");
                durations_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            let med_ms = median(durations_ms.clone());
            let out = serde_json::json!({
                "hash": hash.as_str(),
                "fri_preset": fri_preset.as_str(),
                "log_rows": log_rows,
                "iters": iters,
                "verify_median_ms": med_ms,
                "verify_samples_ms": durations_ms,
                "proof_bytes": proof_bytes.len(),
            });
            println!("{}", serde_json::to_string(&out).unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_all_three_hashes_at_2_pow_10() {
        for hash in [HashKind::Sha256, HashKind::Keccak256, HashKind::Poseidon2] {
            let (mut bytes, summary, perms, _) = prove_once(hash, FriPreset::Default, 10);
            assert!(perms > 0);
            assert!(summary.ldt_security_bits >= 100);
            verify_by_kind(hash, FriPreset::Default, 10, &bytes).expect("valid proof must verify");

            let idx = (bytes.len() * 3) / 4;
            bytes[idx] ^= 0x5A;
            assert!(
                verify_by_kind(hash, FriPreset::Default, 10, &bytes).is_err(),
                "tampered proof must fail verification for {:?}",
                hash
            );
        }
    }
}
