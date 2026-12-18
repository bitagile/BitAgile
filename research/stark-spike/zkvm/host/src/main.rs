mod attest;
mod seed_lift;
mod vectors;

use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use attest::{
    base64_encode, compute_challenge_digest, encode_p2tr_address, format_derivation_path,
    parse_derivation_path, parse_hex_32, parse_hex_64, validate_envelope_and_extract_receipt,
    validate_verified_journal, AttestChallenge, AttestReceipt, AttestStatement, ProverStackInfo,
    SeedAttestEnvelope, VerifyPolicy, SEED_ATTEST_SCHEMA,
};
use clap::{Parser, Subcommand, ValueEnum};
use methods::{
    MLDSA_VERIFY_ACCEL_ELF, MLDSA_VERIFY_ACCEL_ID, MLDSA_VERIFY_ELF, MLDSA_VERIFY_ID,
    SEED_LIFT_ACCEL_ELF, SEED_LIFT_ACCEL_ID, SEED_LIFT_ELF, SEED_LIFT_ID,
};
use risc0_zkvm::sha::{Digest as Risc0Digest, Digestible};
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ProverOpts, Receipt};
use seed_lift::{
    build_input as build_seed_lift_input, decode_seed_lift_journal, derive_bip86_output_key,
    derive_seed_from_mnemonic, placeholder_sighash, SeedLiftInput, SeedLiftVariant,
    SeedLiftWitness, BIP86_PATH, TEST_MNEMONIC, TEST_PASSPHRASE,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use vectors::{expected_hashes, generate_batch, GuestJournal, MLDSA44_NATIVE_WITNESS_BYTES};

fn image_id_hex(id: [u32; 8]) -> String {
    Risc0Digest::from(id).to_string()
}

fn claimed_image_id_hex(rec: &Receipt) -> String {
    rec.claim()
        .ok()
        .and_then(|c| c.as_value().ok().map(|v| v.pre.digest().to_string()))
        .unwrap_or_else(|| "<unavailable-or-pruned>".to_string())
}

fn format_prover_backend(raw_name: String) -> String {
    #[cfg(feature = "cuda")]
    {
        let _ = raw_name;
        return "local-cuda".to_string();
    }
    #[cfg(all(not(feature = "cuda"), feature = "metal"))]
    {
        let _ = raw_name;
        return "local-metal".to_string();
    }
    #[cfg(not(any(feature = "cuda", feature = "metal")))]
    {
        raw_name
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum BenchId {
    #[value(name = "A", alias = "a")]
    A,
    #[value(name = "B", alias = "b")]
    B,
    #[value(name = "C", alias = "c")]
    C,
}

impl BenchId {
    fn n_items(self) -> usize {
        match self {
            Self::A => 1,
            Self::B => 16,
            Self::C => 1,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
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
    fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "composite" => Ok(Self::Composite),
            "composite-sha256" | "composite_sha256" => Ok(Self::CompositeSha256),
            "succinct" => Ok(Self::Succinct),
            other => Err(format!(
                "unknown proof mode '{other}'; expected composite, composite-sha256, or succinct"
            )),
        }
    }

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

/// Guest selection with optional prebuilt-ELF override.
/// If `BITAGILE_GUEST_ELF_DIR` is set, load `<dir>/<name>.bin` and compute its image ID,
/// so receipts proved on another platform verify against the same program
/// (workaround for non-reproducible cross-platform guest builds; see P1b review).
fn guest(name: &str, embedded_elf: &'static [u8], embedded_id: [u32; 8]) -> (&'static [u8], [u32; 8]) {
    match std::env::var("BITAGILE_GUEST_ELF_DIR") {
        Ok(dir) if !dir.is_empty() => {
            let path = std::path::Path::new(&dir).join(format!("{name}.bin"));
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("BITAGILE_GUEST_ELF_DIR: cannot read {}: {e}", path.display()));
            let digest = risc0_zkvm::compute_image_id(&bytes)
                .unwrap_or_else(|e| panic!("compute_image_id({}): {e}", path.display()));
            let mut id = [0u32; 8];
            id.copy_from_slice(digest.as_words());
            (Box::leak(bytes.into_boxed_slice()), id)
        }
        _ => (embedded_elf, embedded_id),
    }
}

fn select_mldsa_guest(accel: bool) -> (&'static [u8], [u32; 8], &'static str) {
    if accel {
        let (e, i) = guest("mldsa_verify_accel", MLDSA_VERIFY_ACCEL_ELF, MLDSA_VERIFY_ACCEL_ID);
        (e, i, "keccak+sha2-precompile")
    } else {
        let (e, i) = guest("mldsa_verify", MLDSA_VERIFY_ELF, MLDSA_VERIFY_ID);
        (e, i, "none")
    }
}

fn select_seed_lift_guest(accel: bool) -> (&'static [u8], [u32; 8], &'static str) {
    if accel {
        let (e, i) = guest("seed_lift_accel", SEED_LIFT_ACCEL_ELF, SEED_LIFT_ACCEL_ID);
        (e, i, "sha2+k256-precompile")
    } else {
        let (e, i) = guest("seed_lift", SEED_LIFT_ELF, SEED_LIFT_ID);
        (e, i, "none")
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
    /// Print the hex image ID of each guest binary (honors BITAGILE_GUEST_ELF_DIR)
    ImageId,
    /// Write the embedded guest ELFs to <dir>/<name>.bin for use with BITAGILE_GUEST_ELF_DIR
    ExportElfs { dir: PathBuf },
    /// Run guest in executor only (no proving) and report cycle counts
    Execute {
        bench: BenchId,
        /// Required for bench C: C1-seed, C2-mnemonic, or C2-pbkdf-N
        variant: Option<String>,
        #[arg(long, default_value_t = false)]
        accel: bool,
    },
    /// Prove Benchmark A (1x), B (16x), or C (<variant>) in composite or succinct mode
    Prove {
        bench: BenchId,
        /// For A/B: proof mode (composite|succinct). For C: variant (C1-seed|C2-mnemonic|C2-pbkdf-N)
        arg1: String,
        /// For C: proof mode (composite|succinct). Omit for A/B.
        arg2: Option<String>,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 3)]
        runs: usize,
        #[arg(long, default_value_t = false)]
        accel: bool,
        #[arg(long)]
        segment_limit_po2: Option<u32>,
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
        /// Benchmark type (defaults to A/B ML-DSA-44; pass --bench C for Seed-Lifting)
        #[arg(long)]
        bench: Option<BenchId>,
        /// Optional Seed-Lifting variant (C1-seed|C2-mnemonic|C2-pbkdf-N) to assert target_output_key
        #[arg(long)]
        variant: Option<String>,
    },
    /// Negative test: flip 1 bit in sig_0 (A/B) or seed/mnemonic (C), verify rejection, and exit non-zero
    Negative {
        bench: BenchId,
        #[arg(long, default_value_t = false)]
        accel: bool,
        #[arg(long, default_value_t = false)]
        prove_receipt: bool,
        /// Seed-Lifting variant for bench C (default: C1-seed)
        #[arg(long, default_value = "C1-seed")]
        variant: String,
    },
    /// Generate a Spec 05 (`bitagile.seed-attest.v1`) off-chain Seed-Ownership Attestation JSON locally
    Attest {
        /// 64-byte BIP-39 seed in hex (128 hex chars). Mutually exclusive with --seed-stdin and --test-vector.
        #[arg(long)]
        seed_hex: Option<String>,
        /// Read the 64-byte BIP-39 seed in hex from stdin (avoids exposing secrets in shell history or ps).
        #[arg(long, default_value_t = false)]
        seed_stdin: bool,
        /// Use the public zero-secret BIP-86 test vector ("abandon ... about") for demos/CI.
        #[arg(long, default_value_t = false)]
        test_vector: bool,
        /// Bitcoin network (mainnet, signet, testnet, regtest)
        #[arg(long, default_value = "mainnet")]
        network: String,
        /// BIP-32 derivation path (must include at least one hardened step)
        #[arg(long, default_value = "m/86'/0'/0'/0/0")]
        path: String,
        /// 32-byte verifier-issued challenge nonce in hex (64 hex chars)
        #[arg(long)]
        nonce_hex: String,
        /// Relying-party attestation context string
        #[arg(long)]
        context: String,
        /// Issued-at Unix timestamp in seconds (defaults to current system clock)
        #[arg(long)]
        issued_at: Option<u64>,
        /// Expires-at Unix timestamp in seconds (defaults to issued_at + 86400)
        #[arg(long)]
        expires_at: Option<u64>,
        /// Output path for the `bitagile.seed-attest.v1` JSON file
        #[arg(long)]
        out: PathBuf,
        /// Use software guest ELF instead of precompile-accelerated `seed_lift_accel`
        #[arg(long, default_value_t = false)]
        sw: bool,
    },
    /// Verify a Spec 05 (`bitagile.seed-attest.v1`) off-chain Seed-Ownership Attestation JSON
    VerifyAttest {
        /// Path to the `bitagile.seed-attest.v1` JSON file
        attestation: PathBuf,
        /// Optional expected 32-byte verifier nonce in hex (64 hex chars)
        #[arg(long)]
        expected_nonce: Option<String>,
        /// Optional expected relying-party context string
        #[arg(long)]
        expected_context: Option<String>,
        /// Override current Unix timestamp (seconds) for deterministic verification
        #[arg(long)]
        now_unix: Option<u64>,
        /// Also allow the non-accelerated software guest ImageID (`seed_lift`)
        #[arg(long, default_value_t = false)]
        allow_sw: bool,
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
    image_id: String,
    segment_limit_po2: Option<u32>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    native_mldsa44_witness_bytes_per_input: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    non_standard: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_output_key: Option<String>,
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
        Command::ExportElfs { dir } => {
            std::fs::create_dir_all(&dir).expect("create export dir");
            for (name, elf) in [
                ("mldsa_verify", MLDSA_VERIFY_ELF),
                ("mldsa_verify_accel", MLDSA_VERIFY_ACCEL_ELF),
                ("seed_lift", SEED_LIFT_ELF),
                ("seed_lift_accel", SEED_LIFT_ACCEL_ELF),
            ] {
                std::fs::write(dir.join(format!("{name}.bin")), elf).expect("write elf");
            }
            println!("exported 4 guest ELFs to {}", dir.display());
        }
        Command::ImageId => {
            let out = serde_json::json!({
                "mldsa_verify": image_id_hex(select_mldsa_guest(false).1),
                "mldsa_verify_accel": image_id_hex(select_mldsa_guest(true).1),
                "seed_lift": image_id_hex(select_seed_lift_guest(false).1),
                "seed_lift_accel": image_id_hex(select_seed_lift_guest(true).1),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        Command::Execute {
            bench,
            variant,
            accel,
        } => match bench {
            BenchId::A | BenchId::B => {
                let (elf, id, accel_str) = select_mldsa_guest(accel);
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
                    "image_id": image_id_hex(id),
                    "n_items": n,
                    "total_cycles": session.cycles(),
                    "segments": session.segments.len(),
                    "journal_bytes": session.journal.bytes.len(),
                    "all_valid": journal.all_valid,
                    "accelerators": accel_str,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            }
            BenchId::C => {
                let var_str = variant
                    .as_deref()
                    .unwrap_or("C1-seed");
                let var = SeedLiftVariant::parse(var_str).unwrap_or_else(|e| {
                    eprintln!("ERROR: {e}");
                    std::process::exit(2);
                });
                let (elf, id, accel_str) = select_seed_lift_guest(accel);
                let input = build_seed_lift_input(var);
                let env = ExecutorEnv::builder()
                    .write(&input)
                    .unwrap()
                    .build()
                    .unwrap();
                let session = default_executor().execute(env, elf).unwrap();
                let journal = decode_seed_lift_journal(&session.journal.bytes).unwrap();
                assert_eq!(journal.target_output_key, input.target_output_key);
                assert_eq!(journal.sighash, input.sighash);
                assert_eq!(journal.path, input.path);

                let out = serde_json::json!({
                    "bench_id": "C",
                    "variant": var.canonical_name(),
                    "non_standard": var.is_non_standard(),
                    "image_id": image_id_hex(id),
                    "n_items": 1,
                    "total_cycles": session.cycles(),
                    "segments": session.segments.len(),
                    "journal_bytes": session.journal.bytes.len(),
                    "target_output_key": hex::encode(journal.target_output_key),
                    "accelerators": accel_str,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            }
        },
        Command::Prove {
            bench,
            arg1,
            arg2,
            out,
            runs,
            accel,
            segment_limit_po2,
        } => {
            fs::create_dir_all(&out).expect("create output dir");
            match bench {
                BenchId::A | BenchId::B => {
                    if arg2.is_some() {
                        eprintln!("ERROR: unexpected extra positional argument for bench {}", bench.as_str());
                        std::process::exit(2);
                    }
                    let kind = ProofMode::parse(&arg1).unwrap_or_else(|e| {
                        eprintln!("ERROR: {e}");
                        std::process::exit(2);
                    });
                    let (elf, image_id, accel_str) = select_mldsa_guest(accel);
                    let n = bench.n_items();
                    let input = generate_batch(n);
                    let exp_hashes = expected_hashes(&input);
                    let prover = default_prover();
                    let prover_name = format_prover_backend(prover.get_name());
                    let opts = kind.opts();

                    let mut prove_times = Vec::with_capacity(runs);
                    let mut final_prove_info = None;

                    for run_idx in 0..runs {
                        let mut builder = ExecutorEnv::builder();
                        builder.write(&input).unwrap();
                        if let Some(po2) = segment_limit_po2 {
                            builder.segment_limit_po2(po2);
                        }
                        let env = builder.build().unwrap();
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
                        image_id: image_id_hex(image_id),
                        segment_limit_po2,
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
                        native_mldsa44_witness_bytes_per_input: Some(MLDSA44_NATIVE_WITNESS_BYTES),
                        non_standard: None,
                        target_output_key: None,
                        accelerators: accel_str,
                    };
                    let json_str = serde_json::to_string_pretty(&report).unwrap();
                    fs::write(out.join(format!("{stem}.json")), &json_str).expect("write report json");
                    println!("{json_str}");
                }
                BenchId::C => {
                    let var = SeedLiftVariant::parse(&arg1).unwrap_or_else(|e| {
                        eprintln!("ERROR: {e}");
                        std::process::exit(2);
                    });
                    let kind_str = arg2.as_deref().unwrap_or_else(|| {
                        eprintln!("ERROR: missing proof mode (composite|succinct) for bench C");
                        std::process::exit(2);
                    });
                    let kind = ProofMode::parse(kind_str).unwrap_or_else(|e| {
                        eprintln!("ERROR: {e}");
                        std::process::exit(2);
                    });
                    let (elf, image_id, accel_str) = select_seed_lift_guest(accel);
                    let input = build_seed_lift_input(var);
                    let prover = default_prover();
                    let prover_name = format_prover_backend(prover.get_name());
                    let opts = kind.opts();

                    let mut prove_times = Vec::with_capacity(runs);
                    let mut final_prove_info = None;

                    for run_idx in 0..runs {
                        let mut builder = ExecutorEnv::builder();
                        builder.write(&input).unwrap();
                        if let Some(po2) = segment_limit_po2 {
                            builder.segment_limit_po2(po2);
                        }
                        let env = builder.build().unwrap();
                        let t0 = Instant::now();
                        let info = prover
                            .prove_with_opts(env, elf, &opts)
                            .expect("RISC Zero prove_with_opts failed");
                        let elapsed = t0.elapsed().as_secs_f64();
                        prove_times.push(elapsed);
                        final_prove_info = Some(info);

                        if run_idx == 0 && elapsed >= 600.0 {
                            break;
                        }
                    }

                    let info = final_prove_info.unwrap();
                    let receipt = info.receipt;
                    receipt
                        .verify(image_id)
                        .expect("freshly generated seed_lift receipt failed verification");
                    let journal = decode_seed_lift_journal(&receipt.journal.bytes).unwrap();
                    assert_eq!(journal.target_output_key, input.target_output_key);
                    assert_eq!(journal.sighash, input.sighash);
                    assert_eq!(journal.path, input.path);

                    let receipt_bytes = bincode::serialize(&receipt).expect("serialize receipt");
                    let seal_only_bytes = receipt.inner.seal_size();
                    let journal_bytes = receipt.journal.bytes.len();
                    let receipt_sha256 = hex::encode(Sha256::digest(&receipt_bytes));

                    let accel_slug = if accel { "accel" } else { "sw" };
                    let stem = format!(
                        "C_{}_{}_{}",
                        var.canonical_name(),
                        kind.tag_str(),
                        accel_slug
                    );
                    let receipt_path = out.join(format!("{stem}.receipt"));
                    fs::write(&receipt_path, &receipt_bytes).expect("write receipt");

                    let stats = info.stats;
                    let report = ProveReport {
                        bench_id: "C",
                        variant: format!("{}_{}_{}", var.canonical_name(), kind.tag_str(), accel_slug),
                        stack: "risc0-zkvm",
                        stack_version: "3.1.0",
                        prover_backend: prover_name,
                        proof_kind: kind.kind_str(),
                        hash_in_commitments: kind.hash_label(),
                        image_id: image_id_hex(image_id),
                        segment_limit_po2,
                        n_items: 1,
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
                        native_mldsa44_witness_bytes_per_input: None,
                        non_standard: Some(var.is_non_standard()),
                        target_output_key: Some(hex::encode(journal.target_output_key)),
                        accelerators: accel_str,
                    };
                    let json_str = serde_json::to_string_pretty(&report).unwrap();
                    fs::write(out.join(format!("{stem}.json")), &json_str).expect("write report json");
                    println!("{json_str}");
                }
            }
        }
        Command::Compress {
            bench,
            composite_receipt,
            prove_json,
            out,
            accel,
        } => {
            if bench == BenchId::C {
                eprintln!("ERROR: compress subcommand is only used for A/B; prove C directly with succinct");
                std::process::exit(2);
            }
            fs::create_dir_all(&out).expect("create output dir");
            let (_elf, image_id, accel_str) = select_mldsa_guest(accel);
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
            let prover_name = format_prover_backend(prover.get_name());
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
                image_id: image_id_hex(image_id),
                segment_limit_po2: base_report["segment_limit_po2"].as_u64().map(|v| v as u32),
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
                native_mldsa44_witness_bytes_per_input: Some(MLDSA44_NATIVE_WITNESS_BYTES),
                non_standard: None,
                target_output_key: None,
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
            bench,
            variant,
        } => {
            let raw = fs::read(&receipt).expect("read receipt file");
            let rec: Receipt = bincode::deserialize(&raw).expect("deserialize receipt");

            if bench == Some(BenchId::C) {
                let (_elf, image_id, _accel_str) = select_seed_lift_guest(accel);
                let expected_id_hex = image_id_hex(image_id);
                let expected_sighash = placeholder_sighash();
                let expected_q = variant.as_deref().map(|v| {
                    let parsed = SeedLiftVariant::parse(v).unwrap_or_else(|e| {
                        eprintln!("ERROR: {e}");
                        std::process::exit(2);
                    });
                    build_seed_lift_input(parsed).target_output_key
                });

                let mut samples_ms = Vec::with_capacity(iters);
                let mut verified_q = [0u8; 32];
                for _ in 0..iters {
                    let t0 = Instant::now();
                    if let Err(err) = rec.verify(image_id) {
                        let claimed_id_hex = claimed_image_id_hex(&rec);
                        eprintln!(
                            "VERIFY_FAILED: {err}\n  expected_image_id: {expected_id_hex}\n  claimed_image_id:  {claimed_id_hex}"
                        );
                        std::process::exit(1);
                    }
                    let journal = decode_seed_lift_journal(&rec.journal.bytes)
                        .expect("seed_lift journal decode failed");
                    assert_eq!(journal.path, BIP86_PATH);
                    assert_eq!(journal.sighash, expected_sighash);
                    if let Some(q) = expected_q {
                        assert_eq!(
                            journal.target_output_key, q,
                            "verified seed_lift target_output_key mismatch"
                        );
                    }
                    verified_q = journal.target_output_key;
                    samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                let med_ms = median(samples_ms.clone());
                let out = serde_json::json!({
                    "bench_id": "C",
                    "receipt": receipt.display().to_string(),
                    "image_id": expected_id_hex,
                    "n_items": 1,
                    "iters": iters,
                    "verify_median_ms": med_ms,
                    "verify_samples_ms": samples_ms,
                    "proof_bytes": raw.len(),
                    "seal_only_bytes": rec.inner.seal_size(),
                    "journal_bytes": rec.journal.bytes.len(),
                    "target_output_key": hex::encode(verified_q),
                });
                println!("{}", serde_json::to_string(&out).unwrap());
            } else {
                let (_elf, image_id, _accel_str) = select_mldsa_guest(accel);
                let expected_id_hex = image_id_hex(image_id);
                let expected_n = decode_packed_journal(&rec.journal.bytes).unwrap().n as usize;
                let exp_hashes = expected_hashes(&generate_batch(expected_n));

                let mut samples_ms = Vec::with_capacity(iters);
                for _ in 0..iters {
                    let t0 = Instant::now();
                    if let Err(err) = rec.verify(image_id) {
                        let claimed_id_hex = claimed_image_id_hex(&rec);
                        eprintln!(
                            "VERIFY_FAILED: {err}\n  expected_image_id: {expected_id_hex}\n  claimed_image_id:  {claimed_id_hex}"
                        );
                        std::process::exit(1);
                    }
                    let journal =
                        decode_packed_journal(&rec.journal.bytes).expect("journal decode failed");
                    assert!(journal.all_valid, "verified journal reports invalid signatures");
                    assert_eq!(journal.item_hashes, exp_hashes);
                    samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                let med_ms = median(samples_ms.clone());
                let out = serde_json::json!({
                    "receipt": receipt.display().to_string(),
                    "image_id": expected_id_hex,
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
        }
        Command::Negative {
            bench,
            accel,
            prove_receipt,
            variant,
        } => match bench {
            BenchId::A | BenchId::B => {
                let (elf, image_id, accel_str) = select_mldsa_guest(accel);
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
                    eprintln!("CRITICAL_SOUNDNESS_ERROR: tampered sig_0 produced all_valid=true!");
                    std::process::exit(0);
                }
            }
            BenchId::C => {
                let var = SeedLiftVariant::parse(&variant).unwrap_or_else(|e| {
                    eprintln!("ERROR: {e}");
                    std::process::exit(2);
                });
                let (elf, _image_id, accel_str) = select_seed_lift_guest(accel);
                let mut input = build_seed_lift_input(var);
                // Flip 1 bit in the secret witness while keeping target_output_key unchanged
                match &mut input.witness {
                    SeedLiftWitness::Seed(ref mut bytes) => {
                        bytes[0] ^= 0x01;
                    }
                    SeedLiftWitness::Mnemonic {
                        ref mut mnemonic, ..
                    } => {
                        let mut b = mnemonic.as_bytes().to_vec();
                        b[0] ^= 0x01;
                        *mnemonic = String::from_utf8(b).unwrap_or_else(|_| "bbandon".to_string());
                    }
                }

                let env = ExecutorEnv::builder()
                    .write(&input)
                    .unwrap()
                    .build()
                    .unwrap();
                let outcome = if prove_receipt {
                    default_prover()
                        .prove_with_opts(env, elf, &ProverOpts::composite())
                        .map(|_| ())
                } else {
                    default_executor().execute(env, elf).map(|_| ())
                };

                match outcome {
                    Err(err) => {
                        eprintln!(
                            "NEGATIVE_TEST_REJECTED bench=C variant={} accel={} proved={} error={}",
                            var.canonical_name(),
                            accel_str,
                            prove_receipt,
                            err
                        );
                        std::process::exit(1);
                    }
                    Ok(()) => {
                        eprintln!(
                            "CRITICAL_SOUNDNESS_ERROR: tampered Seed-Lifting witness succeeded!"
                        );
                        std::process::exit(0);
                    }
                }
            }
        },
        Command::Attest {
            seed_hex,
            seed_stdin,
            test_vector,
            network,
            path,
            nonce_hex,
            context,
            issued_at,
            expires_at,
            out,
            sw,
        } => {
            let seed: [u8; 64] = match (seed_hex.as_deref(), seed_stdin, test_vector) {
                (Some(h), false, false) => parse_hex_64(h, "seed-hex").unwrap_or_else(|e| {
                    eprintln!("ERROR: {e}");
                    std::process::exit(2);
                }),
                (None, true, false) => {
                    use std::io::Read as _;
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf).unwrap_or_else(|e| {
                        eprintln!("ERROR: failed to read seed from stdin: {e}");
                        std::process::exit(2);
                    });
                    parse_hex_64(&buf, "seed-stdin").unwrap_or_else(|e| {
                        eprintln!("ERROR: {e}");
                        std::process::exit(2);
                    })
                }
                (None, false, true) => derive_seed_from_mnemonic(TEST_MNEMONIC, TEST_PASSPHRASE, 2048),
                _ => {
                    eprintln!("ERROR: specify exactly one of --seed-hex <128-hex>, --seed-stdin, or --test-vector");
                    std::process::exit(2);
                }
            };
            let parsed_path = parse_derivation_path(&path).unwrap_or_else(|e| {
                eprintln!("ERROR: {e}");
                std::process::exit(2);
            });
            let nonce = parse_hex_32(&nonce_hex, "nonce-hex").unwrap_or_else(|e| {
                eprintln!("ERROR: {e}");
                std::process::exit(2);
            });
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock before unix epoch")
                .as_secs();
            let issued_at_unix = issued_at.unwrap_or(now_unix);
            let expires_at_unix = expires_at.unwrap_or(issued_at_unix + 86_400);
            if issued_at_unix > expires_at_unix {
                eprintln!("ERROR: issued_at ({issued_at_unix}) > expires_at ({expires_at_unix})");
                std::process::exit(2);
            }

            let (_internal_x, output_q) = derive_bip86_output_key(&seed, &parsed_path);
            let address = encode_p2tr_address(&network, &output_q).unwrap_or_else(|e| {
                eprintln!("ERROR: {e}");
                std::process::exit(2);
            });
            let challenge_digest =
                compute_challenge_digest(&nonce, issued_at_unix, expires_at_unix, &context);

            let input = SeedLiftInput {
                witness: SeedLiftWitness::Seed(seed.to_vec()),
                path: parsed_path.clone(),
                target_output_key: output_q,
                sighash: challenge_digest,
            };
            let (elf, image_id, _accel_str) = select_seed_lift_guest(!sw);
            let env = ExecutorEnv::builder()
                .write(&input)
                .unwrap()
                .build()
                .unwrap();
            let prover = default_prover();
            let prover_name = format_prover_backend(prover.get_name());
            let t0 = Instant::now();
            let info = prover
                .prove_with_opts(env, elf, &ProverOpts::succinct())
                .expect("RISC Zero prove_with_opts(succinct) failed");
            let prove_s = t0.elapsed().as_secs_f64();
            let receipt = info.receipt;
            receipt
                .verify(image_id)
                .expect("freshly generated attestation receipt failed self-verification");
            let journal = decode_seed_lift_journal(&receipt.journal.bytes)
                .expect("failed to decode attestation journal");
            assert_eq!(journal.target_output_key, output_q);
            assert_eq!(journal.sighash, challenge_digest);
            assert_eq!(journal.path, parsed_path);

            let receipt_bytes = bincode::serialize(&receipt).expect("serialize receipt");
            let receipt_sha256 = hex::encode(Sha256::digest(&receipt_bytes));
            let envelope = SeedAttestEnvelope {
                schema: SEED_ATTEST_SCHEMA.to_string(),
                prover_stack: ProverStackInfo {
                    name: "risc0-zkvm".to_string(),
                    version: "3.1.0".to_string(),
                    proof_kind: "succinct".to_string(),
                    image_id: image_id_hex(image_id),
                },
                statement: AttestStatement {
                    network,
                    address: address.clone(),
                    target_output_key: hex::encode(output_q),
                    derivation_path: format_derivation_path(&parsed_path),
                    challenge: AttestChallenge {
                        verifier_nonce: hex::encode(nonce),
                        issued_at_unix,
                        expires_at_unix,
                        context,
                        challenge_digest: hex::encode(challenge_digest),
                    },
                },
                receipt: AttestReceipt {
                    encoding: "bincode-base64".to_string(),
                    bytes_len: receipt_bytes.len(),
                    sha256: receipt_sha256.clone(),
                    data: base64_encode(&receipt_bytes),
                },
            };
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).expect("create output parent dir");
                }
            }
            let json_str = serde_json::to_string_pretty(&envelope).unwrap();
            fs::write(&out, &json_str).expect("write attestation json");

            let summary = serde_json::json!({
                "schema": SEED_ATTEST_SCHEMA,
                "out": out.display().to_string(),
                "prover_backend": prover_name,
                "prove_s": prove_s,
                "address": address,
                "target_output_key": hex::encode(output_q),
                "challenge_digest": hex::encode(challenge_digest),
                "receipt_bytes": receipt_bytes.len(),
                "receipt_sha256": receipt_sha256,
                "image_id": image_id_hex(image_id),
            });
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
        }
        Command::VerifyAttest {
            attestation,
            expected_nonce,
            expected_context,
            now_unix,
            allow_sw,
        } => {
            let raw_json = fs::read_to_string(&attestation).unwrap_or_else(|e| {
                eprintln!("VERIFY_ATTEST_FAILED: cannot read {}: {e}", attestation.display());
                std::process::exit(1);
            });
            let envelope: SeedAttestEnvelope = serde_json::from_str(&raw_json).unwrap_or_else(|e| {
                eprintln!("VERIFY_ATTEST_FAILED: invalid JSON envelope: {e}");
                std::process::exit(1);
            });
            let exp_nonce = expected_nonce.as_deref().map(|h| {
                parse_hex_32(h, "expected-nonce").unwrap_or_else(|e| {
                    eprintln!("ERROR: {e}");
                    std::process::exit(2);
                })
            });
            let now = now_unix.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("system clock before unix epoch")
                    .as_secs()
            });

            let (_e_acc, id_acc, _) = select_seed_lift_guest(true);
            let hex_acc = image_id_hex(id_acc);
            let (_e_sw, id_sw, _) = select_seed_lift_guest(false);
            let hex_sw = image_id_hex(id_sw);
            let mut allowed: Vec<(&str, [u32; 8])> = vec![(hex_acc.as_str(), id_acc)];
            if allow_sw {
                allowed.push((hex_sw.as_str(), id_sw));
            }
            let policy = VerifyPolicy {
                allowed_image_ids: &allowed,
                now_unix: now,
                expected_nonce: exp_nonce,
                expected_context: expected_context.as_deref(),
            };

            let t0 = Instant::now();
            let (matched_id, raw_receipt) = validate_envelope_and_extract_receipt(&envelope, &policy)
                .unwrap_or_else(|e| {
                    eprintln!("VERIFY_ATTEST_FAILED: {e}");
                    std::process::exit(1);
                });
            let rec: Receipt = bincode::deserialize(&raw_receipt).unwrap_or_else(|e| {
                eprintln!("VERIFY_ATTEST_FAILED: receipt deserialize error: {e}");
                std::process::exit(1);
            });
            if let Err(err) = rec.verify(matched_id) {
                eprintln!("VERIFY_ATTEST_FAILED: receipt cryptographic verification failed: {err}");
                std::process::exit(1);
            }
            let journal = decode_seed_lift_journal(&rec.journal.bytes).unwrap_or_else(|e| {
                eprintln!("VERIFY_ATTEST_FAILED: journal decode error: {e}");
                std::process::exit(1);
            });
            if let Err(e) = validate_verified_journal(&envelope, &journal, &policy) {
                eprintln!("VERIFY_ATTEST_FAILED: {e}");
                std::process::exit(1);
            }
            let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let verdict = serde_json::json!({
                "status": "VALID",
                "schema": envelope.schema,
                "network": envelope.statement.network,
                "address": envelope.statement.address,
                "target_output_key": envelope.statement.target_output_key,
                "derivation_path": envelope.statement.derivation_path,
                "challenge_digest": envelope.statement.challenge.challenge_digest,
                "image_id": envelope.prover_stack.image_id,
                "receipt_bytes": envelope.receipt.bytes_len,
                "receipt_sha256": envelope.receipt.sha256,
                "verify_ms": verify_ms,
            });
            println!("{}", serde_json::to_string_pretty(&verdict).unwrap());
        }
    }
}
