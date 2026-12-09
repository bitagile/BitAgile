use std::env;
use std::fs;
use std::time::Instant;

use plonky3_probe::{verify_by_kind, FriPreset, HashKind};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("noop") {
        return;
    }
    if args.len() < 5 {
        eprintln!("Usage: verify-only <proof.bin> <sha256|keccak256|poseidon2> <default|sec100> <log_rows> [--tamper]");
        std::process::exit(2);
    }
    let proof_path = &args[1];
    let hash = match args[2].as_str() {
        "sha256" => HashKind::Sha256,
        "keccak256" => HashKind::Keccak256,
        "poseidon2" => HashKind::Poseidon2,
        other => panic!("unknown hash: {other}"),
    };
    let preset = match args[3].as_str() {
        "default" => FriPreset::Default,
        "sec100" => FriPreset::Sec100,
        other => panic!("unknown preset: {other}"),
    };
    let log_rows: usize = args[4].parse().expect("invalid log_rows");
    let tamper = args.get(5).map(String::as_str) == Some("--tamper");

    let mut bytes = fs::read(proof_path).expect("read proof");
    if tamper {
        let idx = (bytes.len() * 3) / 4;
        bytes[idx] ^= 0xA5;
        if let Err(e) = verify_by_kind(hash, preset, log_rows, &bytes) {
            eprintln!("TAMPER_REJECTED: {e}");
            std::process::exit(1);
        }
        std::process::exit(101);
    }

    let t0 = Instant::now();
    verify_by_kind(hash, preset, log_rows, &bytes).expect("verification failed");
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{{\"verify_ms\":{ms:.4},\"proof_bytes\":{}}}", bytes.len());
}
