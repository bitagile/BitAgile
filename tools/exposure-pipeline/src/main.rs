use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Instant;

use clap::{Parser, Subcommand};
use exposure_pipeline::aggregate::{ExposureAggregator, DEFAULT_SATOSHI_ERA_HEIGHT_THRESHOLD};
use exposure_pipeline::dataset::{
    validate_and_emit_dataset, DatasetBlock, DatasetSource, ExposureDataset,
};
use exposure_pipeline::error::PipelineError;
use exposure_pipeline::history::{scan_spend_history, HistoryScanConfig};
use exposure_pipeline::rpc::{BitcoinCoreRpc, RpcAuth};
use exposure_pipeline::snapshot::parse_snapshot_file;
use exposure_pipeline::spkset::{spk_key, SpkSet};

const DEFAULT_RPC_HOST_PORT: &str = "127.0.0.1:8332";

#[derive(Debug, Parser)]
#[command(
    name = "exposure-pipeline",
    version,
    about = "Deterministic full-chain Bitcoin UTXO quantum exposure dataset pipeline (BitAgile Track D1)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Execute Stages 1-6 at block height H (or current tip) and emit an aggregate-only dataset.
    Run {
        /// Target block height H (defaults to the node's current active tip at dump time).
        #[arg(long)]
        height: Option<u32>,

        /// Scratch directory outside the repo for the UTXO snapshot and Stage 3 checkpoints.
        #[arg(long)]
        workdir: PathBuf,

        /// Destination directory for published aggregate JSON, `.sha256`, `.meta.json`, and `index.json`.
        #[arg(long, default_value = "data/exposure")]
        out: PathBuf,

        /// Bitcoin Core JSON-RPC endpoint URL (falls back to `BITCOIND_RPC_URL` or localhost:8332).
        #[arg(long)]
        rpc_url: Option<String>,

        /// Path to Bitcoin Core `.cookie` file (falls back to `BITCOIND_RPC_COOKIE`).
        #[arg(long)]
        rpc_cookie: Option<PathBuf>,

        /// Bitcoin Core RPC username (falls back to `BITCOIND_RPC_USER`).
        #[arg(long)]
        rpc_user: Option<String>,

        /// Bitcoin Core RPC password (falls back to `BITCOIND_RPC_PASS`).
        #[arg(long)]
        rpc_pass: Option<String>,

        /// Optional pre-existing v2 `utxo.dat` snapshot file (skips `dumptxoutset` if provided).
        #[arg(long)]
        snapshot_file: Option<PathBuf>,

        /// Bounded worker concurrency for Stage 3 `getblock <hash> 3` fetches.
        #[arg(long, default_value_t = 4)]
        concurrency: usize,

        /// Number of blocks per checkpointable Stage 3 chunk.
        #[arg(long, default_value_t = 1000)]
        chunk_size: u32,

        /// Block-height threshold for the early-era ("Patoshi" convention) `P2PK` bucket.
        #[arg(long, default_value_t = DEFAULT_SATOSHI_ERA_HEIGHT_THRESHOLD)]
        satoshi_height_threshold: u32,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("exposure-pipeline error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: Cli) -> Result<(), PipelineError> {
    match cli.command {
        Commands::Run {
            height,
            workdir,
            out,
            rpc_url,
            rpc_cookie,
            rpc_user,
            rpc_pass,
            snapshot_file,
            concurrency,
            chunk_size,
            satoshi_height_threshold,
        } => {
            let started = Instant::now();
            fs::create_dir_all(&workdir)?;
            let abs_workdir = fs::canonicalize(&workdir)?;

            let url = rpc_url
                .or_else(|| env::var("BITCOIND_RPC_URL").ok())
                .unwrap_or_else(|| format!("{}://{}", "http", DEFAULT_RPC_HOST_PORT));
            let cookie =
                rpc_cookie.or_else(|| env::var("BITCOIND_RPC_COOKIE").ok().map(PathBuf::from));
            let user = rpc_user.or_else(|| env::var("BITCOIND_RPC_USER").ok());
            let pass = rpc_pass.or_else(|| env::var("BITCOIND_RPC_PASS").ok());

            let auth = if let Some(c) = cookie {
                RpcAuth::CookieFile(c)
            } else if let (Some(u), Some(p)) = (user, pass) {
                RpcAuth::UserPass(u, p)
            } else {
                RpcAuth::None
            };

            let rpc = BitcoinCoreRpc::new(url, auth)?;

            // Stage 1: UTXO Snapshot at height H.
            let (snapshot_path, target_height) = if let Some(existing) = snapshot_file {
                let h = match height {
                    Some(h) => h,
                    None => rpc.get_block_count()?,
                };
                (existing, h)
            } else {
                let target_dump = abs_workdir.join("utxo.dat");
                let dump_res = rpc.dump_txout_set(&target_dump, height)?;
                (dump_res.path, dump_res.base_height)
            };

            let expected_info = rpc.get_expected_txoutset_info(target_height)?;
            let block_meta = rpc.get_chain_block_meta(target_height)?;

            // Stage 2: Distinct scriptPubKey membership set (16-byte SHA-256 prefixes).
            let keys_cache = abs_workdir.join(format!("spkset-{target_height}.keys"));
            let (snapshot_header, spk_set) = if keys_cache.exists() {
                let hdr = parse_snapshot_file(&snapshot_path, |_| Ok(()))?;
                let set = SpkSet::load_keys(&keys_cache)?;
                (hdr, set)
            } else {
                let mut raw_keys = Vec::with_capacity(expected_info.txouts as usize);
                let hdr = parse_snapshot_file(&snapshot_path, |coin| {
                    raw_keys.push(spk_key(&coin.script_pubkey));
                    Ok(())
                })?;
                let set = SpkSet::from_keys(raw_keys);
                set.save_keys(&keys_cache)?;
                (hdr, set)
            };

            let network = snapshot_header
                .detect_network()
                .map(|(n, _)| n)
                .unwrap_or_else(|| network_from_chain_str(&block_meta.chain));

            // Stage 3: Spend-history pass 0..=H with bounded concurrency and checkpoints.
            let block_years = scan_spend_history(
                &rpc,
                target_height,
                snapshot_header.base_blockhash,
                &spk_set,
                &abs_workdir,
                HistoryScanConfig {
                    concurrency,
                    chunk_size,
                },
            )?;

            // Stages 4 & 5: Classify every UTXO and aggregate buckets.
            let mut aggregator = ExposureAggregator::new(network, satoshi_height_threshold);
            parse_snapshot_file(&snapshot_path, |coin| {
                aggregator.observe_coin(&coin, &spk_set, &block_years);
                Ok(())
            })?;

            let dataset = ExposureDataset::from_aggregator(
                block_meta.chain,
                DatasetBlock {
                    height: block_meta.height,
                    hash: block_meta.hash.to_string(),
                    time: block_meta.time,
                },
                DatasetSource {
                    bitcoin_core_version: block_meta.core_version,
                    pipeline_commit: detect_git_commit(),
                },
                &aggregator,
            );

            let runtime_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let peak_rss = sample_rss_bytes();

            // R4 Validation + Stage 6 Deterministic Emission.
            let bundle = validate_and_emit_dataset(
                &aggregator,
                &snapshot_header,
                &expected_info,
                &dataset,
                &out,
                runtime_ms,
                peak_rss,
            )?;

            println!(
                "emitted {} (sha256={})",
                bundle.dataset_path.display(),
                bundle.sha256_hex
            );
            Ok(())
        }
    }
}

fn network_from_chain_str(chain: &str) -> bitcoin::Network {
    match chain {
        "main" => bitcoin::Network::Bitcoin,
        "test" => bitcoin::Network::Testnet,
        "testnet4" => bitcoin::Network::Testnet4,
        "signet" => bitcoin::Network::Signet,
        _ => bitcoin::Network::Regtest,
    }
}

fn detect_git_commit() -> String {
    if let Ok(c) = env::var("PIPELINE_GIT_COMMIT") {
        let trimmed = c.trim();
        if trimmed.len() >= 7 && trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return trimmed.to_ascii_lowercase();
        }
    }
    Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(
                    String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .to_ascii_lowercase(),
                )
            } else {
                None
            }
        })
        .filter(|s| s.len() >= 7 && s.chars().all(|ch| ch.is_ascii_hexdigit()))
        .unwrap_or_else(|| "0000000".to_string())
}

fn sample_rss_bytes() -> Option<u64> {
    let pid = std::process::id().to_string();
    Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .map(|kb| kb * 1024)
            } else {
                None
            }
        })
}
