#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use bitcoin::Network;
use clap::{Parser, ValueEnum};

use exposure_scanner::backend::esplora::{emit_privacy_warning, EsploraBackend};
use exposure_scanner::backend::fixture::FixtureBackend;
use exposure_scanner::backend::rpc::{RpcAuth, RpcBackend};
use exposure_scanner::error::ScannerError;
use exposure_scanner::input::{parse_address_list, parse_descriptors};
use exposure_scanner::report::{render_markdown, run_scan, ExposureReport};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl From<CliNetwork> for Network {
    fn from(value: CliNetwork) -> Self {
        match value {
            CliNetwork::Mainnet => Network::Bitcoin,
            CliNetwork::Testnet => Network::Testnet,
            CliNetwork::Signet => Network::Signet,
            CliNetwork::Regtest => Network::Regtest,
        }
    }
}

/// Offline-first Bitcoin quantum key-exposure scanner CLI (BitAgile Track M / C3a).
#[derive(Debug, Parser)]
#[command(name = "exposure-scanner", version, about)]
struct Cli {
    /// Target Bitcoin network.
    #[arg(long, value_enum, default_value_t = CliNetwork::Mainnet)]
    network: CliNetwork,

    /// Path to a newline-delimited list of Bitcoin addresses (or `raw:<script_hex>`).
    #[arg(long)]
    addresses: Option<PathBuf>,

    /// Path to a newline-delimited list of output descriptors (no private keys).
    #[arg(long)]
    descriptors: Option<PathBuf>,

    /// Starting derivation index for wildcard descriptors.
    #[arg(long, default_value_t = 0)]
    range_start: u32,

    /// Exclusive ending derivation index for wildcard descriptors.
    #[arg(long, default_value_t = 20)]
    range_end: u32,

    /// Default backend: Bitcoin Core JSON-RPC URL.
    #[arg(long, default_value = "http://localhost:8332")]
    rpc_url: String,

    /// Bitcoin Core cookie file path for RPC authentication.
    #[arg(long)]
    rpc_cookie: Option<PathBuf>,

    /// Bitcoin Core RPC username.
    #[arg(long)]
    rpc_user: Option<String>,

    /// Bitcoin Core RPC password.
    #[arg(long)]
    rpc_password: Option<String>,

    /// Optional Esplora REST base URL (emits a stderr privacy warning; never enabled by default).
    #[arg(long)]
    esplora_url: Option<String>,

    /// Offline recorded JSON fixture file (for deterministic local testing without network).
    #[arg(long)]
    fixture: Option<PathBuf>,

    /// Output directory where `report.json` and `report.md` are written.
    #[arg(long, default_value = ".")]
    out_dir: PathBuf,
}

fn run_cli(cli: Cli) -> Result<ExposureReport, ScannerError> {
    let network: Network = cli.network.into();
    let mut targets = Vec::new();

    if let Some(addr_path) = &cli.addresses {
        let content = fs::read_to_string(addr_path)?;
        targets.extend(parse_address_list(&content, network)?);
    }

    if let Some(desc_path) = &cli.descriptors {
        let content = fs::read_to_string(desc_path)?;
        targets.extend(parse_descriptors(
            &content,
            network,
            cli.range_start,
            cli.range_end,
        )?);
    }

    if targets.is_empty() {
        return Err(ScannerError::NoInputs);
    }

    let report = if let Some(fixture_path) = &cli.fixture {
        let backend = FixtureBackend::from_file(fixture_path)?;
        run_scan(&targets, &backend, network)
    } else if let Some(esplora_url) = &cli.esplora_url {
        emit_privacy_warning(&mut std::io::stderr());
        let backend = EsploraBackend::new(esplora_url)?;
        run_scan(&targets, &backend, network)
    } else {
        let auth = if let Some(cookie) = cli.rpc_cookie {
            RpcAuth::CookieFile(cookie)
        } else if let (Some(user), Some(password)) = (cli.rpc_user, cli.rpc_password) {
            RpcAuth::UserPass { user, password }
        } else {
            return Err(ScannerError::Backend(
                "Bitcoin Core JSON-RPC requires --rpc-cookie or both --rpc-user and --rpc-password"
                    .to_string(),
            ));
        };
        let backend = RpcBackend::connect(cli.rpc_url, auth)?;
        run_scan(&targets, &backend, network)
    };

    fs::create_dir_all(&cli.out_dir)?;
    let json_path = cli.out_dir.join("report.json");
    let md_path = cli.out_dir.join("report.md");

    let json_text = serde_json::to_string_pretty(&report)?;
    let md_text = render_markdown(&report);

    fs::write(json_path, json_text)?;
    fs::write(md_path, md_text)?;

    Ok(report)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(report) => {
            if report.failed_lookups.is_empty() {
                ExitCode::from(0)
            } else {
                eprintln!(
                    "Partial scan completed with {} failed lookup(s); see report.json",
                    report.failed_lookups.len()
                );
                ExitCode::from(2)
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}
