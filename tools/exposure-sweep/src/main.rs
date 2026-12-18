#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use exposure_sweep::{
    build_sweep_psbt, parse_network, parse_p2mr_destination, reject_secret_material, SweepConfig,
    SweepTierFilter, SweepUtxoFile, DEFAULT_DUST_LIMIT_SATS, DEFAULT_FEE_RATE_SAT_VB,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CliTier {
    /// Only T1 critical exposed UTXOs (P2PK, P2TR, reused hash, revealed script)
    T1,
    /// T1 + T2 (all classical outputs)
    T2,
    /// All non-empty outputs (including T3 P2MR for key rotation)
    All,
}

impl From<CliTier> for SweepTierFilter {
    fn from(value: CliTier) -> Self {
        match value {
            CliTier::T1 => Self::T1Only,
            CliTier::T2 => Self::T1AndT2,
            CliTier::All => Self::All,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "exposure-sweep",
    version,
    about = "Build unsigned BIP-174 PSBTs sweeping quantum-exposed UTXOs into BIP-360 P2MR outputs (BitAgile C3b)"
)]
struct Cli {
    /// Path to UTXO inventory JSON file (must contain zero private keys)
    #[arg(long)]
    utxos: PathBuf,

    /// Destination BIP-360 Witness v2 P2MR Bech32m address (bc1z..., tb1z..., bcrt1z...)
    #[arg(long)]
    to: String,

    /// Bitcoin network (mainnet, signet, testnet, regtest). Defaults to file network or destination HRP.
    #[arg(long)]
    network: Option<String>,

    /// Risk tier filter (t1 = T1 only, t2 = T1+T2, all = include T3)
    #[arg(long, value_enum, default_value_t = CliTier::T1)]
    min_tier: CliTier,

    /// Target fee rate in satoshis per virtual byte (integer >= 1)
    #[arg(long, default_value_t = DEFAULT_FEE_RATE_SAT_VB)]
    fee_rate: u64,

    /// Dust limit in satoshis for the swept P2MR output
    #[arg(long, default_value_t = DEFAULT_DUST_LIMIT_SATS)]
    dust_limit: u64,

    /// Optional file path to write raw binary BIP-174 .psbt
    #[arg(long)]
    psbt_out: Option<PathBuf>,

    /// Optional file path to write JSON sweep summary
    #[arg(long)]
    summary_out: Option<PathBuf>,

    /// Suppress mainnet pre-activation warning when explicitly testing post-activation flows
    #[arg(long, default_value_t = false)]
    allow_mainnet_pre_activation: bool,
}

fn run(cli: Cli) -> Result<(), String> {
    reject_secret_material(&cli.to, "--to").map_err(|e| e.to_string())?;
    let raw = fs::read_to_string(&cli.utxos)
        .map_err(|e| format!("failed to read {}: {e}", cli.utxos.display()))?;
    reject_secret_material(&raw, "utxos file").map_err(|e| e.to_string())?;

    let utxo_file: SweepUtxoFile =
        serde_json::from_str(&raw).map_err(|e| format!("invalid UTXO JSON: {e}"))?;

    let expected_network = match cli.network.as_deref().or(utxo_file.network.as_deref()) {
        Some(n) => Some(parse_network(n).map_err(|e| e.to_string())?),
        None => None,
    };

    let dest = parse_p2mr_destination(&cli.to, expected_network).map_err(|e| e.to_string())?;
    let cfg = SweepConfig {
        network: dest.network,
        tier_filter: cli.min_tier.into(),
        fee_rate_sat_vb: cli.fee_rate,
        dust_limit_sats: cli.dust_limit,
        allow_mainnet_pre_activation: cli.allow_mainnet_pre_activation,
    };

    let (psbt, summary) =
        build_sweep_psbt(&utxo_file.utxos, &dest, &cfg).map_err(|e| e.to_string())?;

    if let Some(psbt_path) = cli.psbt_out {
        fs::write(&psbt_path, psbt.serialize())
            .map_err(|e| format!("failed to write {}: {e}", psbt_path.display()))?;
    }

    let json = serde_json::to_string_pretty(&summary)
        .map_err(|e| format!("failed to serialize summary: {e}"))?;
    if let Some(summary_path) = cli.summary_out {
        fs::write(&summary_path, &json)
            .map_err(|e| format!("failed to write {}: {e}", summary_path.display()))?;
    }

    println!("{json}");
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::from(2)
        }
    }
}
