pub mod esplora;
pub mod fixture;
pub mod rpc;

use bitcoin::Script;

use crate::classify::ScriptHistory;
use crate::error::ScannerError;

/// Abstraction over chain data sources (`bitcoind-rpc`, `esplora`, `fixture`).
pub trait ChainBackend {
    /// Backend identifier recorded in `report.json` (`"bitcoind-rpc"`, `"esplora"`, or `"fixture"`).
    fn backend_name(&self) -> &'static str;

    /// Fetches UTXOs and spend history for the given `scriptPubKey`.
    fn lookup_script(&self, script_pubkey: &Script) -> Result<ScriptHistory, ScannerError>;
}
