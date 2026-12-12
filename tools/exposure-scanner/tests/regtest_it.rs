use std::env;
use std::path::PathBuf;

use bitcoin::Network;
use exposure_scanner::backend::rpc::{RpcAuth, RpcBackend};
use exposure_scanner::input::parse_address_list;
use exposure_scanner::report::run_scan;

/// Optional regtest integration test (PRD R5).
///
/// Runs only when `BITCOIND_RPC_URL` is set (along with `BITCOIND_RPC_COOKIE` or
/// `BITCOIND_RPC_USER` + `BITCOIND_RPC_PASS`). Skipped cleanly otherwise.
#[test]
fn optional_regtest_bitcoind_integration() {
    let Ok(rpc_url) = env::var("BITCOIND_RPC_URL") else {
        return;
    };

    let auth = if let Ok(cookie) = env::var("BITCOIND_RPC_COOKIE") {
        RpcAuth::CookieFile(PathBuf::from(cookie))
    } else {
        let user = env::var("BITCOIND_RPC_USER").expect("BITCOIND_RPC_USER required");
        let password = env::var("BITCOIND_RPC_PASS").expect("BITCOIND_RPC_PASS required");
        RpcAuth::UserPass { user, password }
    };

    let backend = RpcBackend::connect(rpc_url, auth).expect("connect to regtest bitcoind");
    let targets = parse_address_list(
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080\n",
        Network::Regtest,
    )
    .expect("parse regtest address");

    let report = run_scan(&targets, &backend, Network::Regtest);
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.network, "regtest");
    assert_eq!(report.backend, "bitcoind-rpc");
}
