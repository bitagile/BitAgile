use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use exposure_pipeline::dataset::ExposureDataset;
use exposure_pipeline::rpc::{BitcoinCoreRpc, RpcAuth};
use serde_json::{json, Value};

/// Optional end-to-end regtest integration test (`PRD R7` & `implement.md` step 8).
///
/// Activated when `BITCOIND_RPC_URL` is set in the environment (together with either
/// `BITCOIND_RPC_COOKIE` or `BITCOIND_RPC_USER` + `BITCOIND_RPC_PASS`).
#[test]
fn regtest_e2e_builds_all_five_classes_and_emits_byte_identical_datasets() {
    let Ok(rpc_url) = env::var("BITCOIND_RPC_URL") else {
        eprintln!("skipping regtest_e2e: BITCOIND_RPC_URL not set");
        return;
    };

    let cookie = env::var("BITCOIND_RPC_COOKIE").ok().map(PathBuf::from);
    let user = env::var("BITCOIND_RPC_USER").ok();
    let pass = env::var("BITCOIND_RPC_PASS").ok();
    let auth = if let Some(c) = cookie.clone() {
        RpcAuth::CookieFile(c)
    } else if let (Some(u), Some(p)) = (user.clone(), pass.clone()) {
        RpcAuth::UserPass(u, p)
    } else {
        RpcAuth::None
    };

    let rpc = BitcoinCoreRpc::new(rpc_url.clone(), auth).expect("connect rpc");
    let wallet_name = format!("rd1_e2e_{}", std::process::id());
    let _ = rpc.call(
        "createwallet",
        json!([wallet_name, false, false, "", false, true]),
    );
    let wallet_url = format!("{}/wallet/{}", rpc_url.trim_end_matches('/'), wallet_name);
    let wallet_auth = if let Some(c) = cookie.clone() {
        RpcAuth::CookieFile(c)
    } else if let (Some(u), Some(p)) = (user.clone(), pass.clone()) {
        RpcAuth::UserPass(u, p)
    } else {
        RpcAuth::None
    };
    let wrpc = BitcoinCoreRpc::new(wallet_url, wallet_auth).expect("wallet rpc");

    let miner_addr = wrpc
        .call("getnewaddress", json!(["miner", "bech32m"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    wrpc.call("generatetoaddress", json!([105, miner_addr]))
        .unwrap();

    let fresh_wpkh = wrpc
        .call("getnewaddress", json!(["fresh_wpkh", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let fresh_tr = wrpc
        .call("getnewaddress", json!(["fresh_tr", "bech32m"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    wrpc.call("sendtoaddress", json!([fresh_wpkh, 1.25]))
        .unwrap();
    wrpc.call("sendtoaddress", json!([fresh_tr, 2.50])).unwrap();

    let reused_wpkh = wrpc
        .call("getnewaddress", json!(["reused_wpkh", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let txid_reused_1 = wrpc
        .call("sendtoaddress", json!([reused_wpkh, 1.0]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    wrpc.call("generatetoaddress", json!([1, miner_addr]))
        .unwrap();

    let unspent = wrpc
        .call("listunspent", json!([1, 9999999, [reused_wpkh]]))
        .unwrap();
    let vout_reused = unspent[0]["vout"].as_u64().unwrap();
    let sink_addr = wrpc
        .call("getnewaddress", json!(["sink", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let raw_spend = wrpc
        .call(
            "createrawtransaction",
            json!([
                [{"txid": txid_reused_1, "vout": vout_reused}],
                [{sink_addr.clone(): 0.9999}]
            ]),
        )
        .unwrap();
    let signed = wrpc
        .call("signrawtransactionwithwallet", json!([raw_spend]))
        .unwrap();
    wrpc.call("sendrawtransaction", json!([signed["hex"]]))
        .unwrap();
    wrpc.call("sendtoaddress", json!([reused_wpkh, 0.75]))
        .unwrap();

    let p2pk_helper_addr = wrpc
        .call("getnewaddress", json!(["p2pk_src", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let addr_info = wrpc
        .call("getaddressinfo", json!([p2pk_helper_addr]))
        .unwrap();
    let pubkey_hex = addr_info["pubkey"].as_str().unwrap();
    let p2pk_script_hex = format!("21{pubkey_hex}ac");
    let fund_inputs = wrpc.call("listunspent", json!([1, 9999999])).unwrap();
    let in0 = &fund_inputs[0];
    let in_val = in0["amount"].as_f64().unwrap();
    let change_addr = wrpc
        .call("getnewaddress", json!(["chg", "bech32"]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let change_info = wrpc.call("getaddressinfo", json!([change_addr])).unwrap();
    let change_spk = change_info["scriptPubKey"].as_str().unwrap();
    let p2pk_sats: u64 = 50_000_000;
    let total_in_sats = (in_val * 100_000_000.0).round() as u64;
    let chg_sats = total_in_sats - p2pk_sats - 2_000;
    let raw_p2pk_tx = build_two_output_raw_tx(
        in0["txid"].as_str().unwrap(),
        in0["vout"].as_u64().unwrap() as u32,
        &p2pk_script_hex,
        p2pk_sats,
        change_spk,
        chg_sats,
    );
    let signed_p2pk = wrpc
        .call("signrawtransactionwithwallet", json!([raw_p2pk_tx]))
        .unwrap();
    wrpc.call("sendrawtransaction", json!([signed_p2pk["hex"]]))
        .unwrap();

    let mut ms_pks = Vec::new();
    for i in 0..3 {
        let a = wrpc
            .call("getnewaddress", json!([format!("ms_{i}"), "bech32"]))
            .unwrap();
        let info = wrpc.call("getaddressinfo", json!([a])).unwrap();
        ms_pks.push(info["pubkey"].as_str().unwrap().to_string());
    }
    let ms_info = wrpc
        .call("createmultisig", json!([2, ms_pks, "bech32"]))
        .unwrap();
    let ms_addr = ms_info["address"].as_str().unwrap().to_string();
    let ms_desc = ms_info["descriptor"].as_str().unwrap().to_string();
    let _ = wrpc.call(
        "importdescriptors",
        json!([[{"desc": ms_desc, "timestamp": "now"}]]),
    );

    let ms_tx1 = wrpc
        .call("sendtoaddress", json!([ms_addr, 0.40]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    wrpc.call("sendtoaddress", json!([ms_addr, 0.60])).unwrap();
    wrpc.call("generatetoaddress", json!([1, miner_addr]))
        .unwrap();

    let ms_unspent = wrpc
        .call("listunspent", json!([1, 9999999, [ms_addr]]))
        .unwrap();
    let ms_first = ms_unspent
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["txid"].as_str() == Some(&ms_tx1))
        .unwrap();
    let ms_raw = wrpc
        .call(
            "createrawtransaction",
            json!([
                [{"txid": ms_tx1, "vout": ms_first["vout"]}],
                [{sink_addr: 0.3999}]
            ]),
        )
        .unwrap();
    let ms_signed = wrpc
        .call("signrawtransactionwithwallet", json!([ms_raw]))
        .unwrap();
    wrpc.call("sendrawtransaction", json!([ms_signed["hex"]]))
        .unwrap();
    wrpc.call("generatetoaddress", json!([1, miner_addr]))
        .unwrap();

    let target_h = rpc.get_block_count().unwrap();
    let bin = env!("CARGO_BIN_EXE_exposure-pipeline");
    let run_once = || -> (Vec<u8>, ExposureDataset) {
        let work = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(bin);
        cmd.args([
            "run",
            "--height",
            &target_h.to_string(),
            "--workdir",
            work.path().to_str().unwrap(),
            "--out",
            out.path().to_str().unwrap(),
            "--rpc-url",
            &rpc_url,
            "--chunk-size",
            "25",
            "--concurrency",
            "4",
        ]);
        if let Some(c) = &cookie {
            cmd.args(["--rpc-cookie", c.to_str().unwrap()]);
        } else if let (Some(u), Some(p)) = (&user, &pass) {
            cmd.args(["--rpc-user", u, "--rpc-pass", p]);
        }
        let status = cmd.status().expect("spawn exposure-pipeline");
        assert!(status.success(), "exposure-pipeline exited with {status}");

        let index: Value =
            serde_json::from_slice(&fs::read(out.path().join("index.json")).unwrap()).unwrap();
        let fname = index["datasets"][0]["file"].as_str().unwrap();
        let bytes = fs::read(out.path().join(fname)).unwrap();
        let parsed: ExposureDataset = serde_json::from_slice(&bytes).unwrap();
        (bytes, parsed)
    };

    let (bytes_1, ds_1) = run_once();
    let (bytes_2, ds_2) = run_once();
    assert_eq!(
        bytes_1, bytes_2,
        "re-running at same H must be byte-identical"
    );
    assert_eq!(ds_1, ds_2);

    assert!(ds_1.by_class["P2PK_EXPOSED"].outputs >= 1);
    assert!(ds_1.by_class["P2TR_KEYPATH_EXPOSED"].outputs >= 1);
    assert!(ds_1.by_class["REUSED_HASH_EXPOSED"].outputs >= 1);
    assert!(ds_1.by_class["SCRIPT_REVEALED"].outputs >= 1);
    assert!(ds_1.by_class["HASH_PROTECTED"].outputs >= 1);

    let _ = rpc.call("unloadwallet", json!([wallet_name]));
}

fn build_two_output_raw_tx(
    prev_txid_hex: &str,
    prev_vout: u32,
    spk1_hex: &str,
    val1_sats: u64,
    spk2_hex: &str,
    val2_sats: u64,
) -> String {
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};
    use std::str::FromStr;

    let tx = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_str(prev_txid_hex).unwrap(),
                vout: prev_vout,
            },
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::default(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(val1_sats),
                script_pubkey: bitcoin::ScriptBuf::from_hex(spk1_hex).unwrap(),
            },
            TxOut {
                value: Amount::from_sat(val2_sats),
                script_pubkey: bitcoin::ScriptBuf::from_hex(spk2_hex).unwrap(),
            },
        ],
    };
    serialize_hex(&tx)
}
