use std::fs;
use std::path::PathBuf;

use agile_p2mr_wallet::p2mr_tree::{P2mrProfile, P2mrTreeNode};
use agile_p2mr_wallet::{
    decode_p2mr_address, decode_p2mr_script_pubkey, encode_p2mr_address, encode_p2mr_script_pubkey,
    tapbranch_hash, tapleaf_hash, verify_p2mr_spend, AgileLeaf, AgileNetwork, AgileWalletError,
    CompactControlBlock, P2mrTreeBuilder, LEAF_VERSION_CLASSICAL, LEAF_VERSION_HASH,
    LEAF_VERSION_LATTICE, MAX_MERKLE_DEPTH,
};
use agile_primitives::{
    AgileCryptoSuite, HardnessAssumption, MlDsa44Suite, SchnorrSecp256k1Suite, SlhDsaSha2_128sSuite,
};
use serde::Deserialize;
use serde_json::Value;

fn bip360_vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/bip360")
}

#[derive(Debug, Deserialize)]
struct ConstructionFile {
    version: u32,
    test_vectors: Vec<ConstructionVector>,
}

#[derive(Debug, Deserialize)]
struct ConstructionVector {
    id: String,
    objective: String,
    given: ConstructionGiven,
    intermediary: ConstructionIntermediary,
    expected: ConstructionExpected,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConstructionGiven {
    internal_pubkey: Option<String>,
    script_tree: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConstructionIntermediary {
    leaf_hashes: Option<Vec<String>>,
    merkle_root: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConstructionExpected {
    script_pub_key: Option<String>,
    bip350_address: Option<String>,
    script_path_control_blocks: Option<Vec<String>>,
    error: Option<String>,
}

#[derive(Debug, Clone)]
enum RawVectorTree {
    Leaf {
        id: u32,
        leaf_version: u8,
        script: Vec<u8>,
    },
    Branch(Box<RawVectorTree>, Box<RawVectorTree>),
}

fn parse_raw_tree(val: &Value) -> Result<RawVectorTree, String> {
    match val {
        Value::Object(map) => {
            let id = map
                .get("id")
                .and_then(Value::as_u64)
                .ok_or("missing leaf id")? as u32;
            let lv_u64 = map
                .get("leafVersion")
                .and_then(Value::as_u64)
                .ok_or("missing leafVersion")?;
            let leaf_version = u8::try_from(lv_u64).map_err(|_| "leafVersion out of u8 range")?;
            let script_hex = map
                .get("script")
                .and_then(Value::as_str)
                .ok_or("missing script")?;
            let script = hex::decode(script_hex).map_err(|e| e.to_string())?;
            Ok(RawVectorTree::Leaf {
                id,
                leaf_version,
                script,
            })
        }
        Value::Array(items) => {
            if items.len() != 2 {
                return Err(format!("non-binary branch with {} children", items.len()));
            }
            let left = parse_raw_tree(&items[0])?;
            let right = parse_raw_tree(&items[1])?;
            Ok(RawVectorTree::Branch(Box::new(left), Box::new(right)))
        }
        _ => Err("invalid scriptTree JSON node".to_string()),
    }
}

fn collect_raw_leaf_hashes_and_versions(tree: &RawVectorTree, out: &mut Vec<([u8; 32], u8)>) {
    match tree {
        RawVectorTree::Leaf {
            leaf_version,
            script,
            ..
        } => {
            out.push((tapleaf_hash(*leaf_version, script), *leaf_version));
        }
        RawVectorTree::Branch(l, r) => {
            collect_raw_leaf_hashes_and_versions(l, out);
            collect_raw_leaf_hashes_and_versions(r, out);
        }
    }
}

fn compute_raw_merkle_root(tree: &RawVectorTree, depth: usize) -> Result<[u8; 32], String> {
    if depth > MAX_MERKLE_DEPTH {
        return Err("exceeded max Merkle depth 128".to_string());
    }
    match tree {
        RawVectorTree::Leaf {
            leaf_version,
            script,
            ..
        } => Ok(tapleaf_hash(*leaf_version, script)),
        RawVectorTree::Branch(l, r) => {
            if depth >= MAX_MERKLE_DEPTH {
                return Err("leaf deeper than 128".to_string());
            }
            let lh = compute_raw_merkle_root(l, depth + 1)?;
            let rh = compute_raw_merkle_root(r, depth + 1)?;
            Ok(tapbranch_hash(&lh, &rh))
        }
    }
}

fn find_leaf_by_id(tree: &RawVectorTree, target_id: u32) -> Option<(u8, Vec<u8>)> {
    match tree {
        RawVectorTree::Leaf {
            id,
            leaf_version,
            script,
        } => {
            if *id == target_id {
                Some((*leaf_version, script.clone()))
            } else {
                None
            }
        }
        RawVectorTree::Branch(l, r) => {
            find_leaf_by_id(l, target_id).or_else(|| find_leaf_by_id(r, target_id))
        }
    }
}

fn to_p2mr_tree_node_0xc0(tree: &RawVectorTree) -> Result<P2mrTreeNode, AgileWalletError> {
    match tree {
        RawVectorTree::Leaf {
            leaf_version,
            script,
            ..
        } => {
            if *leaf_version != LEAF_VERSION_CLASSICAL {
                return Err(AgileWalletError::UnsupportedLeafVersion(*leaf_version));
            }
            Ok(P2mrTreeNode::Leaf(AgileLeaf::new_tapscript_0xc0(
                script.clone(),
            )?))
        }
        RawVectorTree::Branch(l, r) => Ok(P2mrTreeNode::Branch(
            Box::new(to_p2mr_tree_node_0xc0(l)?),
            Box::new(to_p2mr_tree_node_0xc0(r)?),
        )),
    }
}

fn verify_construction_file(filename: &str) {
    let path = bip360_vector_dir().join(filename);
    let raw = fs::read_to_string(&path).expect("read vendored BIP-360 JSON");
    let parsed: ConstructionFile = serde_json::from_str(&raw).expect("parse construction JSON");
    assert_eq!(parsed.version, 1);

    for vec in &parsed.test_vectors {
        println!("Verifying {filename} :: {} ({})", vec.id, vec.objective);

        // Error case 1: P2MR does not accept an internal pubkey.
        if vec.given.internal_pubkey.is_some() {
            assert!(
                vec.expected.error.is_some(),
                "vector {} with internalPubkey must expect an error",
                vec.id
            );
            continue;
        }

        // Error case 2: Null or missing script tree.
        let Some(tree_json) = &vec.given.script_tree else {
            assert!(
                vec.expected.error.is_some(),
                "vector {} with null scriptTree must expect an error",
                vec.id
            );
            assert_eq!(
                P2mrTreeBuilder::with_profile(P2mrProfile::Bip360Plain).build(),
                Err(AgileWalletError::MalformedControlBlock(
                    "depth-0 single-leaf P2MR trees are refused by wallet policy (m >= 1 required)"
                ))
            );
            continue;
        };

        let raw_tree = parse_raw_tree(tree_json).expect("valid binary scriptTree");
        let mut leaves_info = Vec::new();
        collect_raw_leaf_hashes_and_versions(&raw_tree, &mut leaves_info);

        // 1. Leaf hashes must match byte-for-byte.
        let expected_leaf_hashes = vec
            .intermediary
            .leaf_hashes
            .as_ref()
            .expect("expected leafHashes");
        let computed_leaf_hashes: Vec<String> =
            leaves_info.iter().map(|(h, _)| hex::encode(h)).collect();
        assert_eq!(
            &computed_leaf_hashes, expected_leaf_hashes,
            "leafHashes mismatch on {}",
            vec.id
        );

        // 2. Merkle root, ScriptPubKey, and Bech32m address must match byte-for-byte.
        let merkle_root = compute_raw_merkle_root(&raw_tree, 0).expect("compute_raw_merkle_root");
        let expected_root_hex = vec
            .intermediary
            .merkle_root
            .as_ref()
            .expect("expected merkleRoot");
        assert_eq!(&hex::encode(merkle_root), expected_root_hex);

        let spk = encode_p2mr_script_pubkey(&merkle_root);
        let expected_spk_hex = vec
            .expected
            .script_pub_key
            .as_ref()
            .expect("expected scriptPubKey");
        assert_eq!(&hex::encode(spk), expected_spk_hex);
        assert_eq!(decode_p2mr_script_pubkey(&spk).unwrap(), merkle_root);

        if let Some(expected_addr) = &vec.expected.bip350_address {
            let addr = encode_p2mr_address(AgileNetwork::Mainnet, &merkle_root).unwrap();
            assert_eq!(
                &addr, expected_addr,
                "Bech32m address mismatch on {}",
                vec.id
            );
            assert_eq!(
                decode_p2mr_address(&addr, AgileNetwork::Mainnet).unwrap(),
                merkle_root
            );
        }

        let expected_cbs = vec
            .expected
            .script_path_control_blocks
            .as_ref()
            .expect("expected scriptPathControlBlocks");

        // 3. Check tree-builder profile rules & control-block round-trip.
        let is_single_leaf = matches!(raw_tree, RawVectorTree::Leaf { .. });
        let all_0xc0 = leaves_info
            .iter()
            .all(|(_, lv)| *lv == LEAF_VERSION_CLASSICAL);

        if is_single_leaf {
            // Single-leaf (m = 0) has wire control block [leaf_version | 1] ("c1"),
            // and is intentionally refused by BitAgile wallet policy (m >= 1 required).
            assert_eq!(expected_cbs, &vec!["c1".to_string()]);
            let node = to_p2mr_tree_node_0xc0(&raw_tree).unwrap();
            assert!(P2mrTreeBuilder::build_explicit_tree(P2mrProfile::Bip360Plain, node).is_err());
            assert!(CompactControlBlock::from_bytes(&[0xc1]).is_err());
        } else if all_0xc0 {
            // Multi-leaf 0xc0-only tree MUST build cleanly under Bip360Plain and match every control block!
            let node = to_p2mr_tree_node_0xc0(&raw_tree).unwrap();
            let compiled_tree =
                P2mrTreeBuilder::build_explicit_tree(P2mrProfile::Bip360Plain, node.clone())
                    .expect("Bip360Plain must build multi-leaf 0xc0 tree");
            assert_eq!(compiled_tree.profile(), P2mrProfile::Bip360Plain);
            assert_eq!(compiled_tree.merkle_root(), &merkle_root);
            assert_eq!(
                hex::encode(compiled_tree.script_pubkey()),
                *expected_spk_hex
            );

            if let Some(expected_addr) = &vec.expected.bip350_address {
                assert_eq!(
                    &compiled_tree.to_address(AgileNetwork::Mainnet).unwrap(),
                    expected_addr
                );
            }

            let actual_cbs: Vec<String> = compiled_tree
                .leaves()
                .iter()
                .map(|l| hex::encode(l.control_block.to_bytes()))
                .collect();
            assert_eq!(
                &actual_cbs, expected_cbs,
                "control block mismatch on {}",
                vec.id
            );

            for (leaf_entry, cb_hex) in compiled_tree.leaves().iter().zip(expected_cbs) {
                let decoded_cb =
                    CompactControlBlock::from_bytes(&hex::decode(cb_hex).unwrap()).unwrap();
                assert_eq!(decoded_cb, leaf_entry.control_block);
                decoded_cb
                    .verify_inclusion(&leaf_entry.leaf.script, &merkle_root)
                    .unwrap();
            }

            // Under default BitAgile profile, a 0xc0-only tree MUST be rejected for InsufficientOrthogonality.
            assert_eq!(
                P2mrTreeBuilder::build_explicit_tree(P2mrProfile::BitAgile, node),
                Err(AgileWalletError::InsufficientOrthogonality)
            );
        } else {
            // Contains non-0xc0 leaf (e.g., leafVersion = 250 = 0xfa):
            // Bip360Plain MUST reject non-0xc0 leaves, while CompactControlBlock decodes & verifies inclusion!
            assert_eq!(
                to_p2mr_tree_node_0xc0(&raw_tree),
                Err(AgileWalletError::UnsupportedLeafVersion(0xfa))
            );
            for (idx, cb_hex) in expected_cbs.iter().enumerate() {
                let (_, script) = find_leaf_by_id(&raw_tree, idx as u32).expect("find leaf by id");
                let decoded_cb =
                    CompactControlBlock::from_bytes(&hex::decode(cb_hex).unwrap()).unwrap();
                assert_eq!(&hex::encode(decoded_cb.to_bytes()), cb_hex);
                decoded_cb
                    .verify_inclusion(&script, &merkle_root)
                    .expect("CompactControlBlock inclusion check on mixed-version tree");
            }
        }
    }
}

#[test]
fn bip360_construction_and_pqc_construction_vectors() {
    verify_construction_file("p2mr_construction.json");
    verify_construction_file("p2mr_pqc_construction.json");
}

// Minimal SegWit v0+ single-input witness parser for BIP-360 `invalidSpending` raw transactions.
fn extract_first_input_witness_from_raw_tx(raw_tx: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    fn read_varint(buf: &[u8], pos: &mut usize) -> Result<usize, &'static str> {
        let b = *buf.get(*pos).ok_or("eof in varint")?;
        *pos += 1;
        match b {
            0..=0xfc => Ok(usize::from(b)),
            0xfd => {
                let s = buf.get(*pos..*pos + 2).ok_or("eof in u16 varint")?;
                *pos += 2;
                Ok(usize::from(u16::from_le_bytes([s[0], s[1]])))
            }
            0xfe => {
                let s = buf.get(*pos..*pos + 4).ok_or("eof in u32 varint")?;
                *pos += 4;
                Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
            }
            0xff => Err("u64 varint unsupported in test tx"),
        }
    }

    if raw_tx.len() < 10 {
        return Err("tx too short");
    }
    let mut pos = 4; // skip version (4 bytes)
    let is_segwit = raw_tx.get(pos..pos + 2) == Some(&[0x00, 0x01]);
    if is_segwit {
        pos += 2;
    }

    let vin_cnt = read_varint(raw_tx, &mut pos)?;
    for _ in 0..vin_cnt {
        pos = pos.checked_add(36).ok_or("overflow")?; // prev_txid (32) + prev_vout (4)
        let scriptsig_len = read_varint(raw_tx, &mut pos)?;
        pos = pos.checked_add(scriptsig_len + 4).ok_or("overflow")?; // scriptSig + sequence (4)
    }

    let vout_cnt = read_varint(raw_tx, &mut pos)?;
    for _ in 0..vout_cnt {
        pos = pos.checked_add(8).ok_or("overflow")?; // amount (8)
        let spk_len = read_varint(raw_tx, &mut pos)?;
        pos = pos.checked_add(spk_len).ok_or("overflow")?;
    }

    if !is_segwit {
        return Ok(Vec::new());
    }

    let wit_items = read_varint(raw_tx, &mut pos)?;
    let mut stack = Vec::with_capacity(wit_items);
    for _ in 0..wit_items {
        let item_len = read_varint(raw_tx, &mut pos)?;
        let slice = raw_tx
            .get(pos..pos + item_len)
            .ok_or("eof in witness item")?;
        pos += item_len;
        stack.push(slice.to_vec());
    }
    Ok(stack)
}

fn is_defined_taproot_sighash_type(hash_type: u8) -> bool {
    matches!(hash_type, 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83)
}

/// Parses valid RFC 8259 JSON iteratively into `serde_json::Value` with an explicit
/// stack ceiling of 512 levels so BIP-360's depth-128 `scriptTree` (135 total JSON
/// nesting levels inside `p2mr_spending.json`) parses without hitting `serde_json`'s
/// hardcoded 128-level recursion limit.
fn parse_json_bounded_depth(src: &str, max_depth: usize) -> Value {
    enum Frame {
        Array(Vec<Value>),
        Object {
            map: serde_json::Map<String, Value>,
            pending_key: Option<String>,
        },
    }

    fn skip_ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\n' | b'\r' | b'\t') {
            *i += 1;
        }
    }

    fn parse_str_token(src: &str, i: &mut usize) -> String {
        let b = src.as_bytes();
        assert_eq!(b[*i], b'"');
        let start = *i;
        *i += 1;
        while *i < b.len() {
            match b[*i] {
                b'\\' => *i += 2,
                b'"' => {
                    *i += 1;
                    return serde_json::from_str(&src[start..*i]).expect("valid JSON string");
                }
                _ => *i += 1,
            }
        }
        panic!("unterminated JSON string");
    }

    fn push_value(stack: &mut [Frame], val: Value) {
        match stack.last_mut().expect("non-empty JSON frame stack") {
            Frame::Array(arr) => arr.push(val),
            Frame::Object { map, pending_key } => {
                let key = pending_key.take().expect("object key before value");
                map.insert(key, val);
            }
        }
    }

    let b = src.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Value> = None;

    loop {
        skip_ws(b, &mut i);
        if i >= b.len() {
            break;
        }
        match b[i] {
            b',' | b':' => {
                i += 1;
            }
            b'[' => {
                i += 1;
                assert!(stack.len() < max_depth, "JSON depth exceeded {max_depth}");
                stack.push(Frame::Array(Vec::new()));
            }
            b'{' => {
                i += 1;
                assert!(stack.len() < max_depth, "JSON depth exceeded {max_depth}");
                stack.push(Frame::Object {
                    map: serde_json::Map::new(),
                    pending_key: None,
                });
            }
            b']' => {
                i += 1;
                let Some(Frame::Array(arr)) = stack.pop() else {
                    panic!("mismatched ']'");
                };
                let val = Value::Array(arr);
                if stack.is_empty() {
                    root = Some(val);
                } else {
                    push_value(&mut stack, val);
                }
            }
            b'}' => {
                i += 1;
                let Some(Frame::Object { map, pending_key }) = stack.pop() else {
                    panic!("mismatched '}}'");
                };
                assert!(pending_key.is_none());
                let val = Value::Object(map);
                if stack.is_empty() {
                    root = Some(val);
                } else {
                    push_value(&mut stack, val);
                }
            }
            b'"' => {
                let s = parse_str_token(src, &mut i);
                if let Some(Frame::Object {
                    pending_key: pk @ None,
                    ..
                }) = stack.last_mut()
                {
                    *pk = Some(s);
                } else if stack.is_empty() {
                    root = Some(Value::String(s));
                } else {
                    push_value(&mut stack, Value::String(s));
                }
            }
            _ => {
                let start = i;
                while i < b.len()
                    && !matches!(b[i], b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}')
                {
                    i += 1;
                }
                let scalar: Value =
                    serde_json::from_str(&src[start..i]).expect("valid JSON scalar");
                if stack.is_empty() {
                    root = Some(scalar);
                } else {
                    push_value(&mut stack, scalar);
                }
            }
        }
    }

    assert!(stack.is_empty(), "unclosed JSON container");
    root.expect("non-empty JSON document")
}

#[test]
fn bip360_spending_valid_and_invalid_vectors() {
    let path = bip360_vector_dir().join("p2mr_spending.json");
    let raw = fs::read_to_string(&path).expect("read p2mr_spending.json");
    let root_json = parse_json_bounded_depth(&raw, 512);
    assert_eq!(root_json["version"], 1);

    // 1. Valid scriptPathSpending vectors (including m = 128 maximum depth!).
    let groups = root_json["scriptPathSpending"].as_array().unwrap();
    for (g_idx, group) in groups.iter().enumerate() {
        let utxos = group["given"]["utxosSpent"].as_array().unwrap();
        let inputs = group["inputSpending"].as_array().unwrap();

        for input in inputs {
            let txin_idx = input["given"]["txinIndex"].as_u64().unwrap() as usize;
            let leaf_id = input["given"]["leafId"].as_u64().unwrap() as u32;
            let raw_tree = parse_raw_tree(&input["given"]["scriptTree"]).unwrap();
            let (leaf_ver, leaf_script) = find_leaf_by_id(&raw_tree, leaf_id).unwrap();

            let expected_leaf_hash = input["intermediary"]["leafHash"].as_str().unwrap();
            let expected_root_hex = input["intermediary"]["merkleRoot"].as_str().unwrap();
            let expected_cb_hex = input["intermediary"]["controlBlock"].as_str().unwrap();
            let utxo_spk_hex = utxos[txin_idx]["scriptPubKey"].as_str().unwrap();

            println!(
                "Verifying p2mr_spending group {g_idx} txin {txin_idx} ({})",
                input["comment"].as_str().unwrap_or("")
            );

            assert_eq!(
                hex::encode(tapleaf_hash(leaf_ver, &leaf_script)),
                expected_leaf_hash
            );
            let computed_root = compute_raw_merkle_root(&raw_tree, 0).unwrap();
            assert_eq!(hex::encode(computed_root), expected_root_hex);
            assert_eq!(
                decode_p2mr_script_pubkey(&hex::decode(utxo_spk_hex).unwrap()).unwrap(),
                computed_root
            );

            let cb_bytes = hex::decode(expected_cb_hex).unwrap();
            let witness_hexes = input["expected"]["witness"].as_array().unwrap();
            let witness_bytes: Vec<Vec<u8>> = witness_hexes
                .iter()
                .map(|w| hex::decode(w.as_str().unwrap()).unwrap())
                .collect();

            if cb_bytes.len() == 1 {
                // Depth-0 spend vector (txinIndex 3): control block is 1 byte (0xc1), rejected by BitAgile m >= 1 policy,
                // while its BIP-340 Schnorr signature verifies over sigHash!
                assert_eq!(cb_bytes, vec![0xc1]);
                assert!(CompactControlBlock::from_bytes(&cb_bytes).is_err());
                let sighash: [u8; 32] =
                    hex::decode(input["intermediary"]["sigHash"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                SchnorrSecp256k1Suite
                    .verify(&leaf_script[1..33], &sighash, &witness_bytes[0])
                    .unwrap();
            } else {
                // m in 1..=128 (including depth-128 4,097-byte control block!).
                let cb = CompactControlBlock::from_bytes(&cb_bytes).unwrap();
                assert_eq!(hex::encode(cb.to_bytes()), expected_cb_hex);
                cb.verify_inclusion(&leaf_script, &computed_root).unwrap();

                // If all leaves are 0xc0, build through P2mrTreeBuilder under Bip360Plain as well!
                let mut leaves_info = Vec::new();
                collect_raw_leaf_hashes_and_versions(&raw_tree, &mut leaves_info);
                if leaves_info
                    .iter()
                    .all(|(_, lv)| *lv == LEAF_VERSION_CLASSICAL)
                {
                    let node = to_p2mr_tree_node_0xc0(&raw_tree).unwrap();
                    let built =
                        P2mrTreeBuilder::build_explicit_tree(P2mrProfile::Bip360Plain, node)
                            .unwrap();
                    assert_eq!(built.merkle_root(), &computed_root);
                    assert_eq!(
                        hex::encode(built.leaves()[leaf_id as usize].control_block.to_bytes()),
                        expected_cb_hex
                    );
                }

                // Verify Schnorr signature when present.
                if let Some(sighash_hex) = input["intermediary"]["sigHash"].as_str() {
                    let sighash: [u8; 32] = hex::decode(sighash_hex).unwrap().try_into().unwrap();
                    let hash_type = input["given"]["hashType"].as_u64().unwrap() as u8;
                    let has_annex = !input["given"]["annex"].is_null();

                    if hash_type == 0 && !has_annex {
                        let refs: Vec<&[u8]> = witness_bytes.iter().map(Vec::as_slice).collect();
                        let vcu = verify_p2mr_spend(&computed_root, &sighash, &refs).unwrap();
                        assert_eq!(vcu, 10);
                    } else {
                        let sig_elem = &witness_bytes[0];
                        let raw_sig = if hash_type == 0 {
                            assert_eq!(sig_elem.len(), 64);
                            &sig_elem[..]
                        } else {
                            assert_eq!(sig_elem.len(), 65);
                            assert_eq!(sig_elem[64], hash_type);
                            assert!(is_defined_taproot_sighash_type(hash_type));
                            &sig_elem[..64]
                        };
                        SchnorrSecp256k1Suite
                            .verify(&leaf_script[1..33], &sighash, raw_sig)
                            .unwrap();
                    }
                }
            }
        }
    }

    // 2. All 11 invalidSpending vectors MUST be rejected!
    // Group 0 txin 0 sighash (used by single-input invalid variants derived from txin 0):
    let txin0_sighash: [u8; 32] =
        hex::decode("c0053501db46924ba243b2c74695972f44973cc9b203661280340657e07cf5bf")
            .unwrap()
            .try_into()
            .unwrap();

    let invalids = root_json["invalidSpending"].as_array().unwrap();
    assert_eq!(invalids.len(), 11);

    for inv in invalids {
        let id = inv["id"].as_str().unwrap();
        println!(
            "Verifying invalidSpending :: {id} (expected error: {})",
            inv["expected"]["error"].as_str().unwrap()
        );
        let raw_tx = hex::decode(inv["given"]["rawTx"].as_str().unwrap()).unwrap();
        let spk = hex::decode(inv["given"]["utxoSpent"]["scriptPubKey"].as_str().unwrap()).unwrap();
        let expected_root = decode_p2mr_script_pubkey(&spk).unwrap();
        let stack = extract_first_input_witness_from_raw_tx(&raw_tx).unwrap();
        let refs: Vec<&[u8]> = stack.iter().map(Vec::as_slice).collect();

        // Direct verify_p2mr_spend must reject every single invalid vector!
        let res = verify_p2mr_spend(&expected_root, &txin0_sighash, &refs);
        assert!(
            res.is_err(),
            "invalid vector {id} MUST be rejected, got {res:?}"
        );
    }
}

#[test]
fn p2mr_profile_acceptance_rules() {
    let pk_a = [0x02u8; 32];
    let pk_b = [0x03u8; 32];
    // Derive valid x-only pubkeys via SchnorrSecp256k1Suite.
    let kp_a = SchnorrSecp256k1Suite
        .derive_keypair_from_entropy(&pk_a)
        .unwrap();
    let kp_b = SchnorrSecp256k1Suite
        .derive_keypair_from_entropy(&pk_b)
        .unwrap();
    let kp_lattice = MlDsa44Suite.derive_keypair_from_entropy(&pk_a).unwrap();
    let kp_hash = SlhDsaSha2_128sSuite
        .derive_keypair_from_entropy(&pk_a)
        .unwrap();

    let leaf_c0_a = AgileLeaf::new_classical_schnorr(&kp_a.public_key).unwrap();
    let leaf_c0_b = AgileLeaf::new_classical_schnorr(&kp_b.public_key).unwrap();
    let leaf_c2 = AgileLeaf::from_suite_public_key(&MlDsa44Suite, &kp_lattice.public_key).unwrap();
    let leaf_c4 =
        AgileLeaf::from_suite_public_key(&SlhDsaSha2_128sSuite, &kp_hash.public_key).unwrap();

    // 1. Default profile is BitAgile.
    assert_eq!(P2mrProfile::default(), P2mrProfile::BitAgile);
    assert_eq!(P2mrTreeBuilder::new().profile(), P2mrProfile::BitAgile);

    // 2. Bip360Plain tree with 0xc0-only leaves builds cleanly!
    let plain_tree = P2mrTreeBuilder::with_profile(P2mrProfile::Bip360Plain)
        .add_leaf(leaf_c0_a.clone())
        .unwrap()
        .add_leaf(leaf_c0_b.clone())
        .unwrap()
        .build()
        .expect("Bip360Plain must build 0xc0-only multi-leaf tree");
    assert_eq!(plain_tree.profile(), P2mrProfile::Bip360Plain);
    assert_eq!(plain_tree.leaves().len(), 2);
    assert!(plain_tree
        .to_address(AgileNetwork::Signet)
        .unwrap()
        .starts_with("tb1z"));

    // 3. Bip360Plain tree with a 0xc2 (or 0xc4) leaf is rejected with UnsupportedLeafVersion!
    assert_eq!(
        P2mrTreeBuilder::with_profile(P2mrProfile::Bip360Plain)
            .add_leaf(leaf_c0_a.clone())
            .unwrap()
            .add_leaf(leaf_c2)
            .unwrap_err(),
        AgileWalletError::UnsupportedLeafVersion(LEAF_VERSION_LATTICE)
    );
    assert_eq!(
        P2mrTreeBuilder::with_profile(P2mrProfile::Bip360Plain)
            .add_leaf(leaf_c0_a.clone())
            .unwrap()
            .add_leaf(leaf_c4)
            .unwrap_err(),
        AgileWalletError::UnsupportedLeafVersion(LEAF_VERSION_HASH)
    );

    // 4. Bip360Plain still enforces m >= 1 (single-leaf depth-0 tree is rejected!).
    assert!(P2mrTreeBuilder::with_profile(P2mrProfile::Bip360Plain)
        .add_leaf(leaf_c0_a.clone())
        .unwrap()
        .build()
        .is_err());

    // 5. BitAgile tree with 0xc0-only leaves is rejected with InsufficientOrthogonality!
    assert_eq!(
        P2mrTreeBuilder::with_profile(P2mrProfile::BitAgile)
            .add_leaf(leaf_c0_a)
            .unwrap()
            .add_leaf(leaf_c0_b)
            .unwrap()
            .build(),
        Err(AgileWalletError::InsufficientOrthogonality)
    );

    // 6. Safety: unknown/reserved leaf versions under BitAgile are still rejected.
    assert_eq!(
        AgileLeaf::from_pk_commitment(
            0xc6,
            0x01,
            HardnessAssumption::SymmetricHashOnly,
            &[0x33; 32],
            100,
        ),
        Err(AgileWalletError::UnsupportedLeafVersion(0xc6))
    );
}
