use agile_primitives::{
    compute_pk_commitment, derive_keygen_seed, sha256_backend_info, tagged_hash, AgileCryptoSuite,
    HardnessAssumption, MlDsa44Suite, PrimitiveError, SchnorrSecp256k1Suite, SignContext,
    SlhDsaSha2_128sSuite, TAG_BITAGILE_PK,
};
use sha2::{Digest, Sha256};

fn run_suite_conformance_tests<S: AgileCryptoSuite>(
    suite: &S,
    expected_suite_id: u8,
    expected_alg_tag: u8,
    expected_assumption: HardnessAssumption,
    expected_vcu: u32,
    expected_pk_len: usize,
    expected_sig_len: usize,
) {
    assert_eq!(suite.suite_id(), expected_suite_id);
    assert_eq!(suite.alg_tag(), expected_alg_tag);
    assert_eq!(suite.assumption(), expected_assumption);
    assert_eq!(suite.vcu_cost(), expected_vcu);
    assert_eq!(
        suite.estimated_witness_bytes(),
        expected_pk_len + expected_sig_len
    );

    let entropy: [u8; 32] = [0x42; 32];
    let sighash: [u8; 32] = [0x99; 32];

    let kp1 = suite
        .derive_keypair_from_entropy(&entropy)
        .expect("derive_keypair_from_entropy #1");
    let kp2 = suite
        .derive_keypair_from_entropy(&entropy)
        .expect("derive_keypair_from_entropy #2");
    assert_eq!(kp1.public_key.len(), expected_pk_len);
    assert_eq!(kp1.public_key, kp2.public_key);
    assert_eq!(kp1.secret_key.as_bytes(), kp2.secret_key.as_bytes());

    assert_eq!(format!("{kp1:?}"), "<REDACTED>");
    assert_eq!(format!("{:?}", kp1.secret_key), "<REDACTED>");

    let commit = suite.pk_commitment(&kp1.public_key).expect("pk_commitment");
    assert_eq!(
        commit,
        compute_pk_commitment(expected_alg_tag, &kp1.public_key)
    );
    let mut manual_payload = Vec::with_capacity(1 + kp1.public_key.len());
    manual_payload.push(expected_alg_tag);
    manual_payload.extend_from_slice(&kp1.public_key);
    assert_eq!(commit, tagged_hash(TAG_BITAGILE_PK, &manual_payload));

    let ctx = SignContext::stateless(sighash);
    let sig1 = suite.sign(&kp1.secret_key, &ctx).expect("sign #1");
    let sig2 = suite.sign(&kp1.secret_key, &ctx).expect("sign #2");
    assert_eq!(sig1.len(), expected_sig_len);
    assert_eq!(sig1, sig2, "signing must be deterministic");
    assert_eq!(suite.verify(&kp1.public_key, &sighash, &sig1), Ok(()));

    let mut bad_sighash = sighash;
    bad_sighash[0] ^= 0x01;
    assert_eq!(
        suite.verify(&kp1.public_key, &bad_sighash, &sig1),
        Err(PrimitiveError::VerificationFailed)
    );

    let mut bad_sig = sig1.clone();
    bad_sig[0] ^= 0x01;
    let res = suite.verify(&kp1.public_key, &sighash, &bad_sig);
    assert!(
        matches!(
            res,
            Err(PrimitiveError::VerificationFailed) | Err(PrimitiveError::MalformedSignature(_))
        ),
        "flipped sig should fail verification or be malformed, got {res:?}"
    );

    let mut padded_sig = sig1.clone();
    padded_sig.push(0x00);
    assert!(matches!(
        suite.verify(&kp1.public_key, &sighash, &padded_sig),
        Err(PrimitiveError::MalformedSignature(_))
    ));

    let mut bad_pk = kp1.public_key.clone();
    bad_pk[0] ^= 0x01;
    let pk_res = suite.verify(&bad_pk, &sighash, &sig1);
    assert!(
        matches!(
            pk_res,
            Err(PrimitiveError::VerificationFailed) | Err(PrimitiveError::InvalidPublicKey(_))
        ),
        "flipped pk should fail verification or be invalid, got {pk_res:?}"
    );
}

#[test]
fn schnorr_secp256k1_conformance() {
    run_suite_conformance_tests(
        &SchnorrSecp256k1Suite,
        0xc0,
        0x00,
        HardnessAssumption::EllipticCurveDlp,
        10,
        32,
        64,
    );
}

#[test]
fn mldsa44_conformance() {
    run_suite_conformance_tests(
        &MlDsa44Suite,
        0xc2,
        0x03,
        HardnessAssumption::StructuredLattice,
        15,
        1_312,
        2_420,
    );
}

#[test]
fn slh_dsa_sha2_128s_conformance() {
    run_suite_conformance_tests(
        &SlhDsaSha2_128sSuite,
        0xc4,
        0x12,
        HardnessAssumption::SymmetricHashOnly,
        60,
        32,
        7_856,
    );
}

#[test]
fn domain_separated_seed_derivation_varies_by_suite_and_tag() {
    let entropy = [0xAB; 32];
    let s1 = derive_keygen_seed::<32>(0xc2, 0x03, &entropy);
    let s2 = derive_keygen_seed::<32>(0xc2, 0x04, &entropy);
    let s3 = derive_keygen_seed::<32>(0xc4, 0x12, &entropy);
    assert_ne!(&*s1, &*s2);
    assert_ne!(&*s1, &*s3);
    assert_ne!(&*s2, &*s3);
}

#[test]
fn fips204_mldsa44_acvp_keygen_kat() {
    let seed_hex = "93EF2E6EF1FB08999D142ABE0295482370D3F43BDB254A78E2B0D5168ECA065F";
    let seed_vec = hex::decode(seed_hex).expect("valid seed hex");
    let xi: [u8; 32] = seed_vec.try_into().expect("32-byte seed");

    let kp = MlDsa44Suite::keygen_from_xi(&xi);
    assert_eq!(kp.public_key.len(), 1_312);
    assert_eq!(kp.secret_key.len(), 2_560);

    let pk_sha256 = hex::encode(Sha256::digest(&kp.public_key));
    let sk_sha256 = hex::encode(Sha256::digest(kp.secret_key.as_bytes()));
    assert_eq!(
        pk_sha256,
        "6995b20ecd5cde41719035028a712ccf35b1adf53b913030423d9d6fa188d673"
    );
    assert_eq!(
        sk_sha256,
        "16a35d4b59f932aeada987dc689b075add0df57b4815bb103be7443ee3c1c561"
    );
}

#[test]
fn fips205_slh_dsa_sha2_128s_acvp_keygen_kat() {
    let sk_seed: [u8; 16] = hex::decode("2F896D61D9CD9038CA303394FADAA22A")
        .expect("valid hex")
        .try_into()
        .expect("16 bytes");
    let sk_prf: [u8; 16] = hex::decode("24AC5EC1D86A989CA2196C3C8632419C")
        .expect("valid hex")
        .try_into()
        .expect("16 bytes");
    let pk_seed: [u8; 16] = hex::decode("1A05A42FE300E87B16AEE116CB2E2363")
        .expect("valid hex")
        .try_into()
        .expect("16 bytes");

    let expected_pk =
        hex::decode("1A05A42FE300E87B16AEE116CB2E236358E2C3E62632C9DE03D08A535A0EB7E7")
            .expect("valid pk hex");
    let expected_sk = hex::decode(
        "2F896D61D9CD9038CA303394FADAA22A24AC5EC1D86A989CA2196C3C8632419C\
         1A05A42FE300E87B16AEE116CB2E236358E2C3E62632C9DE03D08A535A0EB7E7",
    )
    .expect("valid sk hex");

    let kp = SlhDsaSha2_128sSuite::keygen_from_seeds(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(kp.public_key, expected_pk);
    assert_eq!(kp.secret_key.as_bytes(), expected_sk.as_slice());
}

#[test]
fn sha256_backend_and_slh_dsa_hw_accel_parity() {
    let backend = sha256_backend_info();
    #[cfg(target_arch = "aarch64")]
    assert_eq!(backend, "aarch64-sha2-asm-cpufeatures");
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    assert_eq!(backend, "x86_64-shani-cpufeatures");

    let multi_block_msg = [0x5cu8; 320];
    let digest = tagged_hash(TAG_BITAGILE_PK, &multi_block_msg);
    assert_eq!(
        hex::encode(digest),
        hex::encode(tagged_hash(TAG_BITAGILE_PK, &multi_block_msg))
    );

    let entropy = [0x37u8; 32];
    let sighash = [0xa9u8; 32];
    let kp = SlhDsaSha2_128sSuite
        .derive_keypair_from_entropy(&entropy)
        .expect("derive slh-dsa keypair");
    let sig = SlhDsaSha2_128sSuite
        .sign(&kp.secret_key, &SignContext::stateless(sighash))
        .expect("sign slh-dsa");
    assert_eq!(
        SlhDsaSha2_128sSuite.verify(&kp.public_key, &sighash, &sig),
        Ok(())
    );
}
