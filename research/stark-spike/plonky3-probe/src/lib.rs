use clap::ValueEnum;
use p3_challenger::{DuplexChallenger, HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF, VECTOR_LEN as KECCAK_VECTOR_LEN};
use p3_keccak_air::KeccakAir;
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_sha256::{Sha256, Sha256Compress};
use p3_symmetric::{
    CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher, TruncatedPermutation,
};
use p3_uni_stark::{
    verify, AirLayout, ConjecturedSecurity, OpeningShape, Proof, StarkConfig, StarkSecurityParams,
};
use rand::rngs::SmallRng;
use rand::SeedableRng;
use serde::{Deserialize, Serialize};

pub const PLONKY3_REV: &str = "0d803737b681774186cd283b1fd2d8e493655c82";
pub const PLONKY3_VERSION: &str = "0.8.0@0d803737";

pub type Val = KoalaBear;
pub type Challenge = BinomialExtensionField<KoalaBear, 4>;
pub type Dft = Radix2DitParallel<KoalaBear>;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
pub enum HashKind {
    Sha256,
    Keccak256,
    Poseidon2,
}

impl HashKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Keccak256 => "keccak256",
            Self::Poseidon2 => "poseidon2",
        }
    }

    pub fn collision_bits(&self) -> usize {
        // 256-bit digest -> 128-bit classical collision security
        128
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
pub enum FriPreset {
    /// Plonky3 `examples` standard preset: log_blowup=1, max_log_arity=3, 100-bit LDT target
    Default,
    /// Tuned for >=100-bit whole-STARK conjectured security (log_blowup=2, batch_pow=16, query_pow=16)
    Sec100,
}

impl FriPreset {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Sec100 => "sec100",
        }
    }
}

// --- 1. SHA-256 Merkle/FRI STARK Config ---
pub type Sha256MerkleMmcs =
    MerkleTreeMmcs<Val, u8, SerializingHasher<Sha256>, Sha256Compress, 2, 32>;
pub type Sha256StarkConfig = StarkConfig<
    TwoAdicFriPcs<Val, Dft, Sha256MerkleMmcs, ExtensionMmcs<Val, Challenge, Sha256MerkleMmcs>>,
    Challenge,
    SerializingChallenger32<Val, HashChallenger<u8, Sha256, 32>>,
>;

// --- 2. Keccak-256 Merkle/FRI STARK Config ---
pub type KeccakCompression =
    CompressionFunctionFromHasher<PaddingFreeSponge<KeccakF, 25, 17, 4>, 2, 4>;
pub type KeccakMerkleMmcs = MerkleTreeMmcs<
    [Val; KECCAK_VECTOR_LEN],
    [u64; KECCAK_VECTOR_LEN],
    SerializingHasher<PaddingFreeSponge<KeccakF, 25, 17, 4>>,
    KeccakCompression,
    2,
    4,
>;
pub type KeccakStarkConfig = StarkConfig<
    TwoAdicFriPcs<Val, Dft, KeccakMerkleMmcs, ExtensionMmcs<Val, Challenge, KeccakMerkleMmcs>>,
    Challenge,
    SerializingChallenger32<Val, HashChallenger<u8, Keccak256Hash, 32>>,
>;

// --- 3. Poseidon2 (KoalaBear width 16/24) Merkle/FRI STARK Config ---
pub type Perm16 = Poseidon2KoalaBear<16>;
pub type Perm24 = Poseidon2KoalaBear<24>;
pub type Poseidon2Sponge = PaddingFreeSponge<Perm24, 24, 16, 8>;
pub type Poseidon2Compression = TruncatedPermutation<Perm16, 2, 8, 16>;
pub type Poseidon2MerkleMmcs = MerkleTreeMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    Poseidon2Sponge,
    Poseidon2Compression,
    2,
    8,
>;
pub type Poseidon2StarkConfig = StarkConfig<
    TwoAdicFriPcs<
        Val,
        Dft,
        Poseidon2MerkleMmcs,
        ExtensionMmcs<Val, Challenge, Poseidon2MerkleMmcs>,
    >,
    Challenge,
    DuplexChallenger<Val, Perm24, 24, 16>,
>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FriSummary {
    pub log_blowup: usize,
    pub max_log_arity: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub batch_pow_bits: usize,
    pub ldt_security_bits: usize,
    pub stark_conjectured_bits: usize,
    pub stark_proven_bits: usize,
}

impl FriSummary {
    pub fn format_compact(&self) -> String {
        format!(
            "blowup=2^{};arity=2^{};q={};qpow={};bpow={}",
            self.log_blowup,
            self.max_log_arity,
            self.num_queries,
            self.query_pow_bits,
            self.batch_pow_bits
        )
    }
}

pub fn build_fri_params<M: Clone>(
    mmcs: M,
    preset: FriPreset,
    log_rows: usize,
    collision_bits: usize,
) -> (FriParameters<M>, FriSummary) {
    let air = KeccakAir {};
    let mut params = match preset {
        FriPreset::Default => {
            let mut p = FriParameters::new_benchmark_high_arity(mmcs);
            p.num_queries = (100usize.saturating_sub(p.query_proof_of_work_bits))
                .div_ceil(p.log_blowup);
            while ConjecturedSecurity::compute_ldt_only(
                p.log_blowup,
                p.num_queries,
                p.query_proof_of_work_bits,
                collision_bits,
                Challenge::bits(),
            )
            .security_bits
                < 100
            {
                p.num_queries += 1;
            }
            p
        }
        FriPreset::Sec100 => {
            let mut p = FriParameters {
                log_blowup: 2,
                log_final_poly_len: 0,
                max_log_arity: 3,
                num_queries: 42,
                batch_proof_of_work_bits: 16,
                commit_proof_of_work_bits: 0,
                query_proof_of_work_bits: 16,
                mmcs,
            };
            loop {
                let sec_params = StarkSecurityParams::from_air::<Val, Challenge, _>(
                    p.security_regime(),
                    &air,
                    AirLayout::from_air::<Val>(&air),
                    TwoAdicMultiplicativeCoset::new(Val::ONE, log_rows).unwrap(),
                    Challenge::bits(),
                    collision_bits,
                    2,
                    OpeningShape::new(),
                    p.grinding_sites(),
                );
                let conj =
                    ConjecturedSecurity::compute_from_params(&sec_params, log_rows).security_bits;
                let ldt = ConjecturedSecurity::compute_ldt_only(
                    p.log_blowup,
                    p.num_queries,
                    p.query_proof_of_work_bits,
                    collision_bits,
                    Challenge::bits(),
                )
                .security_bits;
                if conj >= 100 && ldt >= 100 {
                    break;
                }
                p.num_queries += 1;
                if p.num_queries > 200 {
                    break;
                }
            }
            p
        }
    };

    // Recompute summary metrics accurately
    let sec_params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        params.security_regime(),
        &air,
        AirLayout::from_air::<Val>(&air),
        TwoAdicMultiplicativeCoset::new(Val::ONE, log_rows).unwrap(),
        Challenge::bits(),
        collision_bits,
        2,
        OpeningShape::new(),
        params.grinding_sites(),
    );
    let stark_conjectured_bits =
        ConjecturedSecurity::compute_from_params(&sec_params, log_rows).security_bits;
    let ldt_security_bits = ConjecturedSecurity::compute_ldt_only(
        params.log_blowup,
        params.num_queries,
        params.query_proof_of_work_bits,
        collision_bits,
        Challenge::bits(),
    )
    .security_bits;
    let stark_proven_bits =
        p3_uni_stark::ProvenSecurity::compute_from_proof(log_rows, &sec_params).security_bits();

    let summary = FriSummary {
        log_blowup: params.log_blowup,
        max_log_arity: params.max_log_arity,
        num_queries: params.num_queries,
        query_pow_bits: params.query_proof_of_work_bits,
        batch_pow_bits: params.batch_proof_of_work_bits,
        ldt_security_bits,
        stark_conjectured_bits,
        stark_proven_bits,
    };
    let _ = &mut params;
    (params, summary)
}

pub fn make_sha256_config(preset: FriPreset, log_rows: usize) -> (Sha256StarkConfig, FriSummary) {
    let val_mmcs = Sha256MerkleMmcs::new(SerializingHasher::new(Sha256), Sha256Compress, 3);
    let challenge_mmcs = ExtensionMmcs::<Val, Challenge, _>::new(val_mmcs.clone());
    let (fri_params, summary) =
        build_fri_params(challenge_mmcs, preset, log_rows, HashKind::Sha256.collision_bits());
    let pcs = TwoAdicFriPcs::new(Dft::default(), val_mmcs, fri_params);
    let challenger = SerializingChallenger32::from_hasher(vec![], Sha256);
    (Sha256StarkConfig::new(pcs, challenger), summary)
}

pub fn make_keccak_config(preset: FriPreset, log_rows: usize) -> (KeccakStarkConfig, FriSummary) {
    let u64_hash = PaddingFreeSponge::<KeccakF, 25, 17, 4>::new(KeccakF {});
    let field_hash = SerializingHasher::new(u64_hash);
    let compress = KeccakCompression::new(u64_hash);
    let val_mmcs = KeccakMerkleMmcs::new(field_hash, compress, 3);
    let challenge_mmcs = ExtensionMmcs::<Val, Challenge, _>::new(val_mmcs.clone());
    let (fri_params, summary) = build_fri_params(
        challenge_mmcs,
        preset,
        log_rows,
        HashKind::Keccak256.collision_bits(),
    );
    let pcs = TwoAdicFriPcs::new(Dft::default(), val_mmcs, fri_params);
    let challenger = SerializingChallenger32::from_hasher(vec![], Keccak256Hash {});
    (KeccakStarkConfig::new(pcs, challenger), summary)
}

pub fn make_poseidon2_config(
    preset: FriPreset,
    log_rows: usize,
) -> (Poseidon2StarkConfig, FriSummary) {
    let mut rng = SmallRng::seed_from_u64(1);
    let perm16 = Poseidon2KoalaBear::<16>::new_from_rng_128(&mut rng);
    let perm24 = Poseidon2KoalaBear::<24>::new_from_rng_128(&mut rng);
    let hash = Poseidon2Sponge::new(perm24.clone());
    let compress = Poseidon2Compression::new(perm16);
    let val_mmcs = Poseidon2MerkleMmcs::new(hash, compress, 3);
    let challenge_mmcs = ExtensionMmcs::<Val, Challenge, _>::new(val_mmcs.clone());
    let (fri_params, summary) = build_fri_params(
        challenge_mmcs,
        preset,
        log_rows,
        HashKind::Poseidon2.collision_bits(),
    );
    let pcs = TwoAdicFriPcs::new(Dft::default(), val_mmcs, fri_params);
    let challenger = DuplexChallenger::new(perm24);
    (Poseidon2StarkConfig::new(pcs, challenger), summary)
}

pub fn verify_by_kind(
    hash: HashKind,
    preset: FriPreset,
    log_rows: usize,
    proof_bytes: &[u8],
) -> Result<(), String> {
    match hash {
        HashKind::Sha256 => {
            let (cfg, _) = make_sha256_config(preset, log_rows);
            let proof: Proof<Sha256StarkConfig> =
                postcard::from_bytes(proof_bytes).map_err(|e| format!("deserialize: {e}"))?;
            verify(&cfg, &KeccakAir {}, &proof, &[]).map_err(|e| format!("verify: {e:?}"))
        }
        HashKind::Keccak256 => {
            let (cfg, _) = make_keccak_config(preset, log_rows);
            let proof: Proof<KeccakStarkConfig> =
                postcard::from_bytes(proof_bytes).map_err(|e| format!("deserialize: {e}"))?;
            verify(&cfg, &KeccakAir {}, &proof, &[]).map_err(|e| format!("verify: {e:?}"))
        }
        HashKind::Poseidon2 => {
            let (cfg, _) = make_poseidon2_config(preset, log_rows);
            let proof: Proof<Poseidon2StarkConfig> =
                postcard::from_bytes(proof_bytes).map_err(|e| format!("deserialize: {e}"))?;
            verify(&cfg, &KeccakAir {}, &proof, &[]).map_err(|e| format!("verify: {e:?}"))
        }
    }
}
