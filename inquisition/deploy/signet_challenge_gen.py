#!/usr/bin/env python3
"""BitAgile Signet 1-of-2 challenge script and BIP-325 pchMessageStart generator.

Bitcoin Core's CSignetParams (src/kernel/chainparams.cpp) derives the 4-byte P2P
network magic `pchMessageStart` from `-signetchallenge` via:
    SHA256(SHA256(CompactSize(len(challenge)) || challenge))[0:4]

Using a dedicated BitAgile 1-of-2 OP_CHECKMULTISIG challenge script automatically
isolates P2P peer handshakes from both default BIP-325 Signet (0a03cf40) and
upstream Bitcoin Inquisition Signet without modifying P2P framing code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Tuple

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

# Official BIP-325 default Signet challenge and expected P2P magic (for self-test).
BIP325_DEFAULT_CHALLENGE_HEX = (
    "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430"
    "210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"
)
BIP325_DEFAULT_MAGIC_HEX = "0a03cf40"

# Well-known curve points (1*G and 2*G) used ONLY for offline local-container rehearsals.
# Live public BitAgile Signet operators MUST pass fresh offline signer public keys via
# --pubkey1 and --pubkey2.
LOCAL_REHEARSAL_PUBKEY_1_HEX = (
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)
LOCAL_REHEARSAL_PUBKEY_2_HEX = (
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
)


def encode_compact_size(n: int) -> bytes:
    """Encode non-negative integer n using Bitcoin CompactSize varint format."""
    if n < 0:
        raise ValueError("CompactSize length cannot be negative")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def sha256d(payload: bytes) -> bytes:
    """Compute double-SHA-256."""
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()


def validate_compressed_secp256k1_pubkey(pubkey_hex: str) -> bytes:
    """Validate a 33-byte SEC1 compressed secp256k1 public key on y^2 = x^3 + 7 (mod p)."""
    cleaned = pubkey_hex.strip().lower()
    if len(cleaned) != 66:
        raise ValueError(
            f"compressed secp256k1 public key must be 33 bytes (66 hex chars), got {len(cleaned)}"
        )
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"invalid hex in public key: {exc}") from exc

    prefix = raw[0]
    if prefix not in (0x02, 0x03):
        raise ValueError(
            f"compressed public key must start with 0x02 or 0x03, got {prefix:#04x}"
        )
    x = int.from_bytes(raw[1:], "big")
    if x <= 0 or x >= SECP256K1_P:
        raise ValueError("public key X coordinate out of secp256k1 field range")

    rhs = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    # Since p % 4 == 3, Euler's criterion checks quadratic residuosity:
    if pow(rhs, (SECP256K1_P - 1) // 2, SECP256K1_P) != 1:
        raise ValueError("public key X coordinate does not lie on secp256k1 curve")
    return raw


def build_1of2_multisig_challenge(pubkey1_hex: str, pubkey2_hex: str) -> bytes:
    """Assemble canonical 71-byte `OP_1 <33B pk1> <33B pk2> OP_2 OP_CHECKMULTISIG`."""
    pk1 = validate_compressed_secp256k1_pubkey(pubkey1_hex)
    pk2 = validate_compressed_secp256k1_pubkey(pubkey2_hex)
    if pk1 == pk2:
        raise ValueError("1-of-2 multisig Signet challenge requires two distinct public keys")
    # OP_1 (0x51) || PUSH33 (0x21) || pk1 || PUSH33 (0x21) || pk2 || OP_2 (0x52) || OP_CHECKMULTISIG (0xae)
    return b"\x51\x21" + pk1 + b"\x21" + pk2 + b"\x52\xae"


def derive_signet_message_start(challenge_script: bytes) -> bytes:
    """Compute Bitcoin Core CSignetParams 4-byte P2P `pchMessageStart`."""
    if not challenge_script:
        raise ValueError("signet challenge script cannot be empty")
    serialized_vec = encode_compact_size(len(challenge_script)) + challenge_script
    return sha256d(serialized_vec)[:4]


def generate_challenge_bundle(pubkey1_hex: str, pubkey2_hex: str, profile_tag: str) -> dict:
    """Build challenge script, P2P magic, and bitcoin.conf snippet."""
    script = build_1of2_multisig_challenge(pubkey1_hex, pubkey2_hex)
    magic = derive_signet_message_start(script)
    script_hex = script.hex()
    magic_hex = magic.hex()
    return {
        "profile": profile_tag,
        "policy": "1-of-2 OP_CHECKMULTISIG",
        "pubkey1_hex": pubkey1_hex.strip().lower(),
        "pubkey2_hex": pubkey2_hex.strip().lower(),
        "signetchallenge_hex": script_hex,
        "script_bytes": len(script),
        "pch_message_start_hex": magic_hex,
        "pch_message_start_bytes": [f"0x{b:02x}" for b in magic],
        "isolated_from_bip325_default": magic_hex != BIP325_DEFAULT_MAGIC_HEX,
        "bitcoin_conf_line": f"signetchallenge={script_hex}",
    }


def run_self_test() -> Tuple[bool, dict]:
    """Run deterministic BIP-325 + secp256k1 curve validation self-tests."""
    default_script = bytes.fromhex(BIP325_DEFAULT_CHALLENGE_HEX)
    if len(default_script) != 71:
        raise AssertionError(f"expected 71-byte BIP-325 challenge, got {len(default_script)}")
    derived_default_magic = derive_signet_message_start(default_script).hex()
    if derived_default_magic != BIP325_DEFAULT_MAGIC_HEX:
        raise AssertionError(
            f"BIP-325 magic mismatch: got {derived_default_magic}, expected {BIP325_DEFAULT_MAGIC_HEX}"
        )

    rehearsal = generate_challenge_bundle(
        LOCAL_REHEARSAL_PUBKEY_1_HEX,
        LOCAL_REHEARSAL_PUBKEY_2_HEX,
        profile_tag="local-rehearsal-only",
    )
    if rehearsal["script_bytes"] != 71:
        raise AssertionError("expected 71-byte 1-of-2 multisig challenge script")
    if not rehearsal["isolated_from_bip325_default"]:
        raise AssertionError("BitAgile challenge magic collided with default Signet magic")

    # Negative check 1: duplicate pubkeys rejected
    try:
        build_1of2_multisig_challenge(
            LOCAL_REHEARSAL_PUBKEY_1_HEX, LOCAL_REHEARSAL_PUBKEY_1_HEX
        )
        raise AssertionError("duplicate public keys should have failed")
    except ValueError:
        pass

    # Negative check 2: off-curve X coordinate (x = 5 -> 5^3 + 7 = 132, non-residue mod p)
    off_curve_hex = "02" + (5).to_bytes(32, "big").hex()
    try:
        validate_compressed_secp256k1_pubkey(off_curve_hex)
        raise AssertionError("off-curve public key should have failed")
    except ValueError:
        pass

    # Negative check 3: uncompressed prefix 0x04 rejected
    bad_prefix_hex = "04" + LOCAL_REHEARSAL_PUBKEY_1_HEX[2:]
    try:
        validate_compressed_secp256k1_pubkey(bad_prefix_hex)
        raise AssertionError("bad prefix should have failed")
    except ValueError:
        pass

    return True, {
        "self_test": "PASS",
        "bip325_reference_magic_hex": derived_default_magic,
        "local_rehearsal_bundle": rehearsal,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate BitAgile Signet 1-of-2 challenge script and BIP-325 P2P magic."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Verify BIP-325 pchMessageStart derivation and secp256k1 pubkey checks.",
    )
    parser.add_argument(
        "--local-rehearsal",
        action="store_true",
        help="Emit deterministic local-container rehearsal 1-of-2 challenge bundle.",
    )
    parser.add_argument(
        "--pubkey1",
        help="First 33-byte compressed secp256k1 operator public key (66 hex chars).",
    )
    parser.add_argument(
        "--pubkey2",
        help="Second 33-byte compressed secp256k1 backup operator public key (66 hex chars).",
    )
    parser.add_argument(
        "--format",
        choices=("json", "conf"),
        default="json",
        help="Output format (default: json).",
    )
    args = parser.parse_args()

    if args.self_test:
        _, summary = run_self_test()
        print(json.dumps(summary, indent=2))
        return 0

    if args.local_rehearsal:
        bundle = generate_challenge_bundle(
            LOCAL_REHEARSAL_PUBKEY_1_HEX,
            LOCAL_REHEARSAL_PUBKEY_2_HEX,
            profile_tag="local-rehearsal-only",
        )
    elif args.pubkey1 and args.pubkey2:
        bundle = generate_challenge_bundle(
            args.pubkey1, args.pubkey2, profile_tag="operator-custom"
        )
    else:
        parser.error("specify --self-test, --local-rehearsal, or both --pubkey1 and --pubkey2")
        return 2

    if args.format == "conf":
        print(f"# pchMessageStart = {bundle['pch_message_start_hex']}")
        print(bundle["bitcoin_conf_line"])
    else:
        print(json.dumps(bundle, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
