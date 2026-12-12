use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160};
use bitcoin::secp256k1::PublicKey;
use bitcoin::{BlockHash, Network, Script, ScriptBuf, Txid};

use crate::error::PipelineError;

/// Exact 5-byte magic header written by Bitcoin Core `SnapshotMetadata` (`src/node/utxo_snapshot.h`).
pub const SNAPSHOT_MAGIC_BYTES: [u8; 5] = [b'u', b't', b'x', b'o', 0xff];

/// Supported `SnapshotMetadata::VERSION` (Bitcoin Core 26.0 through 29.x).
pub const SUPPORTED_SNAPSHOT_VERSION: u16 = 2;

/// Number of special compressed script formats in Bitcoin Core (`src/compressor.h`).
const NUM_SPECIAL_SCRIPTS: u64 = 6;

/// Parsed metadata header from a Bitcoin Core v2 `utxo.dat` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub version: u16,
    pub network_magic: [u8; 4],
    pub base_blockhash: BlockHash,
    pub coins_count: u64,
}

impl SnapshotHeader {
    /// Attempts to map known 4-byte `pchMessageStart` network magic to `(Network, chain_name)`.
    #[must_use]
    pub fn detect_network(&self) -> Option<(Network, &'static str)> {
        match self.network_magic {
            [0xf9, 0xbe, 0xb4, 0xd9] => Some((Network::Bitcoin, "main")),
            [0x0b, 0x11, 0x09, 0x07] => Some((Network::Testnet, "test")),
            [0x1c, 0x16, 0x3f, 0x28] => Some((Network::Testnet4, "testnet4")),
            [0x0a, 0x03, 0xcf, 0x40] => Some((Network::Signet, "signet")),
            [0xfa, 0xbf, 0xb5, 0xda] => Some((Network::Regtest, "regtest")),
            _ => None,
        }
    }
}

/// Single deserialized UTXO entry from a Bitcoin Core `utxo.dat` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCoin {
    pub txid: Txid,
    pub vout: u32,
    pub height: u32,
    pub is_coinbase: bool,
    pub value_sats: u64,
    pub script_pubkey: ScriptBuf,
}

/// Streams a Bitcoin Core v2 `utxo.dat` file from disk in O(1) memory, invoking `on_coin`
/// for every coin and verifying coin counts and strict EOF.
pub fn parse_snapshot_file<F>(path: &Path, on_coin: F) -> Result<SnapshotHeader, PipelineError>
where
    F: FnMut(SnapshotCoin) -> Result<(), PipelineError>,
{
    let file = File::open(path)?;
    let reader = BufReader::with_capacity(1024 * 1024, file);
    parse_snapshot_reader(reader, on_coin)
}

/// Streams a Bitcoin Core v2 `utxo.dat` snapshot from any [`Read`] stream.
pub fn parse_snapshot_reader<R, F>(
    mut reader: R,
    mut on_coin: F,
) -> Result<SnapshotHeader, PipelineError>
where
    R: Read,
    F: FnMut(SnapshotCoin) -> Result<(), PipelineError>,
{
    let mut magic = [0u8; 5];
    reader
        .read_exact(&mut magic)
        .map_err(|_| PipelineError::InvalidSnapshotMagic)?;
    if magic != SNAPSHOT_MAGIC_BYTES {
        return Err(PipelineError::InvalidSnapshotMagic);
    }

    let mut ver_bytes = [0u8; 2];
    reader.read_exact(&mut ver_bytes)?;
    let version = u16::from_le_bytes(ver_bytes);
    if version != SUPPORTED_SNAPSHOT_VERSION {
        return Err(PipelineError::UnsupportedSnapshotVersion(version));
    }

    let mut network_magic = [0u8; 4];
    reader.read_exact(&mut network_magic)?;

    let mut hash_bytes = [0u8; 32];
    reader.read_exact(&mut hash_bytes)?;
    let base_blockhash = BlockHash::from_byte_array(hash_bytes);

    let mut count_bytes = [0u8; 8];
    reader.read_exact(&mut count_bytes)?;
    let coins_count = u64::from_le_bytes(count_bytes);

    let header = SnapshotHeader {
        version,
        network_magic,
        base_blockhash,
        coins_count,
    };

    let mut parsed_coins: u64 = 0;
    while parsed_coins < coins_count {
        let mut txid_bytes = [0u8; 32];
        reader.read_exact(&mut txid_bytes).map_err(|e| {
            PipelineError::CorruptSnapshot(format!(
                "unexpected EOF reading txid at coin {parsed_coins}/{coins_count}: {e}"
            ))
        })?;
        let txid = Txid::from_byte_array(txid_bytes);

        let per_tx = read_compact_size(&mut reader)?;
        if per_tx == 0 {
            return Err(PipelineError::CorruptSnapshot(
                "zero-coin txid group in snapshot".to_string(),
            ));
        }
        if parsed_coins.saturating_add(per_tx) > coins_count {
            return Err(PipelineError::CorruptSnapshot(format!(
                "txid group count {per_tx} exceeds declared coins_count {coins_count}"
            )));
        }

        for _ in 0..per_tx {
            let vout_u64 = read_compact_size(&mut reader)?;
            let vout = u32::try_from(vout_u64).map_err(|_| {
                PipelineError::CorruptSnapshot(format!("vout {vout_u64} overflows u32"))
            })?;

            let code = read_varint(&mut reader)?;
            let is_coinbase = (code & 1) == 1;
            let height_u64 = code >> 1;
            let height = u32::try_from(height_u64).map_err(|_| {
                PipelineError::CorruptSnapshot(format!("coin height {height_u64} overflows u32"))
            })?;

            let compressed_amt = read_varint(&mut reader)?;
            let value_sats = decompress_amount(compressed_amt);
            let script_pubkey = decompress_script(&mut reader)?;

            on_coin(SnapshotCoin {
                txid,
                vout,
                height,
                is_coinbase,
                value_sats,
                script_pubkey,
            })?;
            parsed_coins += 1;
        }
    }

    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(PipelineError::CorruptSnapshot(
            "unexpected trailing bytes after declared coins_count".to_string(),
        ));
    }

    Ok(header)
}

/// Serializes a list of [`SnapshotCoin`] entries in exact Bitcoin Core v2 `utxo.dat` format
/// (grouping consecutive coins sharing a `txid`). Used to generate deterministic binary test fixtures.
pub fn write_snapshot_v2_file(
    path: &Path,
    network_magic: [u8; 4],
    base_blockhash: BlockHash,
    coins: &[SnapshotCoin],
) -> Result<(), PipelineError> {
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    write_snapshot_v2_writer(&mut writer, network_magic, base_blockhash, coins)?;
    writer.flush()?;
    Ok(())
}

/// Serializes coins into any [`Write`] sink in Bitcoin Core v2 `utxo.dat` format.
pub fn write_snapshot_v2_writer<W: Write>(
    writer: &mut W,
    network_magic: [u8; 4],
    base_blockhash: BlockHash,
    coins: &[SnapshotCoin],
) -> Result<(), PipelineError> {
    writer.write_all(&SNAPSHOT_MAGIC_BYTES)?;
    writer.write_all(&SUPPORTED_SNAPSHOT_VERSION.to_le_bytes())?;
    writer.write_all(&network_magic)?;
    writer.write_all(base_blockhash.as_byte_array())?;
    writer.write_all(&(coins.len() as u64).to_le_bytes())?;

    let mut idx = 0;
    while idx < coins.len() {
        let txid = coins[idx].txid;
        let mut end = idx + 1;
        while end < coins.len() && coins[end].txid == txid {
            end += 1;
        }
        writer.write_all(txid.as_byte_array())?;
        write_compact_size(writer, (end - idx) as u64)?;
        for coin in &coins[idx..end] {
            write_compact_size(writer, u64::from(coin.vout))?;
            let code = (u64::from(coin.height) << 1) | u64::from(coin.is_coinbase);
            write_varint(writer, code)?;
            write_varint(writer, compress_amount(coin.value_sats))?;
            compress_script(writer, &coin.script_pubkey)?;
        }
        idx = end;
    }

    Ok(())
}

/// Reads Bitcoin Core `CompactSize` (`WriteCompactSize` / `ReadCompactSize` in `src/serialize.h`).
pub fn read_compact_size<R: Read>(reader: &mut R) -> Result<u64, PipelineError> {
    let mut first = [0u8; 1];
    reader
        .read_exact(&mut first)
        .map_err(|e| PipelineError::CorruptSnapshot(format!("EOF reading CompactSize: {e}")))?;
    match first[0] {
        n @ 0..=252 => Ok(u64::from(n)),
        0xfd => {
            let mut buf = [0u8; 2];
            reader.read_exact(&mut buf)?;
            let v = u16::from_le_bytes(buf);
            if v < 253 {
                return Err(PipelineError::CorruptSnapshot(
                    "non-canonical 2-byte CompactSize".to_string(),
                ));
            }
            Ok(u64::from(v))
        }
        0xfe => {
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf)?;
            let v = u32::from_le_bytes(buf);
            if v < 0x10000 {
                return Err(PipelineError::CorruptSnapshot(
                    "non-canonical 4-byte CompactSize".to_string(),
                ));
            }
            Ok(u64::from(v))
        }
        0xff => {
            let mut buf = [0u8; 8];
            reader.read_exact(&mut buf)?;
            let v = u64::from_le_bytes(buf);
            if v < 0x1_0000_0000 {
                return Err(PipelineError::CorruptSnapshot(
                    "non-canonical 8-byte CompactSize".to_string(),
                ));
            }
            Ok(v)
        }
    }
}

/// Writes Bitcoin Core `CompactSize`.
pub fn write_compact_size<W: Write>(writer: &mut W, n: u64) -> Result<(), PipelineError> {
    if n < 253 {
        writer.write_all(&[n as u8])?;
    } else if n <= 0xffff {
        writer.write_all(&[0xfd])?;
        writer.write_all(&(n as u16).to_le_bytes())?;
    } else if n <= 0xffff_ffff {
        writer.write_all(&[0xfe])?;
        writer.write_all(&(n as u32).to_le_bytes())?;
    } else {
        writer.write_all(&[0xff])?;
        writer.write_all(&n.to_le_bytes())?;
    }
    Ok(())
}

/// Reads Bitcoin Core base-128 `VARINT` (`ReadVarInt` in `src/serialize.h:452-468`).
pub fn read_varint<R: Read>(reader: &mut R) -> Result<u64, PipelineError> {
    let mut n: u64 = 0;
    loop {
        let mut byte = [0u8; 1];
        reader
            .read_exact(&mut byte)
            .map_err(|e| PipelineError::CorruptSnapshot(format!("EOF reading VARINT: {e}")))?;
        let ch = byte[0];
        if n > (u64::MAX >> 7) {
            return Err(PipelineError::CorruptSnapshot(
                "ReadVarInt: size too large".to_string(),
            ));
        }
        n = (n << 7) | u64::from(ch & 0x7f);
        if (ch & 0x80) != 0 {
            if n == u64::MAX {
                return Err(PipelineError::CorruptSnapshot(
                    "ReadVarInt: overflow on continuation".to_string(),
                ));
            }
            n += 1;
        } else {
            return Ok(n);
        }
    }
}

/// Writes Bitcoin Core base-128 `VARINT` (`WriteVarInt` in `src/serialize.h:434-449`).
pub fn write_varint<W: Write>(writer: &mut W, mut n: u64) -> Result<(), PipelineError> {
    let mut tmp = [0u8; 10];
    let mut len = 0usize;
    loop {
        tmp[len] = ((n & 0x7f) as u8) | if len > 0 { 0x80 } else { 0x00 };
        if n <= 0x7f {
            break;
        }
        n = (n >> 7) - 1;
        len += 1;
    }
    for i in (0..=len).rev() {
        writer.write_all(&[tmp[i]])?;
    }
    Ok(())
}

/// Exact port of Bitcoin Core `CompressAmount` (`src/compressor.cpp:147-164`).
#[must_use]
pub fn compress_amount(mut n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut e: u64 = 0;
    while n.is_multiple_of(10) && e < 9 {
        n /= 10;
        e += 1;
    }
    if e < 9 {
        let d = n % 10;
        n /= 10;
        1 + (n * 9 + d - 1) * 10 + e
    } else {
        1 + (n - 1) * 10 + 9
    }
}

/// Exact port of Bitcoin Core `DecompressAmount` (`src/compressor.cpp:166-188`).
#[must_use]
pub fn decompress_amount(mut x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    x -= 1;
    let mut e = x % 10;
    x /= 10;
    let mut n = if e < 9 {
        let d = (x % 9) + 1;
        x /= 9;
        x * 10 + d
    } else {
        x + 1
    };
    while e > 0 {
        n = n.saturating_mul(10);
        e -= 1;
    }
    n
}

/// Exact port of Bitcoin Core `ScriptCompression::Unser` (`src/compressor.h:76-94`, `src/compressor.cpp:94-137`).
pub fn decompress_script<R: Read>(reader: &mut R) -> Result<ScriptBuf, PipelineError> {
    let n_size = read_varint(reader)?;
    match n_size {
        0x00 => {
            let mut hash = [0u8; 20];
            reader.read_exact(&mut hash)?;
            let mut out = Vec::with_capacity(25);
            out.push(OP_DUP.to_u8());
            out.push(OP_HASH160.to_u8());
            out.push(20);
            out.extend_from_slice(&hash);
            out.push(OP_EQUALVERIFY.to_u8());
            out.push(OP_CHECKSIG.to_u8());
            Ok(ScriptBuf::from_bytes(out))
        }
        0x01 => {
            let mut hash = [0u8; 20];
            reader.read_exact(&mut hash)?;
            let mut out = Vec::with_capacity(23);
            out.push(OP_HASH160.to_u8());
            out.push(20);
            out.extend_from_slice(&hash);
            out.push(OP_EQUAL.to_u8());
            Ok(ScriptBuf::from_bytes(out))
        }
        0x02 | 0x03 => {
            let mut x_coord = [0u8; 32];
            reader.read_exact(&mut x_coord)?;
            let mut out = Vec::with_capacity(35);
            out.push(33);
            out.push(n_size as u8);
            out.extend_from_slice(&x_coord);
            out.push(OP_CHECKSIG.to_u8());
            Ok(ScriptBuf::from_bytes(out))
        }
        0x04 | 0x05 => {
            let mut x_coord = [0u8; 32];
            reader.read_exact(&mut x_coord)?;
            let mut compressed = [0u8; 33];
            compressed[0] = (n_size - 2) as u8; // 0x02 or 0x03
            compressed[1..].copy_from_slice(&x_coord);
            let pk = PublicKey::from_slice(&compressed).map_err(|e| {
                PipelineError::CorruptSnapshot(format!(
                    "invalid compressed secp256k1 point in script type {n_size}: {e}"
                ))
            })?;
            let uncompressed = pk.serialize_uncompressed();
            let mut out = Vec::with_capacity(67);
            out.push(65);
            out.extend_from_slice(&uncompressed);
            out.push(OP_CHECKSIG.to_u8());
            Ok(ScriptBuf::from_bytes(out))
        }
        _ => {
            let raw_len = usize::try_from(n_size - NUM_SPECIAL_SCRIPTS).map_err(|_| {
                PipelineError::CorruptSnapshot(format!("script size {n_size} overflows usize"))
            })?;
            if raw_len > 10_000_000 {
                return Err(PipelineError::CorruptSnapshot(format!(
                    "unreasonable script size {raw_len}"
                )));
            }
            let mut raw = vec![0u8; raw_len];
            reader.read_exact(&mut raw)?;
            Ok(ScriptBuf::from_bytes(raw))
        }
    }
}

/// Exact port of Bitcoin Core `ScriptCompression::Ser` (`src/compressor.h:63-74`, `src/compressor.cpp:54-83`).
pub fn compress_script<W: Write>(writer: &mut W, script: &Script) -> Result<(), PipelineError> {
    let bytes = script.as_bytes();
    if bytes.len() == 25
        && bytes[0] == OP_DUP.to_u8()
        && bytes[1] == OP_HASH160.to_u8()
        && bytes[2] == 20
        && bytes[23] == OP_EQUALVERIFY.to_u8()
        && bytes[24] == OP_CHECKSIG.to_u8()
    {
        writer.write_all(&[0x00])?;
        writer.write_all(&bytes[3..23])?;
        return Ok(());
    }
    if bytes.len() == 23
        && bytes[0] == OP_HASH160.to_u8()
        && bytes[1] == 20
        && bytes[22] == OP_EQUAL.to_u8()
    {
        writer.write_all(&[0x01])?;
        writer.write_all(&bytes[2..22])?;
        return Ok(());
    }
    if bytes.len() == 35
        && bytes[0] == 33
        && (bytes[1] == 0x02 || bytes[1] == 0x03)
        && bytes[34] == OP_CHECKSIG.to_u8()
    {
        writer.write_all(&bytes[1..34])?;
        return Ok(());
    }
    if bytes.len() == 67
        && bytes[0] == 65
        && bytes[1] == 0x04
        && bytes[66] == OP_CHECKSIG.to_u8()
        && PublicKey::from_slice(&bytes[1..66]).is_ok()
    {
        let tag = 0x04 | (bytes[65] & 0x01);
        writer.write_all(&[tag])?;
        writer.write_all(&bytes[2..34])?;
        return Ok(());
    }

    write_varint(writer, (bytes.len() as u64) + NUM_SPECIAL_SCRIPTS)?;
    writer.write_all(bytes)?;
    Ok(())
}
