#!/usr/bin/env python3
"""Rate-limited multi-epoch BitAgile Signet faucet (100% Python 3 stdlib).

Security & design guarantees:
- Binds strictly to `127.0.0.1:8088` by default behind an operator TLS reverse proxy.
- Pure-Python BIP-173 (Bech32) and BIP-350 (Bech32m) checksum + witness-program
  validation for Signet (`tb1z...` Witness v2 P2MR, `tb1p...` Witness v1 P2TR,
  `tb1q...` Witness v0 P2WPKH/P2WSH) and Regtest (`bcrt1...`).
- Invokes `bitcoin-cli` exclusively via parameterized argv lists (`shell=False`),
  eliminating shell command injection surfaces.
- Enforces strict `'self'` / `'none'` Content-Security-Policy with zero external CDNs.
- Applies dual token-cooldown rate limiting per client IP and per destination address.
- Surfaces live `getbitagileinfo` (`S0 / S1 / S2`) suite states, highlighting
  `S1 Drain-Only` status and refusing bare classical `tb1q...`/`tb1p...` dispenses
  once `0xc0` transitions to `S2 Disabled`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
import sys
import threading
import time
from typing import Callable, Dict, List, Optional, Protocol, Tuple

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CHARSET_MAP = {ch: idx for idx, ch in enumerate(BECH32_CHARSET)}
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3

STRICT_CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "connect-src 'self'; "
    "img-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


def _bech32_polymod(values: List[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: List[int], frombits: int, tobits: int, pad: bool = True) -> Optional[List[int]]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


@dataclass(frozen=True)
class DecodedSegwitAddress:
    address: str
    hrp: str
    witness_version: int
    witness_program: bytes
    address_family: str  # "p2mr_v2" | "p2tr_v1" | "segwit_v0"


def validate_signet_address(
    raw_addr: str, allowed_hrps: Tuple[str, ...] = ("tb", "bcrt")
) -> DecodedSegwitAddress:
    """Validate BIP-173/BIP-350 SegWit v0/v1/v2 (P2MR) Signet/Regtest address."""
    if not isinstance(raw_addr, str):
        raise ValueError("address must be a string")
    addr = raw_addr.strip()
    if len(addr) < 14 or len(addr) > 90:
        raise ValueError("address length out of BIP-173 bounds (14..90)")
    if any(ord(c) < 33 or ord(c) > 126 for c in addr):
        raise ValueError("address contains invalid ASCII characters")
    if addr.lower() != addr and addr.upper() != addr:
        raise ValueError("mixed-case Bech32/Bech32m address is invalid")

    lower = addr.lower()
    pos = lower.rfind("1")
    if pos < 1 or pos + 7 > len(lower):
        raise ValueError("missing or misplaced Bech32 separator")
    hrp = lower[:pos]
    if hrp not in allowed_hrps:
        raise ValueError(f"unsupported network HRP '{hrp}' (expected {allowed_hrps})")

    data_part = lower[pos + 1 :]
    if any(ch not in BECH32_CHARSET_MAP for ch in data_part):
        raise ValueError("invalid character in Bech32 data payload")
    values = [BECH32_CHARSET_MAP[ch] for ch in data_part]

    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + values)
    if polymod == BECH32_CONST:
        spec = "bech32"
    elif polymod == BECH32M_CONST:
        spec = "bech32m"
    else:
        raise ValueError("Bech32/Bech32m checksum verification failed")

    witver = values[0]
    if witver > 16:
        raise ValueError(f"invalid witness version {witver}")
    decoded = _convertbits(values[1:-6], 5, 8, False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        raise ValueError("invalid witness program byte length")

    if witver == 0 and spec != "bech32":
        raise ValueError("Witness v0 requires BIP-173 Bech32 checksum")
    if witver != 0 and spec != "bech32m":
        raise ValueError("Witness v1+ requires BIP-350 Bech32m checksum")

    prog = bytes(decoded)
    if witver == 0:
        if len(prog) not in (20, 32):
            raise ValueError("Witness v0 program must be 20 (P2WPKH) or 32 (P2WSH) bytes")
        family = "segwit_v0"
    elif witver == 1:
        if len(prog) != 32:
            raise ValueError("Witness v1 (P2TR) program must be 32 bytes")
        family = "p2tr_v1"
    elif witver == 2:
        if len(prog) != 32:
            raise ValueError("Witness v2 (BIP-360 P2MR) program must be 32 bytes")
        family = "p2mr_v2"
    else:
        raise ValueError(f"faucet supports Witness v0, v1, and v2 (P2MR) only, got v{witver}")

    return DecodedSegwitAddress(
        address=lower,
        hrp=hrp,
        witness_version=witver,
        witness_program=prog,
        address_family=family,
    )


class SignetRpcBackend(Protocol):
    """Abstract RPC interface backed by parameterized `bitcoin-cli` or test doubles."""

    def get_status(self) -> dict: ...

    def send_to_address(self, address: str, amount_btc: str) -> str: ...


class BitcoinCliBackend:
    """Parameterized `bitcoin-cli` backend (`shell=False`, zero shell interpolation)."""

    def __init__(
        self,
        bitcoin_cli_bin: str = "bitcoin-cli",
        conf_path: Optional[str] = None,
        datadir: Optional[str] = None,
        rpc_wallet: str = "faucet",
        network_flag: str = "-signet",
    ) -> None:
        self._base_cmd: List[str] = [bitcoin_cli_bin, network_flag]
        if conf_path:
            self._base_cmd.append(f"-conf={conf_path}")
        if datadir:
            self._base_cmd.append(f"-datadir={datadir}")
        self._wallet_flag = f"-rpcwallet={rpc_wallet}"

    def _run_cli(self, args: List[str], use_wallet: bool = False) -> str:
        cmd = list(self._base_cmd)
        if use_wallet:
            cmd.append(self._wallet_flag)
        cmd.extend(args)
        proc = subprocess.run(
            cmd,
            shell=False,
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return proc.stdout.strip()

    def get_status(self) -> dict:
        chain_raw = json.loads(self._run_cli(["getblockchaininfo"]))
        agile_raw = json.loads(self._run_cli(["getbitagileinfo"]))
        return {
            "chain": chain_raw.get("chain", "signet"),
            "height": int(chain_raw.get("blocks", 0)),
            "bestblockhash": chain_raw.get("bestblockhash", ""),
            "bitagile": agile_raw,
        }

    def send_to_address(self, address: str, amount_btc: str) -> str:
        return self._run_cli(["sendtoaddress", address, amount_btc], use_wallet=True)


class CooldownRateLimiter:
    """Thread-safe dual-key cooldown limiter (per client IP and per destination address)."""

    def __init__(
        self,
        cooldown_seconds: int = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cooldown = max(1, int(cooldown_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._ip_last: Dict[str, float] = {}
        self._addr_last: Dict[str, float] = {}

    def check_and_record(self, client_ip: str, address: str) -> Tuple[bool, int]:
        now = self._clock()
        with self._lock:
            ip_prev = self._ip_last.get(client_ip)
            if ip_prev is not None and (now - ip_prev) < self._cooldown:
                retry = int(self._cooldown - (now - ip_prev)) + 1
                return False, max(1, retry)

            addr_prev = self._addr_last.get(address)
            if addr_prev is not None and (now - addr_prev) < self._cooldown:
                retry = int(self._cooldown - (now - addr_prev)) + 1
                return False, max(1, retry)

            self._ip_last[client_ip] = now
            self._addr_last[address] = now
            return True, 0


@dataclass
class FaucetAppState:
    rpc: SignetRpcBackend
    limiter: CooldownRateLimiter
    dispense_amount_btc: str = "0.01000000"
    allowed_hrps: Tuple[str, ...] = ("tb", "bcrt")

    def build_status_payload(self) -> dict:
        raw = self.rpc.get_status()
        agile = raw.get("bitagile", {})
        suites = agile.get("suites", {})
        c0_state = suites.get("0xc0", {}).get("effective_state", "S0")
        s1_drain_banner = None
        if c0_state == "S1":
            s1_drain_banner = (
                "S1 Drain-Only Active for 0xc0: transactions spending S1 inputs MUST send all "
                "non-OP_RETURN outputs to Witness v2 P2MR (tb1z...) addresses."
            )
        elif c0_state == "S2":
            s1_drain_banner = (
                "S2 Disabled for 0xc0: bare classical ECDSA/Schnorr spends are disabled; "
                "faucet dispenses only to Witness v2 P2MR (tb1z...) outputs."
            )
        return {
            "network": raw.get("chain", "signet"),
            "height": raw.get("height", 0),
            "bestblockhash": raw.get("bestblockhash", ""),
            "dispense_amount_btc": self.dispense_amount_btc,
            "leaf_profile": agile.get("leaf_profile", "default"),
            "block_vcu_cap": agile.get("block_vcu_cap", 80000),
            "s1_vcu_surcharge": agile.get("s1_vcu_surcharge", 0),
            "suites": suites,
            "lifecycle_notice": s1_drain_banner,
        }


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>BitAgile Public Signet Multi-Epoch Faucet</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main>
    <h1>BitAgile Public Signet Faucet</h1>
    <p>Dispenses Signet test coins for BIP-360 Witness v2 <code>P2MR</code> (<code>tb1z...</code>) and legacy migration drills.</p>
    <p>Live epoch status JSON: <a href="/api/status"><code>/api/status</code></a></p>
  </main>
</body>
</html>
"""

STYLE_CSS = "body { font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem; }\n"


def make_faucet_handler(app: FaucetAppState):
    """Create an HTTP handler class bound to `FaucetAppState`."""

    class FaucetRequestHandler(BaseHTTPRequestHandler):
        server_version = "BitAgileSignetFaucet/0.3"

        def log_message(self, fmt: str, *args) -> None:  # noqa: D401
            # Suppress noisy per-request stdout logging during unit tests.
            return

        def _send_common_security_headers(self) -> None:
            self.send_header("Content-Security-Policy", STRICT_CSP_HEADER)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _write_json(
            self,
            status: HTTPStatus,
            payload: dict,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            encoded = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(int(status))
            self._send_common_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(encoded)

        def _write_static(self, status: HTTPStatus, content_type: str, body: str) -> None:
            encoded = body.encode("utf-8")
            self.send_response(int(status))
            self._send_common_security_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _resolve_client_ip(self) -> str:
            # Faucet binds exclusively to 127.0.0.1 behind a local reverse proxy;
            # honor X-Forwarded-For first hop only when connecting from loopback.
            peer_ip = self.client_address[0]
            if peer_ip in ("127.0.0.1", "::1"):
                xff = self.headers.get("X-Forwarded-For", "").strip()
                if xff:
                    return xff.split(",")[0].strip()
            return peer_ip

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/":
                self._write_static(HTTPStatus.OK, "text/html; charset=utf-8", INDEX_HTML)
                return
            if self.path == "/style.css":
                self._write_static(HTTPStatus.OK, "text/css; charset=utf-8", STYLE_CSS)
                return
            if self.path == "/api/status":
                try:
                    payload = app.build_status_payload()
                except Exception as exc:  # pragma: no cover - defensive RPC error surface
                    self._write_json(
                        HTTPStatus.BAD_GATEWAY,
                        {"ok": False, "error": f"Signet node RPC unavailable: {exc}"},
                    )
                    return
                self._write_json(HTTPStatus.OK, {"ok": True, **payload})
                return

            self._write_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/api/claim":
                self._write_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})
                return

            try:
                raw_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._write_json(
                    HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid Content-Length"}
                )
                return

            if raw_len <= 0 or raw_len > 4096:
                self._write_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "request body must be 1..4096 bytes"},
                )
                return

            try:
                body = json.loads(self.rfile.read(raw_len).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._write_json(
                    HTTPStatus.BAD_REQUEST, {"ok": False, "error": "malformed JSON body"}
                )
                return

            if not isinstance(body, dict) or "address" not in body:
                self._write_json(
                    HTTPStatus.BAD_REQUEST, {"ok": False, "error": "missing 'address' field"}
                )
                return

            try:
                decoded = validate_signet_address(body["address"], app.allowed_hrps)
            except ValueError as exc:
                self._write_json(
                    HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)}
                )
                return

            status_info = app.build_status_payload()
            c0_state = (
                status_info.get("suites", {}).get("0xc0", {}).get("effective_state", "S0")
            )
            if c0_state == "S2" and decoded.address_family != "p2mr_v2":
                self._write_json(
                    HTTPStatus.CONFLICT,
                    {
                        "ok": False,
                        "error": "SuiteDisabled",
                        "detail": (
                            "Classical suite 0xc0 is in S2 Disabled; legacy tb1q/tb1p outputs "
                            "cannot be spent directly. Request coins to a Witness v2 P2MR (tb1z...) address."
                        ),
                        "height": status_info["height"],
                    },
                )
                return

            client_ip = self._resolve_client_ip()
            allowed, retry_after = app.limiter.check_and_record(client_ip, decoded.address)
            if not allowed:
                self._write_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "ok": False,
                        "error": "RateLimited",
                        "retry_after_seconds": retry_after,
                    },
                    extra_headers={"Retry-After": str(retry_after)},
                )
                return

            txid = app.rpc.send_to_address(decoded.address, app.dispense_amount_btc)
            self._write_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "txid": txid,
                    "address": decoded.address,
                    "address_family": decoded.address_family,
                    "witness_version": decoded.witness_version,
                    "amount_btc": app.dispense_amount_btc,
                    "height": status_info["height"],
                    "classical_0xc0_state": c0_state,
                    "lifecycle_notice": status_info["lifecycle_notice"],
                },
            )

    return FaucetRequestHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="BitAgile Signet rate-limited faucet server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8088, help="Bind port (default: 8088).")
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli", help="Path to bitcoin-cli binary.")
    parser.add_argument("--conf", default=None, help="Optional bitcoin.signet.conf path.")
    parser.add_argument("--datadir", default=None, help="Optional bitcoind datadir path.")
    parser.add_argument("--rpc-wallet", default="faucet", help="Faucet RPC wallet name.")
    parser.add_argument("--amount", default="0.01000000", help="Dispense amount in sBTC.")
    parser.add_argument("--cooldown", type=int, default=300, help="Cooldown window in seconds.")
    args = parser.parse_args()

    rpc = BitcoinCliBackend(
        bitcoin_cli_bin=args.bitcoin_cli,
        conf_path=args.conf,
        datadir=args.datadir,
        rpc_wallet=args.rpc_wallet,
    )
    limiter = CooldownRateLimiter(cooldown_seconds=args.cooldown)
    state = FaucetAppState(rpc=rpc, limiter=limiter, dispense_amount_btc=args.amount)
    server = ThreadingHTTPServer((args.host, args.port), make_faucet_handler(state))
    print(f"BitAgile Signet Faucet listening on http://{args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
