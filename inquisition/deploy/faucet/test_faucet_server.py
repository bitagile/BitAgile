#!/usr/bin/env python3
"""Unit tests for BitAgile Public Signet multi-epoch faucet (`faucet_server.py`).

Drives `BaseHTTPRequestHandler` directly over raw HTTP/1.1 byte streams (`io.BytesIO`)
so the entire HTTP wire protocol, CSP headers, rate-limiting, and S0/S1/S2 rules
execute deterministically even inside network-disabled CI sandboxes.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import unittest

FAUCET_DIR = Path(__file__).resolve().parent
if str(FAUCET_DIR) not in sys.path:
    sys.path.insert(0, str(FAUCET_DIR))

from faucet_server import (  # noqa: E402
    CooldownRateLimiter,
    FaucetAppState,
    STRICT_CSP_HEADER,
    make_faucet_handler,
    validate_signet_address,
)

# Canonical Signet Witness v2 P2MR addresses from s4b chaos benchmark (`results/sprint4_chaos_benchmark.json`):
VALID_P2MR_DEFAULT = "tb1zwjennf3zglxws0dxylpmg02z6v77jse3z7f74kjkf7pte4pckl2qftynyu"
VALID_P2MR_BIP441 = "tb1zjc82quyrrupjwh6g5fmvyx2dgxwr38e7ga35re78zwn7ctp99vfsrxrttq"
# Standard BIP-173 / BIP-350 Signet test vectors for Witness v0 (P2WPKH) and Witness v1 (P2TR):
VALID_P2WPKH_SIGNET = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
VALID_P2TR_SIGNET = "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c"


class FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class MockSignetRpc:
    def __init__(self) -> None:
        self.height = 85
        self.c0_state = "S0"
        self.c2_state = "S0"
        self.c4_state = "S0"
        self.sent: list[tuple[str, str]] = []

    def get_status(self) -> dict:
        return {
            "chain": "signet",
            "height": self.height,
            "bestblockhash": "00000042" + "aa" * 28,
            "bitagile": {
                "leaf_profile": "default",
                "block_vcu_cap": 80000,
                "s1_vcu_surcharge": 5,
                "suites": {
                    "0xc0": {"effective_state": self.c0_state},
                    "0xc2": {"effective_state": self.c2_state},
                    "0xc4": {"effective_state": self.c4_state},
                },
            },
        }

    def send_to_address(self, address: str, amount_btc: str) -> str:
        self.sent.append((address, amount_btc))
        idx = len(self.sent)
        return f"{idx:064x}"


class _InMemoryHttpSocket:
    """In-memory socket adapter feeding raw HTTP/1.1 bytes into BaseHTTPRequestHandler."""

    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self._wfile = io.BytesIO()

    def makefile(self, mode: str, *args, **kwargs):
        if "r" in mode:
            return self._rfile
        return self._wfile

    def sendall(self, data: bytes) -> None:
        self._wfile.write(data)

    def get_response_bytes(self) -> bytes:
        return self._wfile.getvalue()


class _DummyServer:
    server_name = "localhost"
    server_port = 8088


class TestFaucetServer(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.rpc = MockSignetRpc()
        self.limiter = CooldownRateLimiter(cooldown_seconds=120, clock=self.clock)
        self.app = FaucetAppState(rpc=self.rpc, limiter=self.limiter)
        self.handler_cls = make_faucet_handler(self.app)

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        payload = b""
        req_headers = {"Host": "127.0.0.1:8088", "Connection": "close"}
        if headers:
            req_headers.update(headers)
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
            req_headers["Content-Length"] = str(len(payload))

        lines = [f"{method} {path} HTTP/1.1"]
        for k, v in req_headers.items():
            lines.append(f"{k}: {v}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + payload

        sock = _InMemoryHttpSocket(raw_req)
        self.handler_cls(sock, ("127.0.0.1", 54321), _DummyServer())
        raw_resp = sock.get_response_bytes()

        head_bytes, _, resp_body = raw_resp.partition(b"\r\n\r\n")
        head_lines = head_bytes.decode("iso-8859-1").split("\r\n")
        status_code = int(head_lines[0].split(" ", 2)[1])
        resp_headers: dict[str, str] = {}
        for hline in head_lines[1:]:
            if ":" in hline:
                hk, hv = hline.split(":", 1)
                resp_headers[hk.strip().lower()] = hv.strip()
        return status_code, resp_headers, resp_body

    def test_bech32m_p2mr_and_legacy_validation(self) -> None:
        p2mr = validate_signet_address(VALID_P2MR_DEFAULT)
        self.assertEqual(p2mr.witness_version, 2)
        self.assertEqual(len(p2mr.witness_program), 32)
        self.assertEqual(p2mr.address_family, "p2mr_v2")

        p2wpkh = validate_signet_address(VALID_P2WPKH_SIGNET)
        self.assertEqual(p2wpkh.witness_version, 0)
        self.assertEqual(p2wpkh.address_family, "segwit_v0")

        p2tr = validate_signet_address(VALID_P2TR_SIGNET)
        self.assertEqual(p2tr.witness_version, 1)
        self.assertEqual(p2tr.address_family, "p2tr_v1")

        # Corrupted Bech32m checksum rejected
        corrupted = VALID_P2MR_DEFAULT[:-1] + ("p" if VALID_P2MR_DEFAULT[-1] != "p" else "q")
        with self.assertRaises(ValueError):
            validate_signet_address(corrupted)

        # Mainnet HRP rejected on Signet faucet
        with self.assertRaises(ValueError):
            validate_signet_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")

        # Command injection string rejected before reaching subprocess
        with self.assertRaises(ValueError):
            validate_signet_address(f"{VALID_P2MR_DEFAULT}; rm -rf /")

    def test_strict_csp_and_s1_drain_only_status_reporting(self) -> None:
        status, headers, raw = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-security-policy"], STRICT_CSP_HEADER)
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertIn(b"BitAgile Public Signet Faucet", raw)

        # Advance node into Epoch 2 (`0xc0 = S1`)
        self.rpc.height = 125
        self.rpc.c0_state = "S1"
        status, headers, raw = self._request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-security-policy"], STRICT_CSP_HEADER)
        data = json.loads(raw.decode("utf-8"))
        self.assertTrue(data["ok"])
        self.assertEqual(data["height"], 125)
        self.assertEqual(data["suites"]["0xc0"]["effective_state"], "S1")
        self.assertIn("S1 Drain-Only Active", data["lifecycle_notice"])

    def test_rate_limiting_per_ip_and_destination(self) -> None:
        # First claim from IP 203.0.113.10 to P2MR default succeeds
        st1, _, raw1 = self._request(
            "POST",
            "/api/claim",
            body={"address": VALID_P2MR_DEFAULT},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        self.assertEqual(st1, 200)
        res1 = json.loads(raw1.decode("utf-8"))
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["address_family"], "p2mr_v2")

        # Immediate second claim from same IP to a DIFFERENT address is rate-limited (429)
        st2, hdr2, raw2 = self._request(
            "POST",
            "/api/claim",
            body={"address": VALID_P2MR_BIP441},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        self.assertEqual(st2, 429)
        self.assertIn("retry-after", hdr2)
        self.assertEqual(json.loads(raw2.decode("utf-8"))["error"], "RateLimited")

        # Immediate claim from a DIFFERENT IP to the SAME destination is also rate-limited (429)
        st3, _, _ = self._request(
            "POST",
            "/api/claim",
            body={"address": VALID_P2MR_DEFAULT},
            headers={"X-Forwarded-For": "198.51.100.42"},
        )
        self.assertEqual(st3, 429)

        # Advance clock past cooldown (121s) -> claim succeeds again
        self.clock.advance(121.0)
        st4, _, _ = self._request(
            "POST",
            "/api/claim",
            body={"address": VALID_P2MR_DEFAULT},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        self.assertEqual(st4, 200)
        self.assertEqual(len(self.rpc.sent), 2)

    def test_s2_epoch_blocks_legacy_claims_while_allowing_p2mr(self) -> None:
        self.rpc.height = 215
        self.rpc.c0_state = "S2"

        st_leg, _, raw_leg = self._request(
            "POST",
            "/api/claim",
            body={"address": VALID_P2WPKH_SIGNET},
            headers={"X-Forwarded-For": "203.0.113.77"},
        )
        self.assertEqual(st_leg, 409)
        self.assertEqual(json.loads(raw_leg.decode("utf-8"))["error"], "SuiteDisabled")

        # Witness v2 P2MR tb1z... remains active in S2 (spendable via 0xc2/0xc4 orthogonal leaves)
        st_p2mr, _, raw_p2mr = self._request(
            "POST",
            "/api/claim",
            body={"address": VALID_P2MR_DEFAULT},
            headers={"X-Forwarded-For": "203.0.113.77"},
        )
        self.assertEqual(st_p2mr, 200)
        self.assertTrue(json.loads(raw_p2mr.decode("utf-8"))["ok"])


if __name__ == "__main__":
    unittest.main()
