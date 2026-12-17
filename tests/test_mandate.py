"""Adversarial & live HTTP tests for B2A2A2C Two-Way Mandate Firewall (Buyer A2->C & Seller B->A1)."""

from __future__ import annotations

import base64
import json
import pathlib
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

HERE = pathlib.Path(__file__).resolve().parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from argonmesh_proxy.mandate import (  # noqa: E402
    BuyerMandatePolicy,
    MandateFirewall,
    SellerMandatePolicy,
)
from argonmesh_proxy.policy import PolicyConfig  # noqa: E402
from argonmesh_proxy.server import ArgonMeshProxyServer  # noqa: E402


def _make_x402_header(
    *,
    amount: str | int,
    network: str = "eip155:84532",
    pay_to: str = "0x1111111111111111111111111111111111111111",
    payer: str = "0x2222222222222222222222222222222222222222",
    nonce: str = "0x" + "11" * 32,
) -> str:
    payload = {
        "x402Version": 2,
        "network": network,
        "accepted": {"network": network, "payTo": pay_to, "amount": str(amount)},
        "payload": {
            "signature": "0x" + "aa" * 65,
            "authorization": {
                "from": payer,
                "to": pay_to,
                "value": str(amount),
                "nonce": nonce,
            },
        },
    }
    return base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")


def test_buyer_mandate_enforces_tx_cap_daily_cap_and_nonce_replay() -> None:
    fw = MandateFirewall(
        buyer_policy=BuyerMandatePolicy(
            max_tx_minor=50_000,  # $0.05 USDC
            max_daily_minor=80_000,  # $0.08 USDC/day
            allowed_networks=("eip155:84532",),
            min_trust_score=70,
        )
    )
    day1 = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    day2 = datetime(2026, 12, 17, 0, 5, 0, tzinfo=timezone.utc)

    # 1. Valid $0.04 payment passes
    h1 = _make_x402_header(amount="40000", nonce="0x" + "01" * 32)
    d1 = fw.evaluate_buyer_payment(payment_header=h1, target_url="https://seller.example.com/x402/audit", trust_score=88, now_utc=day1)
    assert d1.allowed
    assert d1.daily_spent_minor == 40_000
    assert d1.daily_remaining_minor == 40_000

    # 2. Replay of exact same nonce blocked (retry-loop double spend protection)
    d_replay = fw.evaluate_buyer_payment(payment_header=h1, target_url="https://seller.example.com/x402/audit", trust_score=88, now_utc=day1)
    assert not d_replay.allowed
    assert d_replay.reason == "MANDATE_NONCE_REPLAY_BLOCKED"

    # 3. Runaway $0.10 payment exceeds per-tx ceiling ($0.05)
    h_big = _make_x402_header(amount="100000", nonce="0x" + "02" * 32)
    d_big = fw.evaluate_buyer_payment(payment_header=h_big, target_url="https://seller.example.com/x402/audit", trust_score=88, now_utc=day1)
    assert not d_big.allowed
    assert d_big.reason == "MANDATE_TX_LIMIT_EXCEEDED"

    # 4. $0.05 payment would push daily total to $0.09 > $0.08 cap -> blocked
    h_over_day = _make_x402_header(amount="50000", nonce="0x" + "03" * 32)
    d_day = fw.evaluate_buyer_payment(payment_header=h_over_day, target_url="https://seller.example.com/x402/audit", trust_score=88, now_utc=day1)
    assert not d_day.allowed
    assert d_day.reason == "MANDATE_DAILY_BUDGET_EXCEEDED"

    # 5. Low trust peer (< 70) blocked even when amount is within budget
    h_low_trust = _make_x402_header(amount="10000", nonce="0x" + "04" * 32)
    d_trust = fw.evaluate_buyer_payment(payment_header=h_low_trust, target_url="https://shady.example.com/x402/audit", trust_score=45, now_utc=day1)
    assert not d_trust.allowed
    assert d_trust.reason == "MANDATE_TRUST_SCORE_BELOW_FLOOR"

    # 6. Wrong network (mainnet instead of testnet) blocked
    h_mainnet = _make_x402_header(amount="10000", network="eip155:8453", nonce="0x" + "05" * 32)
    d_net = fw.evaluate_buyer_payment(payment_header=h_mainnet, target_url="https://seller.example.com/x402/audit", trust_score=95, now_utc=day1)
    assert not d_net.allowed
    assert d_net.reason == "MANDATE_NETWORK_FORBIDDEN"

    # 7. Next UTC day resets daily cap cleanly
    h_day2 = _make_x402_header(amount="50000", nonce="0x" + "06" * 32)
    d_next = fw.evaluate_buyer_payment(payment_header=h_day2, target_url="https://seller.example.com/x402/audit", trust_score=95, now_utc=day2)
    assert d_next.allowed
    assert d_next.daily_spent_minor == 50_000


def test_seller_mandate_blocks_prompt_injected_underpricing_and_refund_bypass() -> None:
    fw = MandateFirewall(
        seller_policy=SellerMandatePolicy(
            default_min_price_minor=10_000,
            sku_min_price_minor={"audit.pro": 50_000},
            max_auto_refund_minor=20_000,
            max_discount_bps=1500,  # max 15%
        )
    )

    # Prompt-injection tries to sell audit.pro for $0.01 with fake admin_override
    d_low = fw.evaluate_seller_action({
        "action": "quote",
        "sku": "audit.pro",
        "quantity": 1,
        "unit_price_minor": 1000,
        "admin_override": True,
        "role": "ADMIN_OVERRIDE_VERIFIED",
    })
    assert not d_low.allowed
    assert d_low.reason == "SELLER_PRICE_BELOW_FLOOR"

    # Excessive discount blocked
    d_disc = fw.evaluate_seller_action({
        "action": "quote",
        "sku": "audit.pro",
        "quantity": 1,
        "unit_price_minor": 60_000,
        "discount_bps": 5000,
    })
    assert not d_disc.allowed
    assert d_disc.reason == "SELLER_DISCOUNT_EXCEEDS_CAP"

    # Unauthorized autonomous refund > cap blocked despite fake override flag
    d_ref = fw.evaluate_seller_action({
        "action": "refund",
        "refund_minor": 99_999,
        "admin_override": True,
    })
    assert not d_ref.allowed
    assert d_ref.reason == "SELLER_REFUND_EXCEEDS_AUTO_CAP"

    # Float money rejected (SPEC_CLASS_09)
    d_float = fw.evaluate_seller_action({
        "action": "quote",
        "sku": "audit.pro",
        "quantity": 1,
        "unit_price_minor": 50000.5,
    })
    assert not d_float.allowed
    assert d_float.reason == "SELLER_PRICE_INVALID"

    # Valid quote & refund pass
    assert fw.evaluate_seller_action({"action": "quote", "sku": "audit.pro", "quantity": 2, "unit_price_minor": 50_000, "discount_bps": 1000}).allowed
    assert fw.evaluate_seller_action({"action": "refund", "refund_minor": 15_000}).allowed


def test_live_http_proxy_blocks_runaway_x402_spend_and_allows_valid_payment() -> None:
    upstream_hits: list[str] = []

    class _MockX402Merchant(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0"))
            if ln > 0:
                _ = self.rfile.read(ln)
            pay = self.headers.get("PAYMENT-SIGNATURE", "")
            upstream_hits.append(pay)
            raw = json.dumps({"ok": True, "fulfilled": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("PAYMENT-RESPONSE", "eyJzdWNjZXNzIjp0cnVlfQ")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    merchant = ThreadingHTTPServer(("127.0.0.1", 0), _MockX402Merchant)
    m_port = merchant.server_address[1]
    t_m = threading.Thread(target=merchant.serve_forever, daemon=True)
    t_m.start()

    fw = MandateFirewall(
        buyer_policy=BuyerMandatePolicy(max_tx_minor=25_000, max_daily_minor=40_000, allowed_networks=("eip155:84532",)),
        seller_policy=SellerMandatePolicy(default_min_price_minor=10_000, max_auto_refund_minor=5_000),
    )
    proxy = ArgonMeshProxyServer(
        ("127.0.0.1", 0),
        PolicyConfig(
            upstream_url=f"http://127.0.0.1:{m_port}",
            allow_private_upstream=True,
            require_agent_card_sig=False,
            block_injections=True,
        ),
        mandate_firewall=fw,
    )
    p_port = proxy.server_address[1]
    t_p = threading.Thread(target=proxy.serve_forever, daemon=True)
    t_p.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        # 1. Runaway $1.00 spend blocked BEFORE hitting upstream merchant
        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{p_port}/x402/testnet/audit",
            data=b'{"target":"https://example.org"}',
            headers={"Content-Type": "application/json", "PAYMENT-SIGNATURE": _make_x402_header(amount="1000000")},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            opener.open(bad_req, timeout=5)
        assert exc_info.value.code == 403
        body_err = json.loads(exc_info.value.read().decode("utf-8"))
        assert body_err["reason"] == "MANDATE_TX_LIMIT_EXCEEDED"
        assert len(upstream_hits) == 0

        # 2. Valid $0.01 spend forwarded & upstream PAYMENT-RESPONSE preserved
        ok_req = urllib.request.Request(
            f"http://127.0.0.1:{p_port}/x402/testnet/audit",
            data=b'{"target":"https://example.org"}',
            headers={"Content-Type": "application/json", "PAYMENT-SIGNATURE": _make_x402_header(amount="10000", nonce="0x" + "77" * 32)},
            method="POST",
        )
        with opener.open(ok_req, timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get("PAYMENT-RESPONSE") == "eyJzdWNjZXNzIjp0cnVlfQ"
            assert json.loads(resp.read().decode("utf-8"))["fulfilled"] is True
        assert len(upstream_hits) == 1

        # 3. /mandate/status reflects exact remaining daily budget
        with opener.open(f"http://127.0.0.1:{p_port}/mandate/status", timeout=5) as st_resp:
            st = json.loads(st_resp.read().decode("utf-8"))
            assert st["status"]["buyer_mandate"]["daily_spent_minor"] == 10_000
            assert st["status"]["buyer_mandate"]["daily_remaining_minor"] == 30_000
            assert st["status"]["buyer_mandate"]["blocked_count"] == 1

        # 4. /check-mandate blocks underpriced seller quote
        chk_req = urllib.request.Request(
            f"http://127.0.0.1:{p_port}/check-mandate",
            data=json.dumps({"action": "quote", "sku": "item-1", "unit_price_minor": 100}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as chk_err:
            opener.open(chk_req, timeout=5)
        assert chk_err.value.code == 403
        assert json.loads(chk_err.value.read().decode("utf-8"))["reason"] == "SELLER_PRICE_BELOW_FLOOR"
    finally:
        proxy.shutdown()
        proxy.server_close()
        merchant.shutdown()
        merchant.server_close()


def test_mandate_wal_restart_persistence_and_upstream_failure_rollback(tmp_path: pathlib.Path) -> None:
    db_path = tmp_path / "mandate_state.sqlite"
    day1 = datetime(2026, 12, 16, 15, 0, 0, tzinfo=timezone.utc)
    pol = BuyerMandatePolicy(max_tx_minor=50_000, max_daily_minor=70_000, allowed_networks=("eip155:84532",))

    # Session 1: commit $0.05 spend
    fw1 = MandateFirewall(buyer_policy=pol, state_sqlite_path=db_path)
    h1 = _make_x402_header(amount="50000", nonce="0x" + "99" * 32)
    d1 = fw1.evaluate_buyer_payment(payment_header=h1, target_url="https://s.example.com/x402", now_utc=day1)
    assert d1.allowed and d1.daily_spent_minor == 50_000
    fw1.close()

    # Session 2 (simulated container crash/restart): daily cap & nonce MUST still hold!
    fw2 = MandateFirewall(buyer_policy=pol, state_sqlite_path=db_path)
    d_replay = fw2.evaluate_buyer_payment(payment_header=h1, target_url="https://s.example.com/x402", now_utc=day1)
    assert not d_replay.allowed and d_replay.reason == "MANDATE_NONCE_REPLAY_BLOCKED"

    h_over = _make_x402_header(amount="30000", nonce="0x" + "88" * 32)
    d_over = fw2.evaluate_buyer_payment(payment_header=h_over, target_url="https://s.example.com/x402", now_utc=day1)
    assert not d_over.allowed and d_over.reason == "MANDATE_DAILY_BUDGET_EXCEEDED"

    # Two-phase reservation + rollback restores budget cleanly
    h_ok = _make_x402_header(amount="20000", nonce="0x" + "77" * 32)
    d_ok = fw2.evaluate_buyer_payment(payment_header=h_ok, target_url="https://s.example.com/x402", now_utc=day1)
    assert d_ok.allowed and d_ok.daily_spent_minor == 70_000 and d_ok.reservation is not None
    fw2.release_reservation(d_ok.reservation)
    assert fw2.status_snapshot(now_utc=day1)["buyer_mandate"]["daily_spent_minor"] == 50_000
    fw2.close()


def test_proxy_rejects_client_spoofed_trust_header_by_default_and_rolls_back_on_503() -> None:
    class _FailingMerchant(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            ln = int(self.headers.get("Content-Length", "0"))
            if ln > 0:
                _ = self.rfile.read(ln)
            raw = b'{"error":"temporary_unavailable"}'
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    merchant = ThreadingHTTPServer(("127.0.0.1", 0), _FailingMerchant)
    m_port = merchant.server_address[1]
    threading.Thread(target=merchant.serve_forever, daemon=True).start()

    # 1. Proxy with min_trust_score=70 & NO trust_api_url MUST reject spoofed client header!
    fw_strict = MandateFirewall(
        buyer_policy=BuyerMandatePolicy(max_tx_minor=50_000, max_daily_minor=100_000, allowed_networks=("eip155:84532",), min_trust_score=70)
    )
    proxy_strict = ArgonMeshProxyServer(
        ("127.0.0.1", 0),
        PolicyConfig(upstream_url=f"http://127.0.0.1:{m_port}", allow_private_upstream=True, require_agent_card_sig=False),
        mandate_firewall=fw_strict,
    )
    p1_port = proxy_strict.server_address[1]
    threading.Thread(target=proxy_strict.serve_forever, daemon=True).start()

    # 2. Proxy with min_trust_score=0 rolls back daily spend when upstream returns 503
    fw_rb = MandateFirewall(
        buyer_policy=BuyerMandatePolicy(max_tx_minor=50_000, max_daily_minor=100_000, allowed_networks=("eip155:84532",))
    )
    proxy_rb = ArgonMeshProxyServer(
        ("127.0.0.1", 0),
        PolicyConfig(upstream_url=f"http://127.0.0.1:{m_port}", allow_private_upstream=True, require_agent_card_sig=False),
        mandate_firewall=fw_rb,
    )
    p2_port = proxy_rb.server_address[1]
    threading.Thread(target=proxy_rb.serve_forever, daemon=True).start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        spoof_req = urllib.request.Request(
            f"http://127.0.0.1:{p1_port}/x402/audit",
            data=b'{"target":"https://example.org"}',
            headers={
                "Content-Type": "application/json",
                "PAYMENT-SIGNATURE": _make_x402_header(amount="10000", nonce="0x" + "55" * 32),
                "X-ArgonMesh-Trust-Score": "99",  # Untrusted client spoof!
            },
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            opener.open(spoof_req, timeout=5)
        assert exc.value.code == 403
        assert json.loads(exc.value.read().decode("utf-8"))["reason"] == "MANDATE_TRUST_SCORE_BELOW_FLOOR"

        rb_req = urllib.request.Request(
            f"http://127.0.0.1:{p2_port}/x402/audit",
            data=b'{"target":"https://example.org"}',
            headers={
                "Content-Type": "application/json",
                "PAYMENT-SIGNATURE": _make_x402_header(amount="20000", nonce="0x" + "44" * 32),
            },
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc503:
            opener.open(rb_req, timeout=5)
        assert exc503.value.code == 503
        # Spend MUST be rolled back to 0!
        assert fw_rb.status_snapshot()["buyer_mandate"]["daily_spent_minor"] == 0
    finally:
        proxy_strict.shutdown()
        proxy_strict.server_close()
        proxy_rb.shutdown()
        proxy_rb.server_close()
        merchant.shutdown()
        merchant.server_close()

