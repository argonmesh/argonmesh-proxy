"""Tests for argonmesh-proxy v1.3.0 upgrades:
1. Sliding rolling-window buyer budgets + deterministic reset_at_utc (oldest_charge_ts + window_sec) + SQLite WAL persistence.
2. Proxy-side per-agent refusal loop circuit breaker (HTTP 429 AGENT_REFUSAL_LOOP_LOCKED + Retry-After).
3. Enriched 403 refusal payloads (retryable: false, max_tx_minor, reset_at_utc).
4. Client-side 402 Offer Pinning (OfferPinStore, --pin-offer, --require-offer-pin) live HTTP flow.
"""

from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from argonmesh_proxy.cli import build_mandate_firewall_from_args, build_parser
from argonmesh_proxy.mandate import (
    BuyerMandatePolicy,
    MandateFirewall,
    OfferPinStore,
    extract_x402_402_offers,
    load_mandate_policies_from_file,
)
from argonmesh_proxy.policy import PolicyConfig
from argonmesh_proxy.server import ArgonMeshProxyServer


def _make_x402_hdr(amount: int, *, nonce: str = "n1", network: str = "eip155:84532", pay_to: str = "0xSellerA", payer: str = "0xAgent1") -> str:
    payload = {
        "x402Version": 2,
        "network": network,
        "accepted": {"network": network, "amount": str(amount), "payTo": pay_to},
        "payload": {
            "authorization": {
                "from": payer,
                "to": pay_to,
                "value": str(amount),
                "nonce": nonce,
            }
        },
    }
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


def test_rolling_window_blocks_utc_midnight_double_burst_and_persists_wal(tmp_path: Path) -> None:
    db_path = tmp_path / "mandate_rolling.db"
    pol = BuyerMandatePolicy(
        max_tx_minor=80_000,
        max_daily_minor=100_000,
        rolling_window_seconds=86_400,
    )
    fw = MandateFirewall(buyer_policy=pol, state_sqlite_path=db_path)

    t1 = datetime(2026, 12, 18, 23, 59, 0, tzinfo=timezone.utc)
    d1 = fw.evaluate_buyer_payment(
        payment_header=_make_x402_hdr(80_000, nonce="roll-1"),
        target_url="https://api.seller.example/pay",
        now_utc=t1,
    )
    assert d1.allowed is True
    assert d1.daily_spent_minor == 80_000
    assert d1.reset_at_utc == "2026-12-19T23:59:00Z"

    # Two minutes later across UTC midnight: legacy calendar-day cap would reset to 0,
    # but rolling 86400s window MUST block the double-burst and emit deterministic reset_at_utc.
    t2 = datetime(2026, 12, 19, 0, 1, 0, tzinfo=timezone.utc)
    d2 = fw.evaluate_buyer_payment(
        payment_header=_make_x402_hdr(80_000, nonce="roll-2"),
        target_url="https://api.seller.example/pay",
        now_utc=t2,
    )
    assert d2.allowed is False
    assert d2.status_code == 403
    assert d2.reason == "MANDATE_DAILY_BUDGET_EXCEEDED"
    body2 = d2.to_dict()
    assert body2["retryable"] is False
    assert body2["max_tx_minor"] == 80_000
    assert body2["reset_at_utc"] == "2026-12-19T23:59:00Z"

    # Restart proxy from SQLite WAL: rolling spend must still block before expiry
    fw.close()
    fw2 = MandateFirewall(buyer_policy=pol, state_sqlite_path=db_path)
    try:
        d3 = fw2.evaluate_buyer_payment(
            payment_header=_make_x402_hdr(80_000, nonce="roll-3"),
            target_url="https://api.seller.example/pay",
            now_utc=t2 + timedelta(hours=12),
        )
        assert d3.allowed is False
        assert d3.reason == "MANDATE_DAILY_BUDGET_EXCEEDED"
        assert d3.reset_at_utc == "2026-12-19T23:59:00Z"

        # One second after oldest charge falls out of the 86400s window: spend is allowed again
        t_after = datetime(2026, 12, 19, 23, 59, 1, tzinfo=timezone.utc)
        d4 = fw2.evaluate_buyer_payment(
            payment_header=_make_x402_hdr(80_000, nonce="roll-4"),
            target_url="https://api.seller.example/pay",
            now_utc=t_after,
        )
        assert d4.allowed is True
        assert d4.daily_spent_minor == 80_000
        assert d4.reset_at_utc == "2026-12-20T23:59:01Z"

        # Two-phase reservation rollback must also release rolling spend in memory + SQLite
        fw2.release_reservation(d4.reservation)
        snap = fw2.status_snapshot(now_utc=t_after)
        assert snap["buyer_mandate"]["window_mode"] == "rolling"
        assert snap["buyer_mandate"]["daily_spent_minor"] == 0
        assert snap["buyer_mandate"]["reset_at_utc"] is None
    finally:
        fw2.close()


def test_per_agent_refusal_loop_circuit_breaker_isolates_looping_agent() -> None:
    pol = BuyerMandatePolicy(
        max_tx_minor=50_000,
        max_daily_minor=500_000,
        max_refusals_per_window=3,
        refusal_window_seconds=60,
    )
    fw = MandateFirewall(buyer_policy=pol)
    t0 = datetime(2026, 12, 19, 2, 0, 0, tzinfo=timezone.utc)

    # First 3 over-cap attempts return 403 with retryable=False + max_tx_minor + reset_at_utc
    for idx in range(3):
        dec = fw.evaluate_buyer_payment(
            payment_header=_make_x402_hdr(99_000, nonce=f"bad-{idx}"),
            target_url="https://api.seller.example/pay",
            now_utc=t0 + timedelta(seconds=idx),
            agent_id="loop-agent",
        )
        assert dec.allowed is False
        assert dec.status_code == 403
        assert dec.reason == "MANDATE_TX_LIMIT_EXCEEDED"
        assert dec.retryable is False
        assert dec.max_tx_minor == 50_000
        assert dec.reset_at_utc == "2026-12-20T00:00:00Z"

    # 4th attempt within 60s hits proxy-side refusal breaker -> 429 AGENT_REFUSAL_LOOP_LOCKED
    locked = fw.evaluate_buyer_payment(
        payment_header=_make_x402_hdr(10_000, nonce="good-but-locked"),
        target_url="https://api.seller.example/pay",
        now_utc=t0 + timedelta(seconds=10),
        agent_id="loop-agent",
    )
    assert locked.allowed is False
    assert locked.status_code == 429
    assert locked.reason == "AGENT_REFUSAL_LOOP_LOCKED"
    assert locked.retryable is False
    assert locked.retry_after_sec is not None and locked.retry_after_sec >= 49.0
    assert locked.reset_at_utc == "2026-12-19T02:01:00Z"

    # Independent healthy agent is completely unaffected
    healthy = fw.evaluate_buyer_payment(
        payment_header=_make_x402_hdr(10_000, nonce="healthy-1", payer="0xAgent2"),
        target_url="https://api.seller.example/pay",
        now_utc=t0 + timedelta(seconds=10),
        agent_id="healthy-agent",
    )
    assert healthy.allowed is True
    assert healthy.status_code == 200

    # After 61s window expires, loop-agent unlocks
    unlocked = fw.evaluate_buyer_payment(
        payment_header=_make_x402_hdr(10_000, nonce="after-cooldown"),
        target_url="https://api.seller.example/pay",
        now_utc=t0 + timedelta(seconds=61),
        agent_id="loop-agent",
    )
    assert unlocked.allowed is True


def test_offer_pin_store_unit_ttl_and_drift_detection() -> None:
    now_box = [1000.0]
    store = OfferPinStore(ttl_sec=60.0, clock=lambda: now_box[0])
    req_hdr = base64.b64encode(
        json.dumps(
            {
                "x402Version": 2,
                "accepts": [
                    {"network": "eip155:84532", "amount": "50000", "payTo": "0xSellerA"},
                ],
            }
        ).encode("utf-8")
    ).decode("ascii")
    offers = extract_x402_402_offers({"PAYMENT-REQUIRED": req_hdr}, b"")
    assert offers == [{"network": "eip155:84532", "amount_minor": 50_000, "pay_to": "0xsellera"}]

    pin_sha = store.record_402_offers("https://api.seller.example/v1/query", offers)
    assert pin_sha and pin_sha.startswith("sha256:")

    # Exact match passes
    ok = store.verify_paid_retry(
        resource_url="https://api.seller.example/v1/query",
        network="eip155:84532",
        pay_to="0xSellerA",
        amount_minor=50_000,
    )
    assert ok.allowed is True
    assert ok.reason == "ALLOW_OFFER_PIN_VERIFIED"
    assert ok.receipt_sha256 == pin_sha

    # Price escalation blocked
    drift_price = store.verify_paid_retry(
        resource_url="https://api.seller.example/v1/query",
        network="eip155:84532",
        pay_to="0xSellerA",
        amount_minor=50_001,
    )
    assert drift_price.allowed is False
    assert drift_price.status_code == 403
    assert drift_price.reason == "OFFER_PIN_DRIFT_DETECTED"
    assert drift_price.retryable is False

    # Payee swap blocked
    drift_payee = store.verify_paid_retry(
        resource_url="https://api.seller.example/v1/query",
        network="eip155:84532",
        pay_to="0xAttacker",
        amount_minor=50_000,
    )
    assert drift_payee.allowed is False
    assert drift_payee.reason == "OFFER_PIN_DRIFT_DETECTED"

    # After TTL expires, require_prior_pin=True blocks with OFFER_PIN_REQUIRED
    now_box[0] = 1061.0
    expired = store.verify_paid_retry(
        resource_url="https://api.seller.example/v1/query",
        network="eip155:84532",
        pay_to="0xSellerA",
        amount_minor=50_000,
        require_prior_pin=True,
    )
    assert expired.allowed is False
    assert expired.reason == "OFFER_PIN_REQUIRED"


def test_live_proxy_offer_pinning_and_refusal_loop_http_flow() -> None:
    paid_hits = [0]

    class _MockX402Merchant(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            pay_hdr = self.headers.get("PAYMENT-SIGNATURE") or ""
            if not pay_hdr:
                offer = base64.b64encode(
                    json.dumps(
                        {
                            "x402Version": 2,
                            "accepts": [{"network": "eip155:84532", "amount": "50000", "payTo": "0xSellerA"}],
                        }
                    ).encode("utf-8")
                ).decode("ascii")
                body = b'{"error":"payment_required"}'
                self.send_response(402)
                self.send_header("Content-Type", "application/json")
                self.send_header("PAYMENT-REQUIRED", offer)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            paid_hits[0] += 1
            body = b'{"ok":true,"delivered":"report"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    merchant = ThreadingHTTPServer(("127.0.0.1", 0), _MockX402Merchant)
    m_port = merchant.server_address[1]
    t_m = threading.Thread(target=merchant.serve_forever, daemon=True)
    t_m.start()

    fw = MandateFirewall(
        buyer_policy=BuyerMandatePolicy(
            max_tx_minor=100_000,
            max_daily_minor=200_000,
            rolling_window_seconds=86_400,
            max_refusals_per_window=2,
            refusal_window_seconds=60,
        )
    )
    proxy = ArgonMeshProxyServer(
        ("127.0.0.1", 0),
        PolicyConfig(
            upstream_url=f"http://127.0.0.1:{m_port}",
            allow_private_upstream=True,
            block_injections=True,
            require_agent_card_sig=False,
        ),
        mandate_firewall=fw,
        pin_offer=True,
    )
    p_port = proxy.server_address[1]
    t_p = threading.Thread(target=proxy.serve_forever, daemon=True)
    t_p.start()

    try:
        # 1. Initial unpaid call -> 402 with X-ArgonMesh-Offer-Pin
        req1 = urllib.request.Request(f"http://127.0.0.1:{p_port}/buy", data=b"{}", method="POST")
        try:
            urllib.request.urlopen(req1, timeout=5)
            raise AssertionError("Expected HTTP 402")
        except urllib.error.HTTPError as exc:
            assert exc.code == 402
            assert (exc.headers.get("X-ArgonMesh-Offer-Pin") or "").startswith("sha256:")

        # 2. Paid retry with drifted price (75000 > pinned 50000) -> blocked 403 OFFER_PIN_DRIFT_DETECTED
        req_drift = urllib.request.Request(
            f"http://127.0.0.1:{p_port}/buy",
            data=b"{}",
            headers={"PAYMENT-SIGNATURE": _make_x402_hdr(75_000, nonce="drift-1")},
            method="POST",
        )
        try:
            urllib.request.urlopen(req_drift, timeout=5)
            raise AssertionError("Expected HTTP 403 on offer drift")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
            assert exc.headers.get("X-ArgonMesh-Decision") == "OFFER_PIN_DRIFT_DETECTED"
            assert paid_hits[0] == 0

        # 3. Matching paid retry (50000 == pinned 50000) -> 200 OK
        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{p_port}/buy",
            data=b"{}",
            headers={"PAYMENT-SIGNATURE": _make_x402_hdr(50_000, nonce="ok-1")},
            method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            assert resp.status == 200
            assert paid_hits[0] == 1

        # 4. Runaway looping agent triggers 2x 403 refusals, then 3rd gets HTTP 429 + Retry-After
        for i in range(2):
            r_bad = urllib.request.Request(
                f"http://127.0.0.1:{p_port}/other",
                data=b"{}",
                headers={
                    "X-ArgonMesh-Agent-Id": "runaway-bot",
                    "PAYMENT-SIGNATURE": _make_x402_hdr(150_000, nonce=f"over-{i}"),
                },
                method="POST",
            )
            try:
                urllib.request.urlopen(r_bad, timeout=5)
                raise AssertionError("Expected 403")
            except urllib.error.HTTPError as exc:
                assert exc.code == 403

        r_locked = urllib.request.Request(
            f"http://127.0.0.1:{p_port}/other",
            data=b"{}",
            headers={
                "X-ArgonMesh-Agent-Id": "runaway-bot",
                "PAYMENT-SIGNATURE": _make_x402_hdr(10_000, nonce="locked-1"),
            },
            method="POST",
        )
        try:
            urllib.request.urlopen(r_locked, timeout=5)
            raise AssertionError("Expected 429 AGENT_REFUSAL_LOOP_LOCKED")
        except urllib.error.HTTPError as exc:
            assert exc.code == 429
            assert exc.headers.get("X-ArgonMesh-Decision") == "AGENT_REFUSAL_LOOP_LOCKED"
            assert int(exc.headers.get("Retry-After") or "0") >= 1

        # 5. /mandate/status reflects rolling window + offer pinning stats
        with urllib.request.urlopen(f"http://127.0.0.1:{p_port}/mandate/status", timeout=5) as sresp:
            st = json.loads(sresp.read().decode("utf-8"))
            assert st["status"]["buyer_mandate"]["window_mode"] == "rolling"
            assert st["status"]["buyer_mandate"]["refusal_loop_blocked_count"] == 1
            assert st["offer_pinning"]["enabled"] is True
            assert st["offer_pinning"]["verified_total"] == 1
            assert st["offer_pinning"]["blocked_total"] == 1
    finally:
        proxy.shutdown()
        proxy.server_close()
        merchant.shutdown()
        merchant.server_close()


def test_cli_and_json_config_parse_v130_flags(tmp_path: Path) -> None:
    cfg = tmp_path / "mandate.json"
    cfg.write_text(
        json.dumps(
            {
                "buyer": {
                    "max_tx_minor": 50_000,
                    "max_daily_minor": 500_000,
                    "rolling_window_seconds": 86_400,
                    "max_refusals_per_window": 4,
                    "refusal_window_seconds": 90,
                }
            }
        ),
        encoding="utf-8",
    )
    buyer, _ = load_mandate_policies_from_file(cfg)
    assert buyer is not None
    assert buyer.rolling_window_seconds == 86_400
    assert buyer.max_refusals_per_window == 4
    assert buyer.refusal_window_seconds == 90

    args = build_parser().parse_args([
        "--max-tx-minor", "25000",
        "--max-daily-minor", "100000",
        "--rolling-window-seconds", "3600",
        "--max-refusals-per-window", "5",
        "--refusal-window-seconds", "120",
        "--pin-offer",
        "--require-offer-pin",
        "--offer-pin-ttl-sec", "180",
    ])
    fw = build_mandate_firewall_from_args(args)
    assert fw is not None and fw.buyer_policy is not None
    assert fw.buyer_policy.rolling_window_seconds == 3600
    assert fw.buyer_policy.max_refusals_per_window == 5
    assert fw.buyer_policy.refusal_window_seconds == 120
    assert args.pin_offer is True
    assert args.require_offer_pin is True
    assert args.offer_pin_ttl_sec == 180.0


def test_agent_surface_verify_passes_cleanly() -> None:
    import importlib.util

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "verify_proxy_agent_surface",
        str(root / "agent" / "verify_agent_surface.py"),
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.verify_surface(root) == []
    assert mod.main(["--check"]) == 0

