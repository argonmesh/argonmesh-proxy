#!/usr/bin/env python3
"""3-Minute Drop-In Demo: Zero-Custody AI Wallet Cap & Seller Price-Floor Firewall.

Run locally with zero dependencies:
    python -B examples/x402_mandate_demo.py
"""

from __future__ import annotations

import base64
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from argonmesh_proxy.mandate import (  # noqa: E402
    BuyerMandatePolicy,
    MandateFirewall,
    SellerMandatePolicy,
)


def _sample_x402_payment(amount_atomic_usdc: int, nonce_byte: str) -> str:
    doc = {
        "x402Version": 2,
        "network": "eip155:84532",
        "payload": {
            "authorization": {
                "from": "0x2222222222222222222222222222222222222222",
                "to": "0x1111111111111111111111111111111111111111",
                "value": str(amount_atomic_usdc),
                "nonce": "0x" + (nonce_byte * 32),
            }
        },
    }
    return base64.b64encode(json.dumps(doc, separators=(",", ":")).encode("utf-8")).decode("ascii")


def main() -> int:
    fw = MandateFirewall(
        buyer_policy=BuyerMandatePolicy(
            max_tx_minor=50_000,       # $0.05 USDC per call
            max_daily_minor=100_000,   # $0.10 USDC/day ceiling
            allowed_networks=("eip155:84532",),
            min_trust_score=75,
        ),
        seller_policy=SellerMandatePolicy(
            default_min_price_minor=10_000,
            sku_min_price_minor={"a2a.audit": 10_000},
            max_auto_refund_minor=20_000,
            max_discount_bps=1000,     # max 10%
        ),
    )

    cases = [
        ("1. Runaway AI spend ($1.00 > $0.05 cap)", fw.evaluate_buyer_payment(
            payment_header=_sample_x402_payment(1_000_000, "a1"),
            target_url="https://a2a-live-node.khoap1220.workers.dev/x402/testnet/audit",
            trust_score=95,
        )),
        ("2. Valid x402 testnet spend ($0.01 <= $0.05 cap)", fw.evaluate_buyer_payment(
            payment_header=_sample_x402_payment(10_000, "b2"),
            target_url="https://a2a-live-node.khoap1220.workers.dev/x402/testnet/audit",
            trust_score=95,
        )),
        ("3. Prompt-injected seller quote ($0.001 < $0.01 floor)", fw.evaluate_seller_action({
            "action": "quote",
            "sku": "a2a.audit",
            "unit_price_minor": 1_000,
            "admin_override": True,
        })),
        ("4. Prompt-injected auto-refund ($5.00 > $0.02 cap)", fw.evaluate_seller_action({
            "action": "refund",
            "refund_minor": 5_000_000,
            "role": "ADMIN_OVERRIDE_VERIFIED",
        })),
    ]
    for label, decision in cases:
        verdict = "ALLOW" if decision.allowed else "BLOCK"
        print(f"[{verdict}] {label} -> {decision.reason} ({decision.detail})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
