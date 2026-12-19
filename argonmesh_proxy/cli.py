"""CLI for ArgonMesh Proxy — Self-Hosted Runtime Firewall for B2B, B2A & A2A."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .mandate import (
    BuyerMandatePolicy,
    MandateFirewall,
    SellerCircuitBreaker,
    SellerMandatePolicy,
    load_mandate_policies_from_file,
)
from .policy import DEFAULT_MAX_BODY_BYTES, PolicyConfig
from .server import ArgonMeshProxyServer


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argonmesh-proxy",
        description="Zero-dependency runtime firewall proxy for MCP & A2A agents (SSRF, tool-poisoning, x402 Mandate Caps, Hybrid PQC).",
    )
    p.add_argument("--version", action="version", version=f"argonmesh-proxy {__version__}")
    p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    p.add_argument("--upstream", default="", help="Default upstream A2A/MCP base URL")
    p.add_argument(
        "--allow-hosts",
        default="",
        help="Comma-separated egress domain allowlist (e.g. 'argonmesh.com,api.example.com')",
    )
    p.add_argument(
        "--require-agent-card",
        action="store_true",
        help="Fail-closed unless upstream serves cryptographically verified Ed25519/SLH-DSA AgentCard + JWKS",
    )
    p.add_argument(
        "--no-block-injections",
        action="store_true",
        help="Disable prompt-injection / tool-poisoning payload inspection",
    )
    p.add_argument(
        "--allow-private-upstream",
        action="store_true",
        help="Explicitly allow private/loopback upstream addresses (for local/VPC clusters only)",
    )
    p.add_argument(
        "--max-body-bytes",
        type=int,
        default=DEFAULT_MAX_BODY_BYTES,
        help=f"Maximum HTTP request body size in bytes (default: {DEFAULT_MAX_BODY_BYTES})",
    )
    p.add_argument("--audit-log", default="", help="Optional JSONL audit receipt log file path")

    # B2A2A2C Two-Way Mandate Firewall flags
    p.add_argument("--mandate-config", default="", help="Optional JSON file declaring buyer/seller mandate policies")
    p.add_argument("--mandate-state-db", default="", help="Optional SQLite WAL path to persist daily spend & nonces across restarts")
    p.add_argument("--max-tx-minor", type=int, default=None, help="Buyer x402 per-tx cap in integer minor units (e.g. 50000 = $0.05 USDC)")
    p.add_argument("--max-daily-minor", type=int, default=None, help="Buyer x402 UTC daily cap in integer minor units")
    p.add_argument(
        "--allowed-networks",
        default="eip155:8453,eip155:84532",
        help="Comma-separated CAIP-2 networks allowed for buyer x402 payments",
    )
    p.add_argument("--min-trust-score", type=int, default=0, help="Minimum server-verified peer trust score (0..100)")
    p.add_argument("--trust-api-url", default="", help="Authoritative /trust/score endpoint URL for server-side trust verification")
    p.add_argument("--seller-min-price-minor", type=int, default=None, help="Seller hard default minimum unit price floor")
    p.add_argument("--seller-max-auto-refund-minor", type=int, default=None, help="Seller autonomous refund ceiling")
    p.add_argument("--seller-max-discount-bps", type=int, default=0, help="Seller max discount basis points (0..10000)")

    # v1.2.0 Per-Seller Circuit Breaker / RPM, Cryptographic Quote-Lock & Auto-Notary flags
    p.add_argument("--seller-max-rpm", type=int, default=0, help="Per-seller sliding-window RPM limit (0 = unlimited)")
    p.add_argument("--circuit-failure-threshold", type=int, default=5, help="Consecutive 5xx/network failures before opening seller circuit")
    p.add_argument("--circuit-cooldown-sec", type=float, default=30.0, help="Seconds before open seller circuit enters half-open recovery")
    p.add_argument("--quote-jwks-file", default="", help="Path to trusted seller Ed25519 JWKS JSON file for X-ArgonMesh-Quote-Lock verification")
    p.add_argument(
        "--require-quote-lock",
        action="store_true",
        help="Fail-closed (HTTP 403 QUOTE_LOCK_REQUIRED) on x402 payment requests missing X-ArgonMesh-Quote-Lock",
    )
    p.add_argument(
        "--notary-url",
        default="",
        help="Optional Proof-of-Fulfillment Notary endpoint URL (e.g. https://a2a-live-node.khoap1220.workers.dev/notary/receipt)",
    )
    p.add_argument(
        "--buyer-agent-id",
        default="argonmesh-proxy",
        help="Buyer agent identifier included in auto-notarized argonmesh.fulfillment-receipt/1 payloads (default: argonmesh-proxy)",
    )
    # v1.3.0 Sliding Rolling-Window Cap, Per-Agent Refusal Loop Breaker & Client-Side 402 Offer Pinning
    p.add_argument(
        "--rolling-window-seconds",
        type=int,
        default=0,
        help="Sliding rolling-window budget horizon in seconds (e.g. 86400; 0 = legacy UTC calendar day)",
    )
    p.add_argument(
        "--max-refusals-per-window",
        type=int,
        default=0,
        help="Proxy-side per-agent refusal cap before fast-failing retry loops with HTTP 429 (0 = disabled)",
    )
    p.add_argument(
        "--refusal-window-seconds",
        type=int,
        default=60,
        help="Sliding window in seconds for per-agent refusal loop detection (default: 60)",
    )
    p.add_argument(
        "--pin-offer",
        action="store_true",
        help="Record initial HTTP 402 (resource, network, amount, payTo) offers and fail-closed on drift at paid retry",
    )
    p.add_argument(
        "--require-offer-pin",
        action="store_true",
        help="Strict fail-closed mode: reject paid retries without a prior pinned 402 offer (OFFER_PIN_REQUIRED)",
    )
    p.add_argument(
        "--offer-pin-ttl-sec",
        type=float,
        default=300.0,
        help="TTL in seconds for client-side pinned 402 offers (default: 300.0)",
    )
    return p


def build_mandate_firewall_from_args(args: argparse.Namespace) -> MandateFirewall | None:
    buyer: BuyerMandatePolicy | None = None
    seller: SellerMandatePolicy | None = None
    if getattr(args, "mandate_config", ""):
        buyer, seller = load_mandate_policies_from_file(args.mandate_config)

    if args.max_tx_minor is not None or args.max_daily_minor is not None:
        max_tx = args.max_tx_minor if args.max_tx_minor is not None else (args.max_daily_minor or 0)
        max_daily = args.max_daily_minor if args.max_daily_minor is not None else max_tx
        nets = tuple(x.strip() for x in str(args.allowed_networks).split(",") if x.strip())
        buyer = BuyerMandatePolicy(
            max_tx_minor=int(max_tx),
            max_daily_minor=int(max_daily),
            allowed_networks=nets,
            min_trust_score=int(args.min_trust_score),
            rolling_window_seconds=int(getattr(args, "rolling_window_seconds", 0) or 0),
            max_refusals_per_window=int(getattr(args, "max_refusals_per_window", 0) or 0),
            refusal_window_seconds=int(getattr(args, "refusal_window_seconds", 60) or 60),
        )

    if args.seller_min_price_minor is not None or args.seller_max_auto_refund_minor is not None:
        seller = SellerMandatePolicy(
            default_min_price_minor=int(args.seller_min_price_minor or 0),
            max_auto_refund_minor=int(args.seller_max_auto_refund_minor or 0),
            max_discount_bps=int(args.seller_max_discount_bps or 0),
        )

    if buyer is None and seller is None:
        return None
    return MandateFirewall(
        buyer_policy=buyer,
        seller_policy=seller,
        state_sqlite_path=(args.mandate_state_db or None),
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    allow_hosts = tuple(h.strip() for h in args.allow_hosts.split(",") if h.strip())
    cfg = PolicyConfig(
        upstream_url=args.upstream.strip(),
        allow_private_upstream=bool(args.allow_private_upstream),
        allow_hosts=allow_hosts,
        block_injections=not bool(args.no_block_injections),
        require_agent_card_sig=bool(args.require_agent_card),
        max_body_bytes=int(args.max_body_bytes),
    )
    fw = build_mandate_firewall_from_args(args)
    cb = SellerCircuitBreaker(
        max_rpm=int(args.seller_max_rpm),
        failure_threshold=int(args.circuit_failure_threshold),
        cooldown_sec=float(args.circuit_cooldown_sec),
    )
    srv = ArgonMeshProxyServer(
        (args.host, args.port),
        cfg,
        audit_log_path=args.audit_log or None,
        mandate_firewall=fw,
        trust_api_url=(args.trust_api_url or None),
        circuit_breaker=cb,
        quote_jwks_file=(args.quote_jwks_file or None),
        require_quote_lock=bool(args.require_quote_lock),
        notary_url=(args.notary_url or None),
        buyer_agent_id=str(args.buyer_agent_id or "argonmesh-proxy"),
        pin_offer=bool(args.pin_offer),
        require_offer_pin=bool(args.require_offer_pin),
        offer_pin_ttl_sec=float(args.offer_pin_ttl_sec),
    )
    print(
        f"argonmesh-proxy v{__version__} listening on http://{args.host}:{args.port} "
        f"(require_agent_card={cfg.require_agent_card_sig}, block_injections={cfg.block_injections}, "
        f"mandate_firewall={fw is not None}, require_quote_lock={srv.require_quote_lock}, "
        f"pin_offer={srv.pin_offer}, auto_notary={srv.notary_url is not None})",
        file=sys.stderr,
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if fw is not None:
            fw.close()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
