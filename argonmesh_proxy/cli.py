"""CLI for ArgonMesh Proxy — Self-Hosted Runtime Firewall for B2B, B2A & A2A."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .policy import DEFAULT_MAX_BODY_BYTES, PolicyConfig
from .server import ArgonMeshProxyServer


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="argonmesh-proxy",
        description="Zero-dependency runtime firewall proxy for MCP & A2A agents (SSRF, tool-poisoning, Hybrid PQC).",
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
    return p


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
    srv = ArgonMeshProxyServer((args.host, args.port), cfg, audit_log_path=args.audit_log or None)
    print(
        f"argonmesh-proxy v{__version__} listening on http://{args.host}:{args.port} "
        f"(require_agent_card={cfg.require_agent_card_sig}, block_injections={cfg.block_injections})",
        file=sys.stderr,
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
