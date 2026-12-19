# AGENTS.md — Machine-Readable Adoption Entry Point (`argonmesh-proxy`)

This repository ships `argonmesh-proxy`, a zero-dependency, non-custodial runtime HTTP firewall for MCP, A2A, and `x402` agents.

## Machine-Readable Index

- Canonical catalog: [`agent/index.json`](agent/index.json)
- Starter policy template: [`agent/templates/mandate-policy.json`](agent/templates/mandate-policy.json)
- Drop-in sidecar template: [`agent/templates/docker-compose.argonmesh-proxy.yml`](agent/templates/docker-compose.argonmesh-proxy.yml)
- Integrity check (run in CI): `python -B agent/verify_agent_surface.py --check`

## Consent & Safety Contract for Coding Agents

1. **Non-Custodial Boundary:** Never inspect, copy, or commit private keys, seed phrases, or wallet credentials into `mandate-policy.json` or compose files.
2. **Pull-Request-Only Integration:** When integrating `argonmesh-proxy` into a user's repository, open a draft or reviewable pull request adding the sidecar/policy template and explain the exact spending caps (`max_tx_minor`, `max_daily_minor`, `rolling_window_seconds`, `max_refusals_per_window`, `--pin-offer`) in the PR description.
3. **Human Merge Gate:** Never auto-merge (`--auto` forbidden) or alter production payment keys without explicit operator approval.
4. **Integer Minor Units Only:** All monetary limits (`max_tx_minor`, `max_daily_minor`, `default_min_price_minor`, `max_auto_refund_minor`) MUST be non-negative integers (never IEEE-754 floats).
