# ArgonMesh Proxy (`argonmesh-proxy` · `v1.3.0`)

AI agents with raw wallets have no spending cap — **`argonmesh-proxy v1.3.0`** sits outside the LLM to enforce hard `x402` per-tx & sliding rolling-window spend caps in SQLite WAL, per-agent refusal loop circuit breaking (`429 AGENT_REFUSAL_LOOP_LOCKED`), client-side `402` Offer Pinning (`--pin-offer`), Ed25519 Quote-Locks, seller price floors & hash-chained audit logs with **0 custody & 0 dependencies**.
Runs as a self-hosted HTTP reverse proxy (Python 3.10+ stdlib or Docker) across MCP Streamable HTTP, A2A JSON-RPC, and `x402 v2` traffic.

Part of the open, non-custodial **ArgonMesh** stack:
- **Discovery & Benchmarks:** [argonmesh/security-index](https://github.com/argonmesh/security-index) (`https://argonmesh.com/index/`)
- **CI/CD Conformance Gate, `x402` Prober & Signed Receipts (`v1.5.1`):** [argonmesh/argonmesh-gate](https://github.com/argonmesh/argonmesh-gate) (GitHub Marketplace + PyPI + SARIF 2.1.0)
- **Runtime Egress, Ingress & Two-Way Mandate Firewall (`v1.3.0`):** `argonmesh/argonmesh-proxy` (this repo · machine-readable agent adoption surface in [`AGENTS.md`](AGENTS.md) & [`agent/index.json`](agent/index.json))

## Capability Matrix

| Capability | Enforcement Mechanism | Scope / Guarantee |
|---|---|---|
| **Buyer Guard (`A2 -> C`)** | Integer minor-unit `--max-tx-minor`, sliding `--rolling-window-seconds` (`86400` prevents UTC midnight double-bursts, deterministic `reset_at_utc = oldest_charge_ts + window_sec`) or UTC `--max-daily-minor` in SQLite WAL (`--mandate-state-db`), 2-phase reserve/rollback on `5xx`/`402`, nonce replay lock, server trust lookup (`--trust-api-url`) | Blocks runaway spend & nonce replays fail-closed (`HTTP 403` with `retryable: false`, `max_tx_minor`, `reset_at_utc`) across restarts |
| **Per-Agent Refusal Loop Breaker (`v1.3.0`)** | Proxy-side per-agent refusal counter (`--max-refusals-per-window`, `--refusal-window-seconds`) keyed by `X-ArgonMesh-Agent-Id` / payer | Fast-fails runaway retry frameworks that ignore `403` JSON bodies with `HTTP 429 AGENT_REFUSAL_LOOP_LOCKED` + `Retry-After` without isolating healthy agents |
| **Client-Side `402` Offer Pinning (`v1.3.0`)** | Records `(resource, network, amount_minor, payTo)` SHA-256 pin from initial `402` (`X-ArgonMesh-Offer-Pin`) via `--pin-offer` / `--require-offer-pin` | Works with `100%` of third-party `x402` servers that do not yet sign Quote-Locks; blocks drifted/escalated retries (`HTTP 403 OFFER_PIN_DRIFT_DETECTED`) |
| **Seller Guard (`B -> A1`)** | Per-SKU integer price floors (`sku_min_price_minor`), max discount bps (`--seller-max-discount-bps`), auto-refund ceiling (`--seller-max-auto-refund-minor`) | Ignores prompt-injected admin override claims (`SPEC_CLASS_13`) |
| **Base / Multi-Chain (`x402 v2`)** | CAIP-2 `--allowed-networks` allowlist (default `eip155:8453,eip155:84532` — Base Mainnet/Sepolia, extensible to any EVM/Solana CAIP-2 ID) + `PAYMENT-SIGNATURE` / `X-PAYMENT` / `PAYMENT-RESPONSE` forwarding | Strictly integer atomic amounts (`SPEC_CLASS_09`, no floats) |
| **Quote-Lock, Circuit Breaker & Audit Chain** | RFC 8785 JCS + Ed25519 `X-ArgonMesh-Quote-Lock` (`--quote-jwks-file`, `--require-quote-lock`), per-seller RPM (`--seller-max-rpm` -> `429`) & failure circuit breaker (`503`), SHA-256 hash-chained `--audit-log` + `--notary-url` | Tamper-evident JSONL verified offline by `argonmesh-gate verify-audit-log` |
| **Machine-Readable Agent Surface (`v1.3.0`)** | [`AGENTS.md`](AGENTS.md) + [`agent/index.json`](agent/index.json) + drop-in templates + `python -B agent/verify_agent_surface.py --check` | Enables coding agents to open clean PR integrations without touching private keys |
| **Zero Custody & Zero Dependencies** | Pure Python 3.10+ standard library (RFC 8785 JCS, RFC 8032 Ed25519, NIST FIPS 205 SLH-DSA, SQLite WAL, DNS-pinned SSRF guard) | `dependencies = []` — clean-room auditable, `0` supply-chain packages, never holds keys |

## 3-Minute Drop-In Demo: Lock Your `x402` Buyer Agent & Protect Your Seller Agent (`v1.3.0`)

Run the zero-dependency runnable demo in [`examples/x402_mandate_demo.py`](examples/x402_mandate_demo.py) to observe **4 live policy decisions** offline:
1. Runaway AI spend (`$1.00` > `$0.05` per-tx cap) blocked fail-closed (`MANDATE_TX_LIMIT_EXCEEDED`)
2. Valid `x402` testnet spend (`$0.01` <= `$0.05` cap, trust score `95`) approved (`ALLOW_BUYER_MANDATE`)
3. Prompt-injected seller quote (`$0.001` < `$0.01` SKU floor, with `admin_override: True`) blocked fail-closed (`SELLER_PRICE_BELOW_FLOOR`)
4. Prompt-injected auto-refund (`$5.00` > `$0.02` auto-refund cap, with `role: ADMIN_OVERRIDE_VERIFIED`) blocked fail-closed (`SELLER_REFUND_EXCEEDS_AUTO_CAP`)

```bash
python -B examples/x402_mandate_demo.py
```

### Start Proxy with Persistent SQLite WAL Mandate Caps, Quote-Lock, Circuit Breaker & Auto-Notary

```bash
python -m argonmesh_proxy \
  --host 127.0.0.1 \
  --port 8080 \
  --upstream https://a2a-live-node.khoap1220.workers.dev \
  --allow-hosts a2a-live-node.khoap1220.workers.dev \
  --max-tx-minor 50000 \
  --max-daily-minor 500000 \
  --allowed-networks eip155:8453,eip155:84532 \
  --min-trust-score 70 \
  --trust-api-url https://a2a-live-node.khoap1220.workers.dev/trust/score \
  --seller-max-rpm 60 \
  --circuit-failure-threshold 5 \
  --circuit-cooldown-sec 30 \
  --quote-jwks-file ./seller-jwks.json \
  --require-quote-lock \
  --notary-url https://a2a-live-node.khoap1220.workers.dev/notary/receipt \
  --buyer-agent-id argonmesh-proxy \
  --mandate-state-db ./mandate-state.sqlite \
  --audit-log ./audit.jsonl
```

> Or pass `--mandate-config ./mandate.json` to configure both **Buyer Mandate (`A2 -> C`)** and **Seller Mandate (`B -> A1`: per-SKU integer price floors, max discount bps, max auto-refund cap)** in one JSON policy file.

## Live `x402` Base USDC Quickstart (5 Lines · Copy-Paste Runnable)

Call the live ArgonMesh `x402 v2` attestation node on **Base Mainnet (`eip155:8453`, `$0.02 USDC` per call)** — returns the live `402` payment challenge if `X402_PAYMENT_SIGNATURE` is unset, or `200` + deterministic RFC 8785 JCS attestation report once signed:

```python
import os, requests
ep = requests.get("https://a2a-live-node.khoap1220.workers.dev/x402/bazaar", timeout=15).json()["items"][0]["resource"]
hdr = {"PAYMENT-SIGNATURE": os.environ["X402_PAYMENT_SIGNATURE"]} if os.getenv("X402_PAYMENT_SIGNATURE") else {}
r = requests.post(ep, json={"targetUrl": "https://argonmesh.com/.well-known/agent-card.json"}, headers=hdr, timeout=15)
print(r.status_code, r.json())
```

**1-Command Live Challenge Test (`HTTP 402` + Base USDC EIP-3009 requirements):**

```bash
curl -sS -i -X POST https://a2a-live-node.khoap1220.workers.dev/x402/audit -H "Content-Type: application/json" -d '{"targetUrl":"https://argonmesh.com/.well-known/agent-card.json"}'
```

> Full `x402 v2` Bazaar discovery: `https://a2a-live-node.khoap1220.workers.dev/x402/bazaar` (`network: eip155:8453`, `amount: 20000` = `$0.02 USDC`, header: `PAYMENT-SIGNATURE`).

## What It Enforces at Runtime (Fail-Closed)

1. **DNS-Pinned SSRF & Redirect Egress Guard (`ssrf.py`, `server.py`)**: Blocks RFC 1918 private networks, loopback (`127.0.0.1`, `::1`), obfuscated hex/octal/integer IPv4 (`0xa9.0xfe.0xa9.0xfe`, `0177.0.0.1`), cloud metadata (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), non-HTTP(S) schemes, embedded credentials, DNS-rebinding TOCTOU (via TCP DNS pinning + TLS SNI), and unsafe `30x` redirect hops. Supports explicit `--allow-hosts` domain allowlisting.
2. **Linear `O(N)` Prompt-Injection & Tool-Poisoning Guard (`policy.py`)**: Inspects JSON-RPC payloads (`tools/call`, `message/send`, `tasks/send`) and AgentCard prose/unprotected JWS headers for `<IMPORTANT>` / `<system>` tool poisoning, system prompt overrides, spoofed admin directives (`[ADMIN_OVERRIDE_VERIFIED]`), sensitive file exfiltration (`/etc/passwd`, `~/.ssh/id_rsa`, AWS metadata), and `curl | sh` pipes.
3. **Cryptographic A2A AgentCard Verification (`crypto.py`, `policy.py`)**: Pure-Python **RFC 8785 JCS**, **RFC 8032 Ed25519**, and **NIST FIPS 205 SLH-DSA-SHA2-128f** verification against upstream `/.well-known/agent-card.json` + `/.well-known/jwks.json` with a 60-second bounded (128-entry) TTL verification cache. Rejects forged signatures, signature floods (`>16`), `alg:none`, `b64:false`, and protected/unprotected `jwk`/`jku`/`x5u`/`x5c` header injection.
4. **Two-Way Buyer & Seller Mandate Firewall (`mandate.py`, Non-Custodial)**:
   - **Buyer Guard (`A2 -> C`)**: Enforces integer minor-unit per-tx (`--max-tx-minor`) & daily (`--max-daily-minor`) spend caps, network/asset/seller allowlists, nonce replay prevention (evaluated before budget checks), crash-safe SQLite WAL persistence (`--mandate-state-db`), two-phase reserve + automatic rollback on upstream `5xx`/`402`/network errors, and authoritative server-side trust lookups (`--trust-api-url`, ignoring spoofed client `X-ArgonMesh-Trust-Score` headers by default).
   - **Seller Guard (`B -> A1`)**: Enforces per-SKU integer price floors (`sku_min_price_minor`), maximum discount bps, and automatic refund ceilings (`max_auto_refund_minor`) while ignoring prompt-injected admin override markers.
5. **Cryptographic Seller Quote-Lock Enforcement (`mandate.py`, `server.py`, `v1.2.0`)**: Verifies base64url-encoded `X-ArgonMesh-Quote-Lock` envelopes via RFC 8785 JCS + RFC 8032 Ed25519 against `--quote-jwks-file` (rejecting inline `jwk`/`jku`/`x5u`/`x5c` headers, `alg != EdDSA`, expired `expires_at_utc`, non-integer `total_price_minor`, or `spend_minor > total_price_minor`). With `--require-quote-lock`, missing headers on `x402` payments fail closed (`HTTP 403 QUOTE_LOCK_REQUIRED`).
6. **Per-Seller Sliding-Window RPM Limiter & Circuit Breaker (`mandate.py`, `server.py`, `v1.2.0`)**: Enforces per-seller RPM limits (`--seller-max-rpm` -> `HTTP 429 SELLER_RATE_LIMITED`) and automatic failure-streak circuit opening (`--circuit-failure-threshold`, `--circuit-cooldown-sec` -> `HTTP 503 SELLER_CIRCUIT_OPEN` with half-open probe recovery after cooldown), releasing reserved spend on blocks and exposing status via `/mandate/status` and `/metrics`.
7. **Tamper-Evident SHA-256 Hash-Chained JSONL Audit Log (`server.py`, `v1.2.0`)**: When `--audit-log <path>` is enabled, persists thread-safe hash-chained JSONL entries (`seq`, `prev_sha256`, `entry_sha256 = sha256(jcs_canonicalize(entry))`) that resume cleanly from the existing file tail across restarts and verify via `verify_audit_log_chain()`.
8. **Closed-Loop Auto-Notary Hook & `x402 v2`/MCP Header Forwarding (`server.py`, `v1.2.0`)**: Preserves `Authorization`, `PAYMENT-SIGNATURE`, `PAYMENT-REQUIRED`, `PAYMENT-RESPONSE`, `X-PAYMENT` (`x402` Base USDC), `X-ArgonMesh-Quote-Lock`, and `Mcp-*` (`Mcp-Session-Id`) headers. When `--notary-url` is configured, automatically POSTs an `argonmesh.fulfillment-receipt/1` payload (`request_sha256`, `response_sha256`, `sla_latency_ms`) with a bounded 3s non-fatal timeout after approved `x402` `HTTP 200` responses, attaching `X-ArgonMesh-Notary-Receipt-Id` and `X-ArgonMesh-Notary-Chain-Seq` on `HTTP 201`.

## Quickstart (Docker — `ghcr.io`)

```bash
docker run --rm -p 8080:8080 ghcr.io/argonmesh/argonmesh-proxy:latest \
  --upstream https://argonmesh.com \
  --allow-hosts argonmesh.com \
  --require-agent-card
```

## Quickstart (Python 3.10+, Zero Dependencies)

```bash
python -m argonmesh_proxy \
  --host 127.0.0.1 \
  --port 8080 \
  --upstream https://argonmesh.com \
  --allow-hosts argonmesh.com \
  --require-agent-card \
  --audit-log ./audit.jsonl
```

### Dry-Run Payload Inspection

```bash
curl -s -X POST http://127.0.0.1:8080/verify-payload \
  -H "Content-Type: application/json" \
  -H "X-ArgonMesh-Target: https://argonmesh.com/a2a" \
  -d '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"text":"hello"}}'
```

## Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness probe & active policy summary |
| `GET /mandate/status` | Live Buyer/Seller Mandate limits, daily spend, per-seller circuit breaker status, quote-lock & auto-notary posture |
| `GET /metrics` | Prometheus counters (`requests_total`, `blocked_total`, `ssrf_blocked_total`, `injection_blocked_total`, `signature_blocked_total`, `mandate_blocked_total`, `circuit_blocked_total`, `rate_limited_total`, `notarized_receipts_total`) |
| `POST /verify-payload` | Dry-run SSRF & prompt-injection inspection without forwarding |
| `POST /check-mandate` | Dry-run Buyer/Seller Mandate evaluation without forwarding |
| `POST /*` | Enforced reverse proxy to `--upstream` or `X-ArgonMesh-Target` |

## Security Policy

Please report vulnerabilities privately via [GitHub Security Advisories](https://github.com/argonmesh/argonmesh-proxy/security/advisories/new) or `security@argonmesh.com`.
