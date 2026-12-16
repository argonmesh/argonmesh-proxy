# ArgonMesh Proxy (`argonmesh-proxy` · `v1.1.0`)

Zero-dependency, self-hosted **Runtime Firewall Proxy & Two-Way Mandate Guard** (`v1.1.0`) for **B2A2A2C, B2B, B2A & A2A** agent traffic (MCP Streamable HTTP, A2A JSON-RPC & `x402 v2`).

Part of the open, non-custodial **ArgonMesh** stack:
- **Discovery & Benchmarks:** [argonmesh/security-index](https://github.com/argonmesh/security-index) (`https://argonmesh.com/index/`)
- **CI/CD Conformance Gate & Signed Receipts (`v1.4.0`):** [argonmesh/argonmesh-gate](https://github.com/argonmesh/argonmesh-gate) (GitHub Marketplace + PyPI + SARIF 2.1.0)
- **Runtime Egress, Ingress & Two-Way Mandate Firewall (`v1.1.0`):** `argonmesh/argonmesh-proxy` (this repo)

## 3-Minute Drop-In Demo: Lock Your `x402` Buyer Agent & Protect Your Seller Agent (`v1.1.0`)

Run the zero-dependency runnable demo in [`examples/x402_mandate_demo.py`](examples/x402_mandate_demo.py) to observe **4 live scenarios** on localhost:
1. Approved `x402` payment (`$0.02` USDC) forwarded safely under buyer budget & nonce lock
2. Overspend (`$5.00` > `$0.50` per-tx cap) and replayed `x402` nonce blocked fail-closed (`HTTP 403`)
3. Upstream `502` / `402` failure automatically rolling back reserved daily spend (2-phase budget accounting)
4. Prompt-injected seller price-floor violation (`$0.01` vs `$1.00` SKU floor) blocked fail-closed (`HTTP 403`)

```bash
python -B examples/x402_mandate_demo.py
```

### Start Proxy with Persistent SQLite WAL Mandate Caps & Server-Side Trust Lookup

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
4. **Two-Way Buyer & Seller Mandate Firewall (`mandate.py`, `v1.1.0`, Non-Custodial)**:
   - **Buyer Guard (`A2 -> C`)**: Enforces integer minor-unit per-tx (`--max-tx-minor`) & daily (`--max-daily-minor`) spend caps, network/asset/seller allowlists, nonce replay prevention (evaluated before budget checks), crash-safe SQLite WAL persistence (`--mandate-state-db`), two-phase reserve + automatic rollback on upstream `5xx`/`402`/network errors, and authoritative server-side trust lookups (`--trust-api-url`, ignoring spoofed client `X-ArgonMesh-Trust-Score` headers by default).
   - **Seller Guard (`B -> A1`)**: Enforces per-SKU integer price floors (`min_price_by_sku`), maximum discount bps, and automatic refund ceilings (`max_auto_refund_minor`) while ignoring prompt-injected admin override markers.
5. **End-to-End `x402 v2` & MCP Header Forwarding + Deterministic Audit Receipts**: Preserves `Authorization`, `PAYMENT-SIGNATURE`, `PAYMENT-REQUIRED`, `PAYMENT-RESPONSE`, `X-PAYMENT` (`x402` Base USDC), and `Mcp-*` (`Mcp-Session-Id`) headers while emitting `X-ArgonMesh-Decision`, `X-ArgonMesh-Receipt` (`sha256:...`), optional JSONL audit logs (`--audit-log`), `/healthz`, `/mandate/status`, and `/metrics`.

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
| `GET /mandate/status` | Live Buyer/Seller Mandate limits, daily spend & replay nonce count |
| `GET /metrics` | Prometheus counters (`requests_total`, `blocked_total`, `ssrf_blocked_total`, `injection_blocked_total`, `signature_blocked_total`, `mandate_blocked_total`) |
| `POST /verify-payload` | Dry-run SSRF & prompt-injection inspection without forwarding |
| `POST /check-mandate` | Dry-run Buyer/Seller Mandate evaluation without forwarding |
| `POST /*` | Enforced reverse proxy to `--upstream` or `X-ArgonMesh-Target` |

## Security Policy

Please report vulnerabilities privately via [GitHub Security Advisories](https://github.com/argonmesh/argonmesh-proxy/security/advisories/new) or `security@argonmesh.com`.
