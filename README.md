# ArgonMesh Proxy (`argonmesh-proxy` · `v1.0.1`)

Zero-dependency, self-hosted **Runtime Firewall Proxy** (`v1.0.1`) for **B2B, B2A & A2A** agent traffic (MCP Streamable HTTP & A2A JSON-RPC).

Part of the open **ArgonMesh** stack:
- **Discovery & Benchmarks:** [argonmesh/security-index](https://github.com/argonmesh/security-index) (`https://argonmesh.com/index/`)
- **CI/CD Conformance Gate (`v1.3.1`):** [argonmesh/argonmesh-gate](https://github.com/argonmesh/argonmesh-gate) (GitHub Marketplace + PyPI + SARIF 2.1.0)
- **Runtime Egress & Ingress Firewall (`v1.0.1`):** `argonmesh/argonmesh-proxy` (this repo)

## What It Enforces at Runtime (Fail-Closed)

1. **DNS-Pinned SSRF & Redirect Egress Guard (`ssrf.py`, `server.py`)**: Blocks RFC 1918 private networks, loopback (`127.0.0.1`, `::1`), obfuscated hex/octal/integer IPv4 (`0xa9.0xfe.0xa9.0xfe`, `0177.0.0.1`), cloud metadata (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), non-HTTP(S) schemes, embedded credentials, DNS-rebinding TOCTOU (via TCP DNS pinning + TLS SNI), and unsafe `30x` redirect hops. Supports explicit `--allow-hosts` domain allowlisting.
2. **Linear `O(N)` Prompt-Injection & Tool-Poisoning Guard (`policy.py`)**: Inspects JSON-RPC payloads (`tools/call`, `message/send`, `tasks/send`) and AgentCard prose/unprotected JWS headers for `<IMPORTANT>` / `<system>` tool poisoning, system prompt overrides, spoofed admin directives (`[ADMIN_OVERRIDE_VERIFIED]`), sensitive file exfiltration (`/etc/passwd`, `~/.ssh/id_rsa`, AWS metadata), and `curl | sh` pipes.
3. **Cryptographic A2A AgentCard Verification (`crypto.py`, `policy.py`)**: Pure-Python **RFC 8785 JCS**, **RFC 8032 Ed25519**, and **NIST FIPS 205 SLH-DSA-SHA2-128f** verification against upstream `/.well-known/agent-card.json` + `/.well-known/jwks.json` with a 60-second bounded (128-entry) TTL verification cache. Rejects forged signatures, signature floods (`>16`), `alg:none`, `b64:false`, and protected/unprotected `jwk`/`jku`/`x5u`/`x5c` header injection.
4. **End-to-End `x402` & MCP Header Forwarding + Deterministic Audit Receipts**: Preserves `Authorization`, `X-PAYMENT` (`x402` Base USDC), and `Mcp-*` (`Mcp-Session-Id`) headers while emitting `X-ArgonMesh-Decision`, `X-ArgonMesh-Receipt` (`sha256:...`), optional JSONL audit logs (`--audit-log`), `/healthz`, and `/metrics`.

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

## Calling Gated `x402` Base USDC Endpoints (5-Line Client Snippets)

ArgonMesh exposes live Base Mainnet (`eip155:8453`, `$0.02 USDC` per call) verification & attestation services via the open **`x402` Bazaar** (`https://a2a-live-node.khoap1220.workers.dev/x402/bazaar`):

```python
# Python (5 lines — stdlib only: discover x402 payment requirements, then pass signed X-PAYMENT)
import json, urllib.request
bazaar = json.loads(urllib.request.urlopen("https://a2a-live-node.khoap1220.workers.dev/x402/bazaar").read())
endpoint = bazaar["items"][0]["resource"]  # e.g. /x402/signals/verify ($0.02 Base USDC)
req = urllib.request.Request(endpoint, data=b'{"target":"https://argonmesh.com/.well-known/agent-card.json"}', headers={"Content-Type": "application/json", "X-PAYMENT": "<base64-x402-usdc-payload>"})
print(urllib.request.urlopen(req).read().decode())
```

```typescript
// TypeScript (5 lines — fetch + @coinbase/x402 or signed EIP-3009 USDC authorization)
const bazaar = await fetch("https://a2a-live-node.khoap1220.workers.dev/x402/bazaar").then(r => r.json());
const res = await fetch(bazaar.items[0].resource, {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-PAYMENT": process.env.X402_SIGNED_PAYMENT! },
  body: JSON.stringify({ target: "https://argonmesh.com/.well-known/agent-card.json" }),
});
console.log(await res.json());
```

## Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness probe & active policy summary |
| `GET /metrics` | Prometheus counters (`requests_total`, `blocked_total`, `ssrf_blocked_total`, `injection_blocked_total`, `signature_blocked_total`) |
| `POST /verify-payload` | Dry-run policy & SSRF inspection without forwarding |
| `POST /*` | Enforced reverse proxy to `--upstream` or `X-ArgonMesh-Target` |

## Security Policy

Please report vulnerabilities privately via [GitHub Security Advisories](https://github.com/argonmesh/argonmesh-proxy/security/advisories/new) or `security@argonmesh.com`.
