"""Zero-dependency HTTP runtime firewall proxy server for B2B, B2A & A2A."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from . import __version__
from .policy import PolicyConfig, PolicyDecision, evaluate_request


class ProxyMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests_total = 0
        self.allowed_total = 0
        self.blocked_total = 0
        self.ssrf_blocked_total = 0
        self.injection_blocked_total = 0
        self.signature_blocked_total = 0

    def record(self, decision: PolicyDecision) -> None:
        with self._lock:
            self.requests_total += 1
            if decision.allowed:
                self.allowed_total += 1
            else:
                self.blocked_total += 1
                if decision.reason.startswith("SSRF_") or decision.reason.startswith("EGRESS_"):
                    self.ssrf_blocked_total += 1
                elif decision.reason.startswith("INJECTION_"):
                    self.injection_blocked_total += 1
                elif decision.reason.startswith("SIGNATURE_") or decision.reason.startswith("AGENT_CARD_"):
                    self.signature_blocked_total += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "requests_total": self.requests_total,
                "allowed_total": self.allowed_total,
                "blocked_total": self.blocked_total,
                "ssrf_blocked_total": self.ssrf_blocked_total,
                "injection_blocked_total": self.injection_blocked_total,
                "signature_blocked_total": self.signature_blocked_total,
            }

    def prometheus_text(self) -> str:
        s = self.snapshot()
        lines = [
            "# HELP argonmesh_proxy_requests_total Total evaluated requests",
            "# TYPE argonmesh_proxy_requests_total counter",
            f"argonmesh_proxy_requests_total {s['requests_total']}",
            f"argonmesh_proxy_allowed_total {s['allowed_total']}",
            f"argonmesh_proxy_blocked_total {s['blocked_total']}",
            f"argonmesh_proxy_ssrf_blocked_total {s['ssrf_blocked_total']}",
            f"argonmesh_proxy_injection_blocked_total {s['injection_blocked_total']}",
            f"argonmesh_proxy_signature_blocked_total {s['signature_blocked_total']}",
        ]
        return "\n".join(lines) + "\n"


def _urlopen_direct(req: urllib.request.Request, *, timeout: float, bypass_env_proxy: bool) -> Any:
    if bypass_env_proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _fetch_json_bounded(
    url: str,
    max_bytes: int = 1_048_576,
    timeout: float = 5.0,
    *,
    bypass_env_proxy: bool = False,
) -> dict[str, Any] | None:
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": f"ArgonMesh-Proxy/{__version__}"},
    )
    try:
        with _urlopen_direct(req, timeout=timeout, bypass_env_proxy=bypass_env_proxy) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                return None
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
    except Exception:
        return None


class ArgonMeshProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: PolicyConfig,
        audit_log_path: str | None = None,
    ) -> None:
        self.policy_config = config
        self.metrics = ProxyMetrics()
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None
        self._audit_lock = threading.Lock()
        super().__init__(server_address, _ArgonMeshProxyHandler)

    def write_audit(self, method: str, target_url: str, decision: PolicyDecision) -> None:
        if not self.audit_log_path:
            return
        entry = {
            "method": method,
            "target_url": target_url,
            **decision.to_dict(),
        }
        line = json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n"
        with self._audit_lock:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)


class _ArgonMeshProxyHandler(BaseHTTPRequestHandler):
    server: ArgonMeshProxyServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-ArgonMesh-Proxy", __version__)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_body_bounded(self) -> tuple[bytes | None, int]:
        cl_raw = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(cl_raw)
        except ValueError:
            return None, 400
        if length < 0:
            return None, 400
        if length > self.server.policy_config.max_body_bytes:
            return None, 413
        if length == 0:
            return b"", 200
        return self.rfile.read(length), 200

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "argonmesh-proxy",
                    "version": __version__,
                    "require_agent_card_sig": self.server.policy_config.require_agent_card_sig,
                    "block_injections": self.server.policy_config.block_injections,
                    "metrics": self.server.metrics.snapshot(),
                },
            )
            return
        if self.path == "/metrics":
            body = self.server.metrics.prometheus_text().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._handle_proxy("GET")

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/verify-payload":
            self._handle_verify_only()
            return
        self._handle_proxy("POST")

    def _handle_verify_only(self) -> None:
        body, status = self._read_body_bounded()
        if body is None:
            self._send_json(status, {"allowed": False, "reason": "INVALID_OR_OVERSIZED_BODY"})
            return
        target = self.headers.get("X-ArgonMesh-Target", self.server.policy_config.upstream_url).strip()
        decision = evaluate_request(
            target_url=target,
            payload_bytes=body,
            config=self.server.policy_config,
        )
        self.server.metrics.record(decision)
        self.server.write_audit("VERIFY", target, decision)
        self._send_json(
            decision.status_code,
            decision.to_dict(),
            extra_headers={
                "X-ArgonMesh-Decision": decision.reason,
                "X-ArgonMesh-Receipt": decision.receipt_sha256,
            },
        )

    def _handle_proxy(self, method: str) -> None:
        body, status = self._read_body_bounded()
        if body is None:
            self._send_json(status, {"allowed": False, "reason": "INVALID_OR_OVERSIZED_BODY"})
            return

        cfg = self.server.policy_config
        override_target = self.headers.get("X-ArgonMesh-Target", "").strip()
        if override_target:
            target_url = override_target
        elif cfg.upstream_url:
            target_url = urljoin(cfg.upstream_url.rstrip("/") + "/", self.path.lstrip("/"))
        else:
            self._send_json(400, {"allowed": False, "reason": "NO_UPSTREAM_OR_TARGET_CONFIGURED"})
            return

        agent_card = None
        jwks = None
        if cfg.require_agent_card_sig:
            base = target_url.split("://", 1)
            if len(base) == 2:
                origin = base[0] + "://" + base[1].split("/", 1)[0]
                agent_card = _fetch_json_bounded(
                    f"{origin}/.well-known/agent-card.json",
                    bypass_env_proxy=cfg.allow_private_upstream,
                )
                jwks = _fetch_json_bounded(
                    f"{origin}/.well-known/jwks.json",
                    bypass_env_proxy=cfg.allow_private_upstream,
                )

        decision = evaluate_request(
            target_url=target_url,
            payload_bytes=body,
            config=cfg,
            agent_card=agent_card,
            jwks=jwks,
        )
        self.server.metrics.record(decision)
        self.server.write_audit(method, target_url, decision)

        if not decision.allowed:
            self._send_json(
                decision.status_code,
                decision.to_dict(),
                extra_headers={
                    "X-ArgonMesh-Decision": decision.reason,
                    "X-ArgonMesh-Receipt": decision.receipt_sha256,
                },
            )
            return

        fwd_headers = {
            "User-Agent": f"ArgonMesh-Proxy/{__version__}",
            "X-ArgonMesh-Receipt": decision.receipt_sha256,
        }
        if self.headers.get("Content-Type"):
            fwd_headers["Content-Type"] = self.headers["Content-Type"]
        if self.headers.get("Accept"):
            fwd_headers["Accept"] = self.headers["Accept"]

        req = urllib.request.Request(target_url, data=body if method == "POST" else None, headers=fwd_headers, method=method)
        try:
            with _urlopen_direct(req, timeout=15, bypass_env_proxy=cfg.allow_private_upstream) as resp:
                resp_body = resp.read(cfg.max_body_bytes)
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("X-ArgonMesh-Decision", "ALLOW")
                self.send_header("X-ArgonMesh-Receipt", decision.receipt_sha256)
                self.end_headers()
                self.wfile.write(resp_body)
        except urllib.error.HTTPError as exc:
            err_body = exc.read(65536)
            self.send_response(exc.code)
            self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(err_body)))
            self.send_header("X-ArgonMesh-Decision", "ALLOW")
            self.send_header("X-ArgonMesh-Receipt", decision.receipt_sha256)
            self.end_headers()
            self.wfile.write(err_body)
        except Exception as exc:
            self._send_json(502, {"allowed": True, "reason": "UPSTREAM_UNREACHABLE", "detail": str(exc)})
