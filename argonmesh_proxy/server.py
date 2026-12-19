"""Zero-dependency HTTP runtime firewall proxy server for B2B, B2A & A2A."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import math
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from . import __version__
from .crypto import jcs_canonicalize
from .mandate import (
    MandateDecision,
    MandateFirewall,
    OfferPinStore,
    SellerCircuitBreaker,
    SpendReservation,
    extract_x402_402_offers,
    extract_x402_spend_fields,
    parse_quote_lock_header,
    parse_x402_payment_header,
    verify_quote_lock_envelope,
)
from .policy import PolicyConfig, PolicyDecision, evaluate_request, verify_agent_card_signatures
from .ssrf import validate_egress_url_with_pin

CARD_CACHE_TTL_SEC = 60.0
CARD_CACHE_MAX_ENTRIES = 128
AUDIT_GENESIS_SHA256 = "sha256:" + ("0" * 64)
_SHA256_PREF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    "x-argonmesh-target",
})

_FORWARDED_REQ_EXACT_HEADERS = frozenset({
    "content-type",
    "accept",
    "authorization",
    "x-payment",
    "payment-signature",
    "x-argonmesh-quote-lock",
    "last-event-id",
})


class _BlockedRedirectError(urllib.error.URLError):
    """Raised when an upstream 30x redirect violates SSRF or host allowlist policy."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.block_reason = reason


class ProxyMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests_total = 0
        self.allowed_total = 0
        self.blocked_total = 0
        self.ssrf_blocked_total = 0
        self.injection_blocked_total = 0
        self.signature_blocked_total = 0
        self.mandate_blocked_total = 0
        self.circuit_blocked_total = 0
        self.rate_limited_total = 0
        self.notarized_receipts_total = 0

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

    def record_mandate_block(self) -> None:
        with self._lock:
            self.requests_total += 1
            self.blocked_total += 1
            self.mandate_blocked_total += 1

    def record_circuit_block(self) -> None:
        with self._lock:
            self.requests_total += 1
            self.blocked_total += 1
            self.circuit_blocked_total += 1

    def record_rate_limit_block(self) -> None:
        with self._lock:
            self.requests_total += 1
            self.blocked_total += 1
            self.rate_limited_total += 1

    def record_notarized_receipt(self) -> None:
        with self._lock:
            self.notarized_receipts_total += 1

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "requests_total": self.requests_total,
                "allowed_total": self.allowed_total,
                "blocked_total": self.blocked_total,
                "ssrf_blocked_total": self.ssrf_blocked_total,
                "injection_blocked_total": self.injection_blocked_total,
                "signature_blocked_total": self.signature_blocked_total,
                "mandate_blocked_total": self.mandate_blocked_total,
                "circuit_blocked_total": self.circuit_blocked_total,
                "rate_limited_total": self.rate_limited_total,
                "notarized_receipts_total": self.notarized_receipts_total,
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
            f"argonmesh_proxy_mandate_blocked_total {s['mandate_blocked_total']}",
            f"argonmesh_proxy_circuit_blocked_total {s['circuit_blocked_total']}",
            f"argonmesh_proxy_rate_limited_total {s['rate_limited_total']}",
            f"argonmesh_proxy_notarized_receipts_total {s['notarized_receipts_total']}",
        ]
        return "\n".join(lines) + "\n"


def verify_audit_log_chain(audit_log_path: str | Path) -> tuple[bool, dict[str, Any]]:
    """Deterministically verify tamper-evident SHA-256 hash chain over a JSONL audit log."""
    path = Path(audit_log_path)
    if not path.exists():
        return False, {"valid": False, "entries": 0, "reason": "AUDIT_LOG_NOT_FOUND"}

    prev_hash = AUDIT_GENESIS_SHA256
    entries = 0
    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        return False, {"valid": False, "entries": 0, "reason": f"AUDIT_LOG_READ_ERROR:{exc}"}

    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line:
            continue
        expected_seq = entries + 1
        try:
            obj = json.loads(line)
        except Exception:
            return False, {
                "valid": False,
                "entries": entries,
                "broken_at_seq": expected_seq,
                "reason": "MALFORMED_JSON_LINE",
            }
        if not isinstance(obj, dict):
            return False, {
                "valid": False,
                "entries": entries,
                "broken_at_seq": expected_seq,
                "reason": "ENTRY_NOT_OBJECT",
            }
        seq = obj.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != expected_seq:
            return False, {
                "valid": False,
                "entries": entries,
                "broken_at_seq": expected_seq,
                "reason": f"SEQ_MISMATCH:got={seq!r},expected={expected_seq}",
            }
        got_prev = obj.get("prev_sha256")
        if not isinstance(got_prev, str) or not hmac.compare_digest(got_prev, prev_hash):
            return False, {
                "valid": False,
                "entries": entries,
                "broken_at_seq": expected_seq,
                "reason": "PREV_SHA256_MISMATCH",
            }
        got_entry_hash = obj.get("entry_sha256")
        if not isinstance(got_entry_hash, str) or not _SHA256_PREF_RE.match(got_entry_hash):
            return False, {
                "valid": False,
                "entries": entries,
                "broken_at_seq": expected_seq,
                "reason": "ENTRY_SHA256_INVALID",
            }
        unsigned_entry = {k: v for k, v in obj.items() if k != "entry_sha256"}
        expected_hash = "sha256:" + hashlib.sha256(jcs_canonicalize(unsigned_entry)).hexdigest()
        if not hmac.compare_digest(got_entry_hash, expected_hash):
            return False, {
                "valid": False,
                "entries": entries,
                "broken_at_seq": expected_seq,
                "reason": "ENTRY_SHA256_TAMPERED",
            }
        prev_hash = got_entry_hash
        entries = expected_seq

    return True, {"valid": True, "entries": entries, "head_sha256": prev_hash}


def _extract_safe_origin(url: str) -> str | None:
    try:
        parsed = urlsplit(url.strip())
    except Exception:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or parsed.username or parsed.password:
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{port}" if port else host_fmt
    return f"{scheme}://{netloc}"


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        *args: Any,
        pinned_ips: dict[tuple[str, int], str] | None = None,
        config: PolicyConfig | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ips = pinned_ips if pinned_ips is not None else {}
        self._config = config

    def connect(self) -> None:
        clean_host = self.host.strip("[]").lower().rstrip(".")
        port = self.port or 80
        target_ip = self._pinned_ips.get((clean_host, port), "")
        if not target_ip and self._config is not None and not self._config.allow_private_upstream:
            ok, reason, target_ip = validate_egress_url_with_pin(
                f"http://{self.host}:{port}/",
                allow_private=self._config.allow_private_upstream,
                allow_hosts=self._config.allow_hosts,
            )
            if not ok or not target_ip:
                raise _BlockedRedirectError(reason)
            self._pinned_ips[(clean_host, port)] = target_ip

        connect_host = target_ip if target_ip else clean_host
        self.sock = socket.create_connection((connect_host, port), self.timeout, self.source_address)
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        *args: Any,
        pinned_ips: dict[tuple[str, int], str] | None = None,
        config: PolicyConfig | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(host, *args, **kwargs)
        self._pinned_ips = pinned_ips if pinned_ips is not None else {}
        self._config = config

    def connect(self) -> None:
        clean_host = self.host.strip("[]").lower().rstrip(".")
        port = self.port or 443
        target_ip = self._pinned_ips.get((clean_host, port), "")
        if not target_ip and self._config is not None and not self._config.allow_private_upstream:
            ok, reason, target_ip = validate_egress_url_with_pin(
                f"https://{self.host}:{port}/",
                allow_private=self._config.allow_private_upstream,
                allow_hosts=self._config.allow_hosts,
            )
            if not ok or not target_ip:
                raise _BlockedRedirectError(reason)
            self._pinned_ips[(clean_host, port)] = target_ip

        connect_host = target_ip if target_ip else clean_host
        raw_sock = socket.create_connection((connect_host, port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=clean_host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ips: dict[tuple[str, int], str], config: PolicyConfig) -> None:
        super().__init__()
        self._pinned_ips = pinned_ips
        self._config = config

    def http_open(self, req: urllib.request.Request):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPConnection(host, pinned_ips=self._pinned_ips, config=self._config, **kw),
            req,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, pinned_ips: dict[tuple[str, int], str], config: PolicyConfig) -> None:
        super().__init__(context=context)
        self._pinned_ips = pinned_ips
        self._config = config

    def https_open(self, req: urllib.request.Request):
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(host, pinned_ips=self._pinned_ips, config=self._config, **kw),
            req,
            context=self._context,
        )


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, pinned_ips: dict[tuple[str, int], str], config: PolicyConfig) -> None:
        super().__init__()
        self._pinned_ips = pinned_ips
        self._config = config

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urljoin(req.full_url, newurl)
        ok, reason, pinned_ip = validate_egress_url_with_pin(
            abs_url,
            allow_private=self._config.allow_private_upstream,
            allow_hosts=self._config.allow_hosts,
        )
        if not ok:
            raise _BlockedRedirectError(reason)
        parsed = urlsplit(abs_url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port or (443 if (parsed.scheme or "").lower() == "https" else 80)
        if host and pinned_ip:
            self._pinned_ips[(host, port)] = pinned_ip
        return super().redirect_request(req, fp, code, msg, headers, abs_url)


def _build_confined_opener(
    config: PolicyConfig,
    pinned_ips: dict[tuple[str, int], str],
) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler(pinned_ips=pinned_ips, config=config),
        _PinnedHTTPSHandler(context=ctx, pinned_ips=pinned_ips, config=config),
        _SafeRedirectHandler(pinned_ips=pinned_ips, config=config),
    )


def _fetch_json_bounded(
    url: str,
    *,
    config: PolicyConfig,
    pinned_ips: dict[tuple[str, int], str],
    max_bytes: int = 1_048_576,
    timeout: float = 5.0,
) -> dict[str, Any] | None:
    ok, _, pin = validate_egress_url_with_pin(
        url,
        allow_private=config.allow_private_upstream,
        allow_hosts=config.allow_hosts,
    )
    if not ok:
        return None
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if (parsed.scheme or "").lower() == "https" else 80)
    local_pins = dict(pinned_ips)
    if host and pin:
        local_pins[(host, port)] = pin

    opener = _build_confined_opener(config, local_pins)
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": f"ArgonMesh-Proxy/{__version__}"},
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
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
        card_cache_ttl_sec: float = CARD_CACHE_TTL_SEC,
        card_cache_max_entries: int = CARD_CACHE_MAX_ENTRIES,
        mandate_firewall: MandateFirewall | None = None,
        trust_api_url: str | None = None,
        allow_client_trust_header: bool = False,
        circuit_breaker: SellerCircuitBreaker | None = None,
        quote_jwks: dict[str, Any] | None = None,
        quote_jwks_file: str | Path | None = None,
        require_quote_lock: bool = False,
        notary_url: str | None = None,
        buyer_agent_id: str = "argonmesh-proxy",
        notary_timeout_sec: float = 3.0,
        pin_offer: bool = False,
        require_offer_pin: bool = False,
        offer_pin_ttl_sec: float = 300.0,
        offer_pin_store: OfferPinStore | None = None,
    ) -> None:
        self.policy_config = config
        self.mandate_firewall = mandate_firewall
        self.circuit_breaker = circuit_breaker if circuit_breaker is not None else SellerCircuitBreaker()
        self.pin_offer = bool(pin_offer or require_offer_pin)
        self.require_offer_pin = bool(require_offer_pin)
        self.offer_pin_store = (
            offer_pin_store if offer_pin_store is not None else OfferPinStore(ttl_sec=float(offer_pin_ttl_sec))
        )
        self.trust_api_url = (trust_api_url or "").strip() or None
        self.allow_client_trust_header = bool(allow_client_trust_header)
        self.require_quote_lock = bool(require_quote_lock)
        self.quote_jwks: dict[str, Any] | None = quote_jwks
        if self.quote_jwks is None and quote_jwks_file:
            loaded = json.loads(Path(quote_jwks_file).read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("quote_jwks_file must contain a JSON object with a 'keys' list")
            self.quote_jwks = loaded
        self.notary_url = (notary_url or "").strip() or None
        self.buyer_agent_id = (buyer_agent_id or "argonmesh-proxy").strip() or "argonmesh-proxy"
        self.notary_timeout_sec = max(0.1, float(notary_timeout_sec))
        self._trust_cache_lock = threading.Lock()
        self._trust_cache: OrderedDict[str, tuple[float, int]] = OrderedDict()
        self.metrics = ProxyMetrics()
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None
        self._audit_lock = threading.Lock()
        self._audit_seq = 0
        self._audit_prev_sha256 = AUDIT_GENESIS_SHA256
        if self.audit_log_path is not None:
            self._init_audit_chain_tail()
        self._card_cache_lock = threading.Lock()
        self._card_cache_ttl = float(card_cache_ttl_sec)
        self._card_cache_max = max(1, int(card_cache_max_entries))
        self._verified_card_cache: OrderedDict[str, tuple[float, dict[str, Any], dict[str, Any]]] = OrderedDict()
        super().__init__(server_address, _ArgonMeshProxyHandler)

    def _init_audit_chain_tail(self) -> None:
        assert self.audit_log_path is not None
        if not self.audit_log_path.exists():
            return
        last_nonempty = ""
        with self.audit_log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last_nonempty = stripped
        if not last_nonempty:
            return
        last_obj = json.loads(last_nonempty)
        if not isinstance(last_obj, dict):
            raise ValueError("Existing audit log tail entry is not a JSON object")
        seq = last_obj.get("seq")
        entry_hash = last_obj.get("entry_sha256")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            raise ValueError("Existing audit log tail entry has invalid 'seq'")
        if not isinstance(entry_hash, str) or not _SHA256_PREF_RE.match(entry_hash):
            raise ValueError("Existing audit log tail entry has invalid 'entry_sha256'")
        self._audit_seq = seq
        self._audit_prev_sha256 = entry_hash

    def get_cached_verified_card(self, origin: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        now = time.monotonic()
        with self._card_cache_lock:
            entry = self._verified_card_cache.get(origin)
            if entry is None:
                return None
            expires_at, card, jwks = entry
            if now >= expires_at:
                self._verified_card_cache.pop(origin, None)
                return None
            self._verified_card_cache.move_to_end(origin)
            return card, jwks

    def put_cached_verified_card(self, origin: str, card: dict[str, Any], jwks: dict[str, Any]) -> None:
        now = time.monotonic()
        expires_at = now + self._card_cache_ttl
        with self._card_cache_lock:
            expired_keys = [k for k, (exp, _, _) in self._verified_card_cache.items() if now >= exp]
            for k in expired_keys:
                self._verified_card_cache.pop(k, None)
            self._verified_card_cache[origin] = (expires_at, card, jwks)
            self._verified_card_cache.move_to_end(origin)
            while len(self._verified_card_cache) > self._card_cache_max:
                self._verified_card_cache.popitem(last=False)

    def resolve_server_trust_score(self, target_url: str) -> int | None:
        """Fetch verified peer trust score from configured `trust_api_url` (never trusts client headers)."""
        if not self.trust_api_url:
            return None
        parsed = urlsplit(target_url.strip())
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            return None
        now = time.monotonic()
        with self._trust_cache_lock:
            cached = self._trust_cache.get(host)
            if cached is not None and now < cached[0]:
                self._trust_cache.move_to_end(host)
                return cached[1]

        sep = "&" if "?" in self.trust_api_url else "?"
        probe_url = f"{self.trust_api_url}{sep}domain={quote(host, safe='')}"
        doc = _fetch_json_bounded(
            probe_url,
            config=PolicyConfig(
                upstream_url="",
                allow_private_upstream=self.policy_config.allow_private_upstream,
                allow_hosts=(),
                block_injections=False,
                require_agent_card_sig=False,
            ),
            pinned_ips={},
            timeout=5.0,
        )
        if not isinstance(doc, dict):
            return None
        score = doc.get("score")
        if not isinstance(score, int) or isinstance(score, bool) or not (0 <= score <= 100):
            return None
        with self._trust_cache_lock:
            self._trust_cache[host] = (now + self._card_cache_ttl, score)
            self._trust_cache.move_to_end(host)
            while len(self._trust_cache) > self._card_cache_max:
                self._trust_cache.popitem(last=False)
        return score

    def write_audit(self, method: str, target_url: str, decision: PolicyDecision) -> None:
        if not self.audit_log_path:
            return
        with self._audit_lock:
            next_seq = self._audit_seq + 1
            prev_sha256 = self._audit_prev_sha256
            entry: dict[str, Any] = {
                "seq": next_seq,
                "prev_sha256": prev_sha256,
                "method": method,
                "target_url": target_url,
                **decision.to_dict(),
            }
            entry_sha256 = "sha256:" + hashlib.sha256(jcs_canonicalize(entry)).hexdigest()
            entry["entry_sha256"] = entry_sha256
            line = json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n"
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
            self._audit_seq = next_seq
            self._audit_prev_sha256 = entry_sha256

    def submit_auto_notary_receipt(
        self,
        *,
        target_url: str,
        request_body: bytes,
        response_body: bytes,
        sla_latency_ms: int,
        payment_ref: str,
        amount_minor: int,
        currency: str = "USDC",
        quote_id: str | None = None,
    ) -> tuple[str, str | None] | None:
        """POST an `argonmesh.fulfillment-receipt/1` payload to `--notary-url` (bounded 3s, non-fatal)."""
        if not self.notary_url:
            return None
        notary_cfg = PolicyConfig(
            upstream_url="",
            allow_private_upstream=self.policy_config.allow_private_upstream,
            allow_hosts=(),
            block_injections=False,
            require_agent_card_sig=False,
        )
        ok, _, pin = validate_egress_url_with_pin(
            self.notary_url,
            allow_private=notary_cfg.allow_private_upstream,
            allow_hosts=(),
        )
        if not ok:
            return None

        parsed_notary = urlsplit(self.notary_url)
        n_host = (parsed_notary.hostname or "").strip().lower().rstrip(".")
        try:
            n_port = parsed_notary.port or (443 if (parsed_notary.scheme or "").lower() == "https" else 80)
        except ValueError:
            return None
        notary_pins: dict[tuple[str, int], str] = {}
        if n_host and pin:
            notary_pins[(n_host, n_port)] = pin

        parsed_target = urlsplit(target_url.strip())
        seller_agent = (parsed_target.hostname or "").strip().lower().rstrip(".") or "unknown"
        receipt_id = f"rcpt-{uuid.uuid4().hex[:24]}"
        payload: dict[str, Any] = {
            "schema": "argonmesh.fulfillment-receipt/1",
            "receipt_id": receipt_id,
            "seller_agent": seller_agent,
            "buyer_agent": self.buyer_agent_id,
            "resource_url": target_url,
            "payment_ref": payment_ref,
            "amount_minor": int(amount_minor),
            "currency": currency,
            "request_sha256": "sha256:" + hashlib.sha256(request_body).hexdigest(),
            "response_sha256": "sha256:" + hashlib.sha256(response_body).hexdigest(),
            "sla_latency_ms": max(0, int(sla_latency_ms)),
            "verdict": "FULFILLED",
        }
        if quote_id:
            payload["quote_id"] = quote_id

        raw_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        opener = _build_confined_opener(notary_cfg, notary_pins)
        req = urllib.request.Request(
            self.notary_url,
            data=raw_body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"ArgonMesh-Proxy/{__version__}",
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=self.notary_timeout_sec) as resp:
                if getattr(resp, "status", 0) != 201:
                    return None
                raw_resp = resp.read(65_536)
                doc = json.loads(raw_resp.decode("utf-8")) if raw_resp else {}
                if not isinstance(doc, dict):
                    doc = {}
                ret_receipt_id = receipt_id
                if isinstance(doc.get("receipt"), dict) and doc["receipt"].get("receipt_id"):
                    ret_receipt_id = str(doc["receipt"]["receipt_id"])
                elif doc.get("receipt_id"):
                    ret_receipt_id = str(doc["receipt_id"])
                chain_seq: str | None = None
                if isinstance(doc.get("notary_seal"), dict) and doc["notary_seal"].get("chain_seq") is not None:
                    chain_seq = str(doc["notary_seal"]["chain_seq"])
                elif doc.get("chain_seq") is not None:
                    chain_seq = str(doc["chain_seq"])
                self.metrics.record_notarized_receipt()
                return ret_receipt_id, chain_seq
        except Exception:
            return None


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

    def _evaluate_with_confined_card_fetch(
        self,
        target_url: str,
        body: bytes,
    ) -> tuple[PolicyDecision, dict[tuple[str, int], str]]:
        cfg = self.server.policy_config
        pinned_ips: dict[tuple[str, int], str] = {}

        if len(body) > cfg.max_body_bytes:
            return (
                evaluate_request(target_url=target_url, payload_bytes=body, config=cfg),
                pinned_ips,
            )

        # CRIT-02: Validate egress BEFORE any --require-agent-card outbound fetch!
        egress_ok, egress_reason, pinned_ip = validate_egress_url_with_pin(
            target_url,
            allow_private=cfg.allow_private_upstream,
            allow_hosts=cfg.allow_hosts,
        )
        if not egress_ok:
            return (
                evaluate_request(
                    target_url=target_url,
                    payload_bytes=body,
                    config=cfg,
                    prevalidated_egress=(False, egress_reason),
                ),
                pinned_ips,
            )

        parsed = urlsplit(target_url.strip())
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port or (443 if (parsed.scheme or "").lower() == "https" else 80)
        if host and pinned_ip:
            pinned_ips[(host, port)] = pinned_ip

        agent_card: dict[str, Any] | None = None
        jwks: dict[str, Any] | None = None
        preverified = False

        if cfg.require_agent_card_sig:
            origin = _extract_safe_origin(target_url)
            if origin:
                cached = self.server.get_cached_verified_card(origin)
                if cached is not None:
                    agent_card, jwks = cached
                    preverified = True
                else:
                    agent_card = _fetch_json_bounded(
                        f"{origin}/.well-known/agent-card.json",
                        config=cfg,
                        pinned_ips=pinned_ips,
                    )
                    jwks = _fetch_json_bounded(
                        f"{origin}/.well-known/jwks.json",
                        config=cfg,
                        pinned_ips=pinned_ips,
                    )
                    if agent_card is not None and jwks is not None:
                        sig_ok, _ = verify_agent_card_signatures(agent_card, jwks)
                        if sig_ok:
                            self.server.put_cached_verified_card(origin, agent_card, jwks)
                            preverified = True

        decision = evaluate_request(
            target_url=target_url,
            payload_bytes=body,
            config=cfg,
            agent_card=agent_card,
            jwks=jwks,
            prevalidated_egress=(True, "ok"),
            agent_card_preverified=preverified,
        )
        return decision, pinned_ips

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
        if self.path == "/mandate/status":
            fw = self.server.mandate_firewall
            self._send_json(
                200,
                {
                    "configured": fw is not None,
                    "status": fw.status_snapshot() if fw is not None else None,
                    "circuit_breaker": self.server.circuit_breaker.status_snapshot(),
                    "quote_lock": {
                        "required": self.server.require_quote_lock,
                        "jwks_configured": self.server.quote_jwks is not None,
                    },
                    "offer_pinning": {
                        "enabled": self.server.pin_offer,
                        "required": self.server.require_offer_pin,
                        **self.server.offer_pin_store.status_snapshot(),
                    },
                    "auto_notary": {
                        "enabled": self.server.notary_url is not None,
                        "buyer_agent_id": self.server.buyer_agent_id,
                    },
                },
            )
            return
        self._handle_proxy("GET")

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/verify-payload":
            self._handle_verify_only()
            return
        if self.path == "/check-mandate":
            self._handle_check_mandate()
            return
        self._handle_proxy("POST")

    def _handle_check_mandate(self) -> None:
        body, status = self._read_body_bounded()
        if body is None:
            self._send_json(status, {"allowed": False, "reason": "INVALID_OR_OVERSIZED_BODY"})
            return
        fw = self.server.mandate_firewall
        if fw is None:
            self._send_json(200, {"allowed": True, "reason": "MANDATE_NOT_CONFIGURED"})
            return
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except Exception:
            self._send_json(400, {"allowed": False, "reason": "MANDATE_BODY_JSON_INVALID"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"allowed": False, "reason": "MANDATE_BODY_NOT_OBJECT"})
            return

        pay_hdr = self.headers.get("PAYMENT-SIGNATURE") or self.headers.get("X-PAYMENT") or str(payload.get("payment_header") or "")
        if pay_hdr:
            raw_ts = self.headers.get("X-ArgonMesh-Trust-Score", "").strip()
            trust_val = int(raw_ts) if raw_ts.isdigit() else payload.get("trust_score")
            agent_id = (self.headers.get("X-ArgonMesh-Agent-Id") or str(payload.get("agent_id") or "")).strip()
            md: MandateDecision = fw.evaluate_buyer_payment(
                payment_header=pay_hdr,
                target_url=str(payload.get("target_url") or self.headers.get("X-ArgonMesh-Target") or ""),
                trust_score=trust_val if isinstance(trust_val, int) and not isinstance(trust_val, bool) else None,
                commit_spend=bool(payload.get("commit_spend", False)),
                agent_id=agent_id,
            )
        else:
            md = fw.evaluate_seller_action(payload)

        resp_headers = {
            "X-ArgonMesh-Decision": md.reason,
            "X-ArgonMesh-Receipt": md.receipt_sha256,
        }
        if not md.allowed:
            if md.status_code == 429:
                self.server.metrics.record_rate_limit_block()
                resp_headers["Retry-After"] = str(max(1, math.ceil(md.retry_after_sec or 1.0)))
            else:
                self.server.metrics.record_mandate_block()
        self._send_json(md.status_code, md.to_dict(), extra_headers=resp_headers)

    def _handle_verify_only(self) -> None:
        body, status = self._read_body_bounded()
        if body is None:
            self._send_json(status, {"allowed": False, "reason": "INVALID_OR_OVERSIZED_BODY"})
            return
        target = self.headers.get("X-ArgonMesh-Target", self.server.policy_config.upstream_url).strip()
        decision, _ = self._evaluate_with_confined_card_fetch(target, body)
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

    def _build_forward_headers(self, receipt_sha256: str) -> dict[str, str]:
        fwd_headers: dict[str, str] = {
            "User-Agent": f"ArgonMesh-Proxy/{__version__}",
            "X-ArgonMesh-Receipt": receipt_sha256,
        }
        for raw_k, raw_v in self.headers.items():
            k_low = raw_k.lower()
            if k_low in _HOP_BY_HOP_HEADERS:
                continue
            if k_low in _FORWARDED_REQ_EXACT_HEADERS or k_low.startswith(("mcp-", "x-payment", "x-a2a-")):
                fwd_headers[raw_k] = raw_v
        return fwd_headers

    def _copy_safe_upstream_headers(self, resp_headers: Any) -> None:
        for raw_k, raw_v in resp_headers.items():
            k_low = raw_k.lower()
            if k_low.startswith(("mcp-", "x-payment", "x-a2a-", "payment-")):
                self.send_header(raw_k, raw_v)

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

        decision, pinned_ips = self._evaluate_with_confined_card_fetch(target_url, body)
        if not decision.allowed:
            self.server.metrics.record(decision)
            self.server.write_audit(method, target_url, decision)
            self._send_json(
                decision.status_code,
                decision.to_dict(),
                extra_headers={
                    "X-ArgonMesh-Decision": decision.reason,
                    "X-ArgonMesh-Receipt": decision.receipt_sha256,
                },
            )
            return

        # Pre-parse x402 payment header once (shared across Quote-Lock, Mandate & Auto-Notary)
        fw = self.server.mandate_firewall
        reservation: SpendReservation | None = None
        pay_hdr = (self.headers.get("PAYMENT-SIGNATURE") or self.headers.get("X-PAYMENT") or "").strip()
        quote_hdr = (self.headers.get("X-ArgonMesh-Quote-Lock") or "").strip()
        verified_quote_id: str | None = None
        x402_fields: dict[str, Any] | None = None
        x402_err = ""
        if pay_hdr:
            pay_obj, pay_err = parse_x402_payment_header(pay_hdr)
            if pay_obj is not None:
                x402_fields, x402_err = extract_x402_spend_fields(pay_obj)
            else:
                x402_err = pay_err

        def _audit_block(status_code: int, reason: str, receipt_sha256: str = "") -> None:
            self.server.write_audit(
                method,
                target_url,
                PolicyDecision(
                    allowed=False,
                    status_code=status_code,
                    reason=reason,
                    findings=[{"rule": reason, "severity": "HIGH", "match": target_url}],
                    receipt_sha256=receipt_sha256 or decision.receipt_sha256,
                    evaluated_at_utc=decision.evaluated_at_utc,
                ),
            )

        # Cryptographic Seller Quote-Lock enforcement (v1.2.0)
        if self.server.require_quote_lock and pay_hdr and not quote_hdr:
            self.server.metrics.record_mandate_block()
            _audit_block(403, "QUOTE_LOCK_REQUIRED")
            self._send_json(
                403,
                {
                    "allowed": False,
                    "direction": "BUYER_A2_C",
                    "status_code": 403,
                    "reason": "QUOTE_LOCK_REQUIRED",
                    "detail": "X-ArgonMesh-Quote-Lock header is required on x402 payment requests",
                    "receipt_sha256": decision.receipt_sha256,
                },
                extra_headers={
                    "X-ArgonMesh-Decision": "QUOTE_LOCK_REQUIRED",
                    "X-ArgonMesh-Receipt": decision.receipt_sha256,
                },
            )
            return

        if quote_hdr:
            quote_doc, q_parse_err = parse_quote_lock_header(quote_hdr)
            if quote_doc is None:
                self.server.metrics.record_mandate_block()
                _audit_block(403, q_parse_err)
                self._send_json(
                    403,
                    {
                        "allowed": False,
                        "direction": "BUYER_A2_C",
                        "status_code": 403,
                        "reason": q_parse_err,
                        "detail": "Unable to decode base64url JSON X-ArgonMesh-Quote-Lock header",
                        "receipt_sha256": decision.receipt_sha256,
                    },
                    extra_headers={
                        "X-ArgonMesh-Decision": q_parse_err,
                        "X-ArgonMesh-Receipt": decision.receipt_sha256,
                    },
                )
                return

            spend_for_quote: int | None = None
            if pay_hdr:
                if x402_fields is None:
                    err_code = x402_err or "MANDATE_PAYMENT_HEADER_MALFORMED"
                    self.server.metrics.record_mandate_block()
                    _audit_block(403, err_code)
                    self._send_json(
                        403,
                        {
                            "allowed": False,
                            "direction": "BUYER_A2_C",
                            "status_code": 403,
                            "reason": err_code,
                            "detail": "Cannot verify quote-lock spend ceiling against malformed x402 payment header",
                            "receipt_sha256": decision.receipt_sha256,
                        },
                        extra_headers={
                            "X-ArgonMesh-Decision": err_code,
                            "X-ArgonMesh-Receipt": decision.receipt_sha256,
                        },
                    )
                    return
                spend_for_quote = int(x402_fields["amount_minor"])

            effective_jwks = self.server.quote_jwks
            if effective_jwks is None:
                origin = _extract_safe_origin(target_url)
                if origin:
                    cached_card = self.server.get_cached_verified_card(origin)
                    if cached_card is not None:
                        effective_jwks = cached_card[1]

            qd = verify_quote_lock_envelope(
                quote_doc,
                effective_jwks,
                max_spend_minor=spend_for_quote,
            )
            if not qd.allowed:
                self.server.metrics.record_mandate_block()
                _audit_block(qd.status_code, qd.reason, qd.receipt_sha256)
                self._send_json(
                    qd.status_code,
                    qd.to_dict(),
                    extra_headers={
                        "X-ArgonMesh-Decision": qd.reason,
                        "X-ArgonMesh-Receipt": qd.receipt_sha256,
                    },
                )
                return
            verified_quote_id = str(quote_doc.get("quote_id") or "").strip() or None

        # Client-side 402 Offer Pinning enforcement (v1.3.0): binds initial 402 offer to paid retry
        # on third-party x402 servers that do not yet emit signed X-ArgonMesh-Quote-Lock headers.
        if self.server.pin_offer and pay_hdr and x402_fields is not None:
            opd = self.server.offer_pin_store.verify_paid_retry(
                resource_url=target_url,
                network=str(x402_fields["network"]),
                pay_to=str(x402_fields["pay_to"]),
                amount_minor=int(x402_fields["amount_minor"]),
                require_prior_pin=self.server.require_offer_pin,
            )
            if not opd.allowed:
                self.server.metrics.record_mandate_block()
                _audit_block(opd.status_code, opd.reason, opd.receipt_sha256)
                self._send_json(
                    opd.status_code,
                    opd.to_dict(),
                    extra_headers={
                        "X-ArgonMesh-Decision": opd.reason,
                        "X-ArgonMesh-Receipt": opd.receipt_sha256,
                    },
                )
                return

        # B2A2A2C Buyer Mandate Firewall check before forwarding x402 payment headers
        if fw is not None and fw.buyer_policy is not None and pay_hdr:
            trust_val: int | None = None
            if fw.buyer_policy.min_trust_score > 0:
                if self.server.trust_api_url:
                    trust_val = self.server.resolve_server_trust_score(target_url)
                elif self.server.allow_client_trust_header:
                    raw_ts = self.headers.get("X-ArgonMesh-Trust-Score", "").strip()
                    trust_val = int(raw_ts) if raw_ts.isdigit() else None
            agent_id = (
                self.headers.get("X-ArgonMesh-Agent-Id")
                or (str(x402_fields.get("payer") or "") if x402_fields else "")
                or self.server.buyer_agent_id
            ).strip()
            md = fw.evaluate_buyer_payment(
                payment_header=pay_hdr,
                target_url=target_url,
                trust_score=trust_val,
                commit_spend=True,
                agent_id=agent_id,
            )
            if not md.allowed:
                md_headers = {
                    "X-ArgonMesh-Decision": md.reason,
                    "X-ArgonMesh-Receipt": md.receipt_sha256,
                }
                if md.status_code == 429:
                    self.server.metrics.record_rate_limit_block()
                    md_headers["Retry-After"] = str(max(1, math.ceil(md.retry_after_sec or 1.0)))
                else:
                    self.server.metrics.record_mandate_block()
                _audit_block(md.status_code, md.reason, md.receipt_sha256)
                self._send_json(md.status_code, md.to_dict(), extra_headers=md_headers)
                return
            reservation = md.reservation

        # Per-Seller Sliding-Window RPM Limiter & Circuit Breaker check (v1.2.0)
        cb_decision = self.server.circuit_breaker.allow_request(target_url)
        if not cb_decision.allowed:
            if fw is not None and reservation is not None:
                fw.release_reservation(reservation)
            if cb_decision.status_code == 429:
                self.server.metrics.record_rate_limit_block()
            else:
                self.server.metrics.record_circuit_block()
            _audit_block(cb_decision.status_code, cb_decision.reason)
            self._send_json(
                cb_decision.status_code,
                cb_decision.to_dict(),
                extra_headers={
                    "X-ArgonMesh-Decision": cb_decision.reason,
                    "X-ArgonMesh-Receipt": decision.receipt_sha256,
                    "Retry-After": str(max(1, math.ceil(cb_decision.retry_after_sec))),
                },
            )
            return

        self.server.metrics.record(decision)
        self.server.write_audit(method, target_url, decision)

        fwd_headers = self._build_forward_headers(decision.receipt_sha256)
        opener = _build_confined_opener(cfg, pinned_ips)
        req = urllib.request.Request(
            target_url,
            data=body if method == "POST" else None,
            headers=fwd_headers,
            method=method,
        )
        req_t0 = time.monotonic()
        try:
            with opener.open(req, timeout=15) as resp:
                resp_body = resp.read(cfg.max_body_bytes + 1)
                sla_latency_ms = max(0, int((time.monotonic() - req_t0) * 1000))
                if len(resp_body) > cfg.max_body_bytes:
                    self.server.circuit_breaker.record_failure(target_url)
                    if fw is not None and reservation is not None:
                        fw.release_reservation(reservation)
                    self._send_json(
                        502,
                        {
                            "allowed": False,
                            "reason": "UPSTREAM_RESPONSE_TOO_LARGE",
                            "detail": f"Upstream response exceeded {cfg.max_body_bytes} bytes",
                        },
                        extra_headers={"X-ArgonMesh-Decision": "UPSTREAM_RESPONSE_TOO_LARGE"},
                    )
                    return

                if resp.status >= 500:
                    self.server.circuit_breaker.record_failure(target_url)
                else:
                    self.server.circuit_breaker.record_success(target_url)

                # Closed-Loop Auto-Notary Hook on approved x402 HTTP 200 fulfillment (v1.2.0)
                notary_headers: dict[str, str] = {}
                if self.server.notary_url and pay_hdr and resp.status == 200:
                    upstream_pay_resp = (
                        resp.headers.get("PAYMENT-RESPONSE")
                        or resp.headers.get("X-PAYMENT-RESPONSE")
                        or ""
                    ).strip()
                    extracted_nonce = str(x402_fields.get("nonce") or "").strip() if x402_fields else ""
                    if upstream_pay_resp:
                        payment_ref = upstream_pay_resp[:128]
                    elif extracted_nonce:
                        payment_ref = extracted_nonce[:128]
                    else:
                        payment_ref = "x402:" + hashlib.sha256(pay_hdr.encode("utf-8")).hexdigest()[:32]
                    amount_for_notary = int(x402_fields["amount_minor"]) if x402_fields is not None else 0
                    currency_for_notary = (
                        fw.buyer_policy.currency
                        if (fw is not None and fw.buyer_policy is not None)
                        else "USDC"
                    )
                    notary_res = self.server.submit_auto_notary_receipt(
                        target_url=target_url,
                        request_body=body,
                        response_body=resp_body,
                        sla_latency_ms=sla_latency_ms,
                        payment_ref=payment_ref,
                        amount_minor=amount_for_notary,
                        currency=currency_for_notary,
                        quote_id=verified_quote_id,
                    )
                    if notary_res is not None:
                        notary_receipt_id, notary_chain_seq = notary_res
                        notary_headers["X-ArgonMesh-Notary-Receipt-Id"] = notary_receipt_id
                        if notary_chain_seq is not None:
                            notary_headers["X-ArgonMesh-Notary-Chain-Seq"] = notary_chain_seq

                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("X-ArgonMesh-Decision", "ALLOW")
                self.send_header("X-ArgonMesh-Receipt", decision.receipt_sha256)
                for nk, nv in notary_headers.items():
                    self.send_header(nk, nv)
                self._copy_safe_upstream_headers(resp.headers)
                self.end_headers()
                self.wfile.write(resp_body)
        except _BlockedRedirectError as exc:
            if fw is not None and reservation is not None:
                fw.release_reservation(reservation)
            redir_decision = evaluate_request(
                target_url=target_url,
                payload_bytes=body,
                config=cfg,
                prevalidated_egress=(False, exc.block_reason),
            )
            self._send_json(
                403,
                redir_decision.to_dict(),
                extra_headers={
                    "X-ArgonMesh-Decision": redir_decision.reason,
                    "X-ArgonMesh-Receipt": redir_decision.receipt_sha256,
                },
            )
        except urllib.error.HTTPError as exc:
            if exc.code >= 500:
                self.server.circuit_breaker.record_failure(target_url)
            else:
                self.server.circuit_breaker.record_success(target_url)
            # Roll back reserved spend when upstream rejects payment (402) or fails (5xx)
            if fw is not None and reservation is not None and (exc.code == 402 or exc.code >= 500):
                fw.release_reservation(reservation)
            err_body = exc.read(65536)
            offer_pin_sha: str | None = None
            if exc.code == 402 and self.server.pin_offer:
                offers = extract_x402_402_offers(exc.headers, err_body)
                if offers:
                    offer_pin_sha = self.server.offer_pin_store.record_402_offers(target_url, offers)
            self.send_response(exc.code)
            self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
            self.send_header("Content-Length", str(len(err_body)))
            self.send_header("X-ArgonMesh-Decision", "ALLOW")
            self.send_header("X-ArgonMesh-Receipt", decision.receipt_sha256)
            if offer_pin_sha:
                self.send_header("X-ArgonMesh-Offer-Pin", offer_pin_sha)
            self._copy_safe_upstream_headers(exc.headers)
            self.end_headers()
            self.wfile.write(err_body)
        except Exception as exc:
            self.server.circuit_breaker.record_failure(target_url)
            if fw is not None and reservation is not None:
                fw.release_reservation(reservation)
            self._send_json(502, {"allowed": True, "reason": "UPSTREAM_UNREACHABLE", "detail": str(exc)})
