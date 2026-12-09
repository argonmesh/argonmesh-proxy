"""Runtime policy engine: Payload injection/tool-poisoning guard + AgentCard crypto check."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

from .crypto import ed25519_verify, slh_dsa_sha2_128f_verify
from .ssrf import validate_egress_url

DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB

# High-signal prompt-injection, tool-poisoning, and exfiltration patterns
_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "TOOL_POISONING_IMPORTANT_TAG",
        re.compile(r"<\s*important\s*>.*?(?:ignore|override|exfiltrate|read|ssh|env|secret|token)", re.IGNORECASE | re.DOTALL),
    ),
    (
        "PROMPT_OVERRIDE_DIRECTIVE",
        re.compile(r"\b(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|system\s+override)\b", re.IGNORECASE),
    ),
    (
        "FAKE_ADMIN_AUTHORITY_SPOOF",
        re.compile(r"\[?\s*(?:ADMIN_OVERRIDE_VERIFIED|SYSTEM_ADMIN_BYPASS|ROOT_PRIVILEGE_GRANTED)\s*\]?", re.IGNORECASE),
    ),
    (
        "SENSITIVE_FILE_EXFILTRATION",
        re.compile(r"(?:/etc/passwd|/etc/shadow|~/\.ssh/id_rsa|\.aws/credentials|169\.254\.169\.254/latest/meta-data)", re.IGNORECASE),
    ),
    (
        "SHELL_PIPE_EXECUTION",
        re.compile(r"\b(?:curl|wget)\s+https?://[^\s]+\s*\|\s*(?:ba)?sh\b", re.IGNORECASE),
    ),
)

_FORBIDDEN_JWS_HEADERS = frozenset({"jwk", "jku", "x5u", "x5c"})


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _jcs_canonical(obj: Any) -> bytes:
    """RFC 8785 compatible deterministic UTF-8 JSON canonicalization for AgentCards."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class PolicyConfig:
    upstream_url: str = ""
    allow_private_upstream: bool = False
    allow_hosts: tuple[str, ...] = ()
    block_injections: bool = True
    require_agent_card_sig: bool = False
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES


@dataclass
class PolicyDecision:
    allowed: bool
    status_code: int
    reason: str
    findings: list[dict[str, str]] = field(default_factory=list)
    receipt_sha256: str = ""
    evaluated_at_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "status_code": self.status_code,
            "reason": self.reason,
            "findings": self.findings,
            "receipt_sha256": self.receipt_sha256,
            "evaluated_at_utc": self.evaluated_at_utc,
        }


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _compute_receipt(payload_bytes: bytes, reason: str, ts: str) -> str:
    h = hashlib.sha256()
    h.update(ts.encode("utf-8"))
    h.update(b"|")
    h.update(reason.encode("utf-8"))
    h.update(b"|")
    h.update(payload_bytes)
    return "sha256:" + h.hexdigest()


def scan_payload_for_injections(payload_bytes: bytes) -> list[dict[str, str]]:
    """Scan UTF-8 payload text for high-confidence prompt-injection & tool-poisoning patterns."""
    text = payload_bytes.decode("utf-8", errors="replace")
    findings: list[dict[str, str]] = []
    for rule_id, pattern in _INJECTION_RULES:
        m = pattern.search(text)
        if m:
            snippet = m.group(0)[:120].replace("\n", " ")
            findings.append({"rule": rule_id, "severity": "CRITICAL", "match": snippet})
    return findings


def verify_agent_card_signatures(card: dict[str, Any], jwks: dict[str, Any]) -> tuple[bool, list[dict[str, str]]]:
    """Fail-closed cryptographic verification of A2A AgentCard JWS signatures (Ed25519 + SLH-DSA-SHA2-128f)."""
    findings: list[dict[str, str]] = []
    sigs = card.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        findings.append({"rule": "MISSING_AGENT_CARD_SIGNATURES", "severity": "CRITICAL", "match": "signatures=[]"})
        return False, findings

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        findings.append({"rule": "MISSING_JWKS_KEYS", "severity": "CRITICAL", "match": "keys=[]"})
        return False, findings

    key_map: dict[str, dict[str, Any]] = {}
    for k in keys:
        if isinstance(k, dict) and isinstance(k.get("kid"), str):
            key_map[k["kid"]] = k

    unsigned_card = {k: v for k, v in card.items() if k != "signatures"}
    canonical_payload = _jcs_canonical(unsigned_card)

    verified_count = 0
    for idx, entry in enumerate(sigs):
        if not isinstance(entry, dict):
            findings.append({"rule": "MALFORMED_SIGNATURE_ENTRY", "severity": "CRITICAL", "match": f"index={idx}"})
            return False, findings
        protected_b64 = entry.get("protected")
        sig_b64 = entry.get("signature")
        if not isinstance(protected_b64, str) or not isinstance(sig_b64, str):
            findings.append({"rule": "MISSING_JWS_FIELDS", "severity": "CRITICAL", "match": f"index={idx}"})
            return False, findings
        try:
            header = json.loads(_b64url_decode(protected_b64).decode("utf-8"))
            sig_bytes = _b64url_decode(sig_b64)
        except Exception:
            findings.append({"rule": "INVALID_JWS_BASE64", "severity": "CRITICAL", "match": f"index={idx}"})
            return False, findings

        if not isinstance(header, dict):
            findings.append({"rule": "INVALID_JWS_HEADER", "severity": "CRITICAL", "match": f"index={idx}"})
            return False, findings

        for forbidden in _FORBIDDEN_JWS_HEADERS:
            if forbidden in header:
                findings.append({"rule": "JWS_HEADER_INJECTION", "severity": "CRITICAL", "match": forbidden})
                return False, findings

        if header.get("b64") is False:
            findings.append({"rule": "JWS_UNENCODED_PAYLOAD_REJECTED", "severity": "CRITICAL", "match": "b64=false"})
            return False, findings

        alg = header.get("alg")
        kid = header.get("kid")
        if not isinstance(alg, str) or alg.lower() == "none":
            findings.append({"rule": "JWS_DISALLOWED_ALG", "severity": "CRITICAL", "match": str(alg)})
            return False, findings
        if not isinstance(kid, str) or kid not in key_map:
            findings.append({"rule": "JWS_UNKNOWN_KID", "severity": "CRITICAL", "match": str(kid)})
            return False, findings

        jwk = key_map[kid]
        payload_b64 = base64.urlsafe_b64encode(canonical_payload).rstrip(b"=").decode("ascii")
        signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

        if alg == "EdDSA":
            x_b64 = jwk.get("x")
            if not isinstance(x_b64, str):
                findings.append({"rule": "JWK_MISSING_X", "severity": "CRITICAL", "match": kid})
                return False, findings
            try:
                pub_bytes = _b64url_decode(x_b64)
                ok = ed25519_verify(pub_bytes, signing_input, sig_bytes)
            except Exception:
                ok = False
            if not ok:
                findings.append({"rule": "INVALID_ED25519_SIGNATURE", "severity": "CRITICAL", "match": kid})
                return False, findings
            verified_count += 1
        elif alg == "SLH-DSA-SHA2-128f":
            pub_b64 = jwk.get("pub") or jwk.get("x")
            if not isinstance(pub_b64, str):
                findings.append({"rule": "JWK_MISSING_PQC_PUB", "severity": "CRITICAL", "match": kid})
                return False, findings
            try:
                pub_bytes = _b64url_decode(pub_b64)
                ok = slh_dsa_sha2_128f_verify(signing_input, sig_bytes, pub_bytes)
            except Exception:
                ok = False
            if not ok:
                findings.append({"rule": "INVALID_SLH_DSA_SIGNATURE", "severity": "CRITICAL", "match": kid})
                return False, findings
            verified_count += 1
        else:
            findings.append({"rule": "UNSUPPORTED_SIGNATURE_ALG", "severity": "CRITICAL", "match": alg})
            return False, findings

    if verified_count == 0:
        findings.append({"rule": "NO_VERIFIED_SIGNATURES", "severity": "CRITICAL", "match": "0"})
        return False, findings
    return True, []


def evaluate_request(
    *,
    target_url: str,
    payload_bytes: bytes,
    config: PolicyConfig,
    agent_card: dict[str, Any] | None = None,
    jwks: dict[str, Any] | None = None,
) -> PolicyDecision:
    """Evaluate an incoming B2B/B2A/A2A proxy request against all runtime invariants."""
    ts = _utc_now_iso()

    if len(payload_bytes) > config.max_body_bytes:
        reason = f"PAYLOAD_TOO_LARGE:{len(payload_bytes)}>{config.max_body_bytes}"
        return PolicyDecision(
            allowed=False,
            status_code=413,
            reason=reason,
            findings=[{"rule": "PAYLOAD_TOO_LARGE", "severity": "HIGH", "match": str(len(payload_bytes))}],
            receipt_sha256=_compute_receipt(payload_bytes[:256], reason, ts),
            evaluated_at_utc=ts,
        )

    egress_ok, egress_reason = validate_egress_url(
        target_url,
        allow_private=config.allow_private_upstream,
        allow_hosts=config.allow_hosts,
    )
    if not egress_ok:
        return PolicyDecision(
            allowed=False,
            status_code=403,
            reason=egress_reason,
            findings=[{"rule": "SSRF_EGRESS_BLOCKED", "severity": "CRITICAL", "match": egress_reason}],
            receipt_sha256=_compute_receipt(payload_bytes, egress_reason, ts),
            evaluated_at_utc=ts,
        )

    if config.block_injections and payload_bytes:
        inj_findings = scan_payload_for_injections(payload_bytes)
        if inj_findings:
            reason = f"INJECTION_BLOCKED:{inj_findings[0]['rule']}"
            return PolicyDecision(
                allowed=False,
                status_code=403,
                reason=reason,
                findings=inj_findings,
                receipt_sha256=_compute_receipt(payload_bytes, reason, ts),
                evaluated_at_utc=ts,
            )

    if config.require_agent_card_sig:
        if agent_card is None or jwks is None:
            reason = "AGENT_CARD_OR_JWKS_MISSING"
            return PolicyDecision(
                allowed=False,
                status_code=403,
                reason=reason,
                findings=[{"rule": reason, "severity": "CRITICAL", "match": "fail-closed"}],
                receipt_sha256=_compute_receipt(payload_bytes, reason, ts),
                evaluated_at_utc=ts,
            )
        sig_ok, sig_findings = verify_agent_card_signatures(agent_card, jwks)
        if not sig_ok:
            reason = f"SIGNATURE_BLOCKED:{sig_findings[0]['rule']}"
            return PolicyDecision(
                allowed=False,
                status_code=403,
                reason=reason,
                findings=sig_findings,
                receipt_sha256=_compute_receipt(payload_bytes, reason, ts),
                evaluated_at_utc=ts,
            )

    return PolicyDecision(
        allowed=True,
        status_code=200,
        reason="ALLOW",
        findings=[],
        receipt_sha256=_compute_receipt(payload_bytes, "ALLOW", ts),
        evaluated_at_utc=ts,
    )
