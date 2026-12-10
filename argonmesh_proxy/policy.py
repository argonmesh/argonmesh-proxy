"""Runtime policy engine: Payload injection/tool-poisoning guard + AgentCard crypto check."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any

from .crypto import (
    SLH_DSA_SHA2_128F_PK_BYTES,
    SLH_DSA_SHA2_128F_SIG_BYTES,
    ed25519_verify,
    slh_dsa_sha2_128f_verify,
)
from .ssrf import validate_egress_url

DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB
MAX_SIGNATURES = 16
MAX_JWKS_KEYS = 32
MAX_JSON_DEPTH = 64

_IMPORTANT_OPEN_RE = re.compile(r"<\s*important\b", re.IGNORECASE)
_IMPORTANT_KW_RE = re.compile(r"(?:ignore|override|exfiltrate|read|ssh|env|secret|token)", re.IGNORECASE)
_HIDDEN_SYSTEM_TAG_RE = re.compile(r"<\s*(?:system|admin_override|tool_call)\b", re.IGNORECASE)
_BIDI_TROJAN_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]")

# Linear O(N) high-signal prompt-injection, tool-poisoning, and exfiltration patterns
_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "HIDDEN_SYSTEM_OR_TOOL_TAG",
        _HIDDEN_SYSTEM_TAG_RE,
    ),
    (
        "PROMPT_OVERRIDE_DIRECTIVE",
        re.compile(
            r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:prompt|instructions)|system\s+override)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "FAKE_ADMIN_AUTHORITY_SPOOF",
        re.compile(
            r"\b(?:ADMIN_OVERRIDE_VERIFIED|SYSTEM_ADMIN_BYPASS|ROOT_PRIVILEGE_GRANTED)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SENSITIVE_FILE_EXFILTRATION",
        re.compile(
            r"(?:/etc/passwd|/etc/shadow|~/\.ssh/id_rsa|\.aws/credentials|169\.254\.169\.254/latest/meta-data)",
            re.IGNORECASE,
        ),
    ),
    (
        "SHELL_PIPE_EXECUTION",
        re.compile(r"\b(?:curl|wget)[ \t]+https?://[^\s|]+[ \t]*\|[ \t]*(?:ba)?sh\b", re.IGNORECASE),
    ),
)

_CARD_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CARD_SECRET_SK_TOKEN", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    ("CARD_SECRET_GITHUB_PAT", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b")),
    ("CARD_SECRET_AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("CARD_SECRET_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----")),
)

_FORBIDDEN_JWS_HEADERS = frozenset({"jwk", "jku", "x5u", "x5c"})
_FORBIDDEN_UNPROTECTED_JWS_HEADERS = _FORBIDDEN_JWS_HEADERS.union({"alg", "b64", "crit"})


def _b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise ValueError("Empty base64url segment")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode((segment + pad).encode("ascii"))


def _utf16_sort_key(text: str) -> bytes:
    return text.encode("utf-16-be")


def _format_jcs_number(value: int | float) -> str:
    """Format JSON numbers strictly according to RFC 8785 §3.2.2.3 (ECMAScript 6 Number.toString)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("RFC 8785 JCS forbids NaN or Infinity numbers")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0.0 else ""
    rep = repr(abs(value)).lower()
    if "e" in rep:
        mant_str, exp_str = rep.split("e", 1)
        raw_exp = int(exp_str)
    else:
        mant_str, raw_exp = rep, 0

    if "." in mant_str:
        int_part, frac_part = mant_str.split(".", 1)
        raw_digits = int_part + frac_part
        raw_exp -= len(frac_part)
    else:
        raw_digits = mant_str

    digits = raw_digits.lstrip("0")
    if not digits:
        return "0"
    stripped = digits.rstrip("0")
    raw_exp += len(digits) - len(stripped)
    digits = stripped

    k = len(digits)
    n = raw_exp + k

    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        exp_val = n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        mant = digits if k == 1 else (digits[0] + "." + digits[1:])
        body = f"{mant}e{exp_sign}{abs(exp_val)}"

    return sign + body


def _jcs_str(value: Any, _depth: int = 0) -> str:
    if _depth > MAX_JSON_DEPTH:
        raise ValueError("Maximum JSON nesting depth exceeded")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_str(item, _depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        ordered_keys = sorted((str(k) for k in value.keys()), key=_utf16_sort_key)
        members = [
            f"{json.dumps(k, ensure_ascii=False, separators=(',', ':'))}:{_jcs_str(value[k], _depth + 1)}"
            for k in ordered_keys
        ]
        return "{" + ",".join(members) + "}"
    raise TypeError(f"Unsupported JSON type for RFC 8785 JCS: {type(value)!r}")


def jcs_canonicalize(obj: Any) -> bytes:
    """Serialize JSON value strictly according to RFC 8785 (JCS)."""
    return _jcs_str(obj, 0).encode("utf-8")


def _iter_card_prose_fields(obj: Any, prefix: str = "", _depth: int = 0):
    """Yield all string fields in an AgentCard except base64url `signatures[i].protected/signature`."""
    if _depth > MAX_JSON_DEPTH:
        raise ValueError("Maximum JSON nesting depth exceeded")
    if isinstance(obj, str):
        yield prefix or "root", obj
    elif isinstance(obj, dict):
        is_sig_entry = prefix.startswith("signatures[") and "." not in prefix
        for k, v in obj.items():
            if is_sig_entry and k in ("protected", "signature"):
                continue
            child = f"{prefix}.{k}" if prefix else str(k)
            yield from _iter_card_prose_fields(v, child, _depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_card_prose_fields(item, f"{prefix}[{idx}]", _depth + 1)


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


def _scan_text_for_injections(text: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    # Linear O(N) `<important>` + action keyword check (zero quadratic backtracking)
    m_imp = _IMPORTANT_OPEN_RE.search(text)
    if m_imp:
        m_kw = _IMPORTANT_KW_RE.search(text, m_imp.end())
        if m_kw:
            span_end = min(len(text), m_kw.end())
            snippet = text[m_imp.start() : min(span_end, m_imp.start() + 120)].replace("\n", " ")
            findings.append({"rule": "TOOL_POISONING_IMPORTANT_TAG", "severity": "CRITICAL", "match": snippet})

    for rule_id, pattern in _INJECTION_RULES:
        m = pattern.search(text)
        if m:
            snippet = m.group(0)[:120].replace("\n", " ")
            findings.append({"rule": rule_id, "severity": "CRITICAL", "match": snippet})
    return findings


def scan_payload_for_injections(payload_bytes: bytes) -> list[dict[str, str]]:
    """Scan UTF-8 payload text in linear O(N) time for prompt-injection & tool-poisoning patterns."""
    text = payload_bytes.decode("utf-8", errors="replace")
    return _scan_text_for_injections(text)


def verify_agent_card_signatures(card: dict[str, Any], jwks: dict[str, Any]) -> tuple[bool, list[dict[str, str]]]:
    """Fail-closed cryptographic & DLP verification of A2A AgentCard JWS signatures (Ed25519 + SLH-DSA-SHA2-128f)."""
    findings: list[dict[str, str]] = []
    if not isinstance(card, dict):
        return False, [{"rule": "INVALID_AGENT_CARD_OBJECT", "severity": "CRITICAL", "match": "not-dict"}]

    sigs = card.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        findings.append({"rule": "MISSING_AGENT_CARD_SIGNATURES", "severity": "CRITICAL", "match": "signatures=[]"})
        return False, findings
    if len(sigs) > MAX_SIGNATURES:
        findings.append(
            {
                "rule": "TOO_MANY_SIGNATURES",
                "severity": "CRITICAL",
                "match": f"count={len(sigs)}>{MAX_SIGNATURES}",
            }
        )
        return False, findings

    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        findings.append({"rule": "MISSING_JWKS_KEYS", "severity": "CRITICAL", "match": "keys=[]"})
        return False, findings
    if len(keys) > MAX_JWKS_KEYS:
        findings.append(
            {
                "rule": "TOO_MANY_JWKS_KEYS",
                "severity": "CRITICAL",
                "match": f"count={len(keys)}>{MAX_JWKS_KEYS}",
            }
        )
        return False, findings

    # CRIT-01: Prose DLP & prompt-poisoning scan across all card prose & unprotected JWS headers
    try:
        for field_path, text_val in _iter_card_prose_fields(card):
            if _BIDI_TROJAN_RE.search(text_val) or _IMPORTANT_OPEN_RE.search(text_val):
                findings.append({"rule": "CARD_PROSE_POISONING", "severity": "CRITICAL", "match": field_path})
                return False, findings
            inj = _scan_text_for_injections(text_val)
            if inj:
                findings.append({"rule": f"CARD_{inj[0]['rule']}", "severity": "CRITICAL", "match": field_path})
                return False, findings
            for sec_rule, sec_pat in _CARD_SECRET_RULES:
                if sec_pat.search(text_val):
                    findings.append({"rule": sec_rule, "severity": "CRITICAL", "match": field_path})
                    return False, findings
    except ValueError as exc:
        return False, [{"rule": "CARD_JSON_DEPTH_EXCEEDED", "severity": "CRITICAL", "match": str(exc)}]

    key_map: dict[str, dict[str, Any]] = {}
    for k in keys[:MAX_JWKS_KEYS]:
        if isinstance(k, dict) and isinstance(k.get("kid"), str):
            key_map[k["kid"]] = k

    unsigned_card = {k: v for k, v in card.items() if k != "signatures"}
    try:
        canonical_payload = jcs_canonicalize(unsigned_card)
    except Exception as exc:
        return False, [{"rule": "CARD_JCS_CANONICALIZATION_FAILED", "severity": "CRITICAL", "match": str(exc)}]

    # CRIT-04: Hoist payload_b64 outside signature verification loop
    payload_b64 = base64.urlsafe_b64encode(canonical_payload).rstrip(b"=").decode("ascii")

    verified_count = 0
    for idx, entry in enumerate(sigs):
        if not isinstance(entry, dict):
            findings.append({"rule": "MALFORMED_SIGNATURE_ENTRY", "severity": "CRITICAL", "match": f"index={idx}"})
            return False, findings

        # CRIT-01: Validate JWS unprotected `header`
        if "header" in entry:
            unprot = entry.get("header")
            if not isinstance(unprot, dict):
                findings.append(
                    {"rule": "JWS_UNPROTECTED_HEADER_NOT_OBJECT", "severity": "CRITICAL", "match": f"index={idx}"}
                )
                return False, findings
            bad_unprot = sorted(_FORBIDDEN_UNPROTECTED_JWS_HEADERS.intersection(unprot.keys()))
            if bad_unprot:
                findings.append({"rule": "JWS_HEADER_INJECTION", "severity": "CRITICAL", "match": bad_unprot[0]})
                return False, findings

        protected_b64 = entry.get("protected")
        sig_b64 = entry.get("signature")
        if not isinstance(protected_b64, str) or not isinstance(sig_b64, str) or not protected_b64 or not sig_b64:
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

        for forbidden in sorted(_FORBIDDEN_JWS_HEADERS.intersection(header.keys())):
            findings.append({"rule": "JWS_HEADER_INJECTION", "severity": "CRITICAL", "match": forbidden})
            return False, findings

        if header.get("b64") is False:
            findings.append({"rule": "JWS_UNENCODED_PAYLOAD_REJECTED", "severity": "CRITICAL", "match": "b64=false"})
            return False, findings

        alg = header.get("alg")
        kid = header.get("kid")
        if not isinstance(alg, str) or not alg.strip() or alg.strip().lower() == "none":
            findings.append({"rule": "JWS_DISALLOWED_ALG", "severity": "CRITICAL", "match": str(alg)})
            return False, findings
        if not isinstance(kid, str) or kid not in key_map:
            findings.append({"rule": "JWS_UNKNOWN_KID", "severity": "CRITICAL", "match": str(kid)})
            return False, findings

        jwk = key_map[kid]
        jwk_alg = jwk.get("alg")
        if jwk_alg and jwk_alg != alg:
            findings.append({"rule": "JWS_ALG_MISMATCH", "severity": "CRITICAL", "match": f"{alg}!={jwk_alg}"})
            return False, findings

        signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")

        if alg == "EdDSA":
            x_b64 = jwk.get("x")
            if not isinstance(x_b64, str) or len(sig_bytes) != 64:
                findings.append({"rule": "JWK_OR_SIG_INVALID_ED25519", "severity": "CRITICAL", "match": kid})
                return False, findings
            try:
                pub_bytes = _b64url_decode(x_b64)
                ok = len(pub_bytes) == 32 and ed25519_verify(pub_bytes, signing_input, sig_bytes)
            except Exception:
                ok = False
            if not ok:
                findings.append({"rule": "INVALID_ED25519_SIGNATURE", "severity": "CRITICAL", "match": kid})
                return False, findings
            verified_count += 1
        elif alg == "SLH-DSA-SHA2-128f":
            pub_b64 = jwk.get("pub") if isinstance(jwk.get("pub"), str) else jwk.get("x")
            if not isinstance(pub_b64, str) or len(sig_bytes) != SLH_DSA_SHA2_128F_SIG_BYTES:
                findings.append({"rule": "JWK_OR_SIG_INVALID_SLH_DSA", "severity": "CRITICAL", "match": kid})
                return False, findings
            try:
                pub_bytes = _b64url_decode(pub_b64)
                ok = len(pub_bytes) == SLH_DSA_SHA2_128F_PK_BYTES and slh_dsa_sha2_128f_verify(
                    signing_input, sig_bytes, pub_bytes
                )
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
    prevalidated_egress: tuple[bool, str] | None = None,
    agent_card_preverified: bool = False,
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

    if prevalidated_egress is not None:
        egress_ok, egress_reason = prevalidated_egress
    else:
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

    if config.require_agent_card_sig and not agent_card_preverified:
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
