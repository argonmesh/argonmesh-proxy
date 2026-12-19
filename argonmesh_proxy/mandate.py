"""B2A2A2C Two-Way Consent & Spending Mandate Firewall (`A2->C` Buyer + `B->A1` Seller).

Zero-dependency runtime guard that sits directly in front of AI Agent wallets
and Seller Agent endpoints without taking custody of funds:

1. Buyer Guard (`A2 -> C`, protects humans from runaway/draining AI Agents):
   - Parses x402 v2 `PAYMENT-SIGNATURE` (or legacy `X-PAYMENT`) base64-JSON headers.
   - Enforces hard per-tx (`max_tx_minor`) & UTC rolling-day (`max_daily_minor`) integer caps.
   - Two-phase spend accounting (`reserve` -> `commit` or `release`) so failed upstream
     `5xx`/network errors do not unfairly burn daily budget, while committed spends and
     anti-replay nonces persist across restarts via optional SQLite WAL (`state_sqlite_path`).
   - Enforces network allowlist, optional payee allowlist, server-verified minimum trust score,
     kill-switch, and atomic nonce replay prevention.

2. Seller Guard (`B -> A1`, protects businesses from prompt-injected price/refund abuse):
   - Enforces hard non-overridable SKU price floors (`sku_min_price_minor`), maximum discount
     basis points (`max_discount_bps`), and autonomous refund ceiling (`max_auto_refund_minor`).
   - Strictly ignores caller-supplied authority claims (SPEC_CLASS_13) and rejects floats/bools
     for monetary values (SPEC_CLASS_09).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .crypto import ed25519_verify, jcs_canonicalize

QUOTE_LOCK_SCHEMA = "argonmesh.quote-lock/1"
_FORBIDDEN_QUOTE_JWS_HEADERS = frozenset({"jwk", "jku", "x5u", "x5c", "crit"})
_FORBIDDEN_QUOTE_UNPROTECTED_HEADERS = _FORBIDDEN_QUOTE_JWS_HEADERS.union({"alg", "b64"})
_MAX_QUOTE_JWKS_KEYS = 32


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes | None:
    if not isinstance(segment, str) or not segment or any(ch.isspace() for ch in segment):
        return None
    pad = "=" * ((-len(segment)) % 4)
    try:
        return base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    except Exception:
        return None


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _normalize_seller_key(host_or_url: str) -> str:
    raw = (host_or_url or "").strip()
    if not raw:
        return "unknown"
    if "://" in raw:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        try:
            port = parsed.port
        except ValueError:
            port = None
        if host and port and port not in (80, 443):
            return f"{host}:{port}"
        return host or raw.lower()
    return raw.lower().rstrip(".")


def _parse_int_amount(raw: Any) -> int | None:
    """Strictly parse a non-negative integer minor-unit amount (rejects floats, bools, negatives)."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    if isinstance(raw, str):
        s = raw.strip()
        if s.isdigit():
            return int(s)
    return None


def _utc_day_key(now_utc: datetime | None = None) -> str:
    dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d")


def _next_utc_midnight_iso(now_utc: datetime) -> str:
    dt = now_utc.astimezone(timezone.utc)
    nxt = dt.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    return nxt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch_to_iso_utc(ts_epoch: float) -> str:
    return datetime.fromtimestamp(ts_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_resource_pin_key(url: str) -> str:
    """Normalize an HTTP(S) resource URL to a canonical `(scheme, host[:port], path, query)` pin key."""
    parsed = urlsplit((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port = None
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{port}" if port else host_fmt
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


@dataclass(frozen=True)
class BuyerMandatePolicy:
    """Non-custodial spending envelope for an autonomous Buyer/Broker Agent (A2 -> C)."""

    max_tx_minor: int
    max_daily_minor: int
    allowed_networks: tuple[str, ...] = ("eip155:8453", "eip155:84532")
    allowed_payees: tuple[str, ...] = ()
    min_trust_score: int = 0
    kill_switch_active: bool = False
    currency: str = "USDC"
    rolling_window_seconds: int = 0
    max_refusals_per_window: int = 0
    refusal_window_seconds: int = 60

    def __post_init__(self) -> None:
        if not _is_nonneg_int(self.max_tx_minor):
            raise ValueError("max_tx_minor must be a non-negative integer (SPEC_CLASS_09)")
        if not _is_nonneg_int(self.max_daily_minor):
            raise ValueError("max_daily_minor must be a non-negative integer (SPEC_CLASS_09)")
        if not _is_nonneg_int(self.min_trust_score) or self.min_trust_score > 100:
            raise ValueError("min_trust_score must be an integer in 0..100")
        if not _is_nonneg_int(self.rolling_window_seconds):
            raise ValueError("rolling_window_seconds must be a non-negative integer")
        if not _is_nonneg_int(self.max_refusals_per_window):
            raise ValueError("max_refusals_per_window must be a non-negative integer")
        if not _is_pos_int(self.refusal_window_seconds):
            raise ValueError("refusal_window_seconds must be a positive integer")


@dataclass(frozen=True)
class SellerMandatePolicy:
    """Non-overridable commercial guardrails for a Seller Agent (B -> A1)."""

    default_min_price_minor: int = 0
    sku_min_price_minor: dict[str, int] = field(default_factory=dict)
    max_auto_refund_minor: int = 0
    max_discount_bps: int = 0  # 0..10000 integer basis points
    kill_switch_active: bool = False

    def __post_init__(self) -> None:
        if not _is_nonneg_int(self.default_min_price_minor):
            raise ValueError("default_min_price_minor must be a non-negative integer")
        if not _is_nonneg_int(self.max_auto_refund_minor):
            raise ValueError("max_auto_refund_minor must be a non-negative integer")
        if not _is_nonneg_int(self.max_discount_bps) or self.max_discount_bps > 10_000:
            raise ValueError("max_discount_bps must be an integer in 0..10000")
        for sku, floor in self.sku_min_price_minor.items():
            if not _is_nonneg_int(floor):
                raise ValueError(f"sku_min_price_minor[{sku!r}] must be a non-negative integer")


@dataclass(frozen=True)
class SpendReservation:
    """Handle for a two-phase spend reservation (`commit` on upstream 2xx, `release` on failure)."""

    day_key: str
    amount_minor: int
    nonce_key: str
    event_ts: float | None = None


@dataclass(frozen=True)
class MandateDecision:
    allowed: bool
    direction: str  # "BUYER_A2_C" | "SELLER_B_A1"
    status_code: int
    reason: str
    detail: str
    amount_minor: int | None = None
    daily_spent_minor: int | None = None
    daily_remaining_minor: int | None = None
    receipt_sha256: str = ""
    reservation: SpendReservation | None = None
    retryable: bool | None = None
    max_tx_minor: int | None = None
    reset_at_utc: str | None = None
    retry_after_sec: float | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed": self.allowed,
            "direction": self.direction,
            "status_code": self.status_code,
            "reason": self.reason,
            "detail": self.detail,
            "receipt_sha256": self.receipt_sha256,
        }
        if self.amount_minor is not None:
            out["amount_minor"] = self.amount_minor
        if self.daily_spent_minor is not None:
            out["daily_spent_minor"] = self.daily_spent_minor
        if self.daily_remaining_minor is not None:
            out["daily_remaining_minor"] = self.daily_remaining_minor
        if self.retryable is not None:
            out["retryable"] = self.retryable
        if self.max_tx_minor is not None:
            out["max_tx_minor"] = self.max_tx_minor
        if self.reset_at_utc is not None:
            out["reset_at_utc"] = self.reset_at_utc
        if self.retry_after_sec is not None and self.retry_after_sec > 0.0:
            out["retry_after_sec"] = round(self.retry_after_sec, 3)
        return out


def _decision_digest(payload: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(jcs_canonicalize(payload)).hexdigest()


def parse_x402_payment_header(raw_header: str) -> tuple[dict[str, Any] | None, str]:
    """Decode an x402 `PAYMENT-SIGNATURE` / `X-PAYMENT` header (base64 or raw JSON)."""
    text = (raw_header or "").strip()
    if not text:
        return None, "MANDATE_PAYMENT_HEADER_EMPTY"
    if len(text) > 32_768:
        return None, "MANDATE_PAYMENT_HEADER_TOO_LARGE"

    obj: Any = None
    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except Exception:
            return None, "MANDATE_PAYMENT_HEADER_MALFORMED"
    else:
        pad = "=" * ((4 - len(text) % 4) % 4)
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                raw_bytes = decoder((text + pad).encode("ascii"))
                obj = json.loads(raw_bytes.decode("utf-8"))
                break
            except Exception:
                obj = None
    if not isinstance(obj, dict):
        return None, "MANDATE_PAYMENT_HEADER_MALFORMED"
    return obj, "OK"


def extract_x402_spend_fields(payment_obj: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Extract normalized `(amount_minor, network, pay_to, payer, nonce)` from x402 v1/v2 payload."""
    accepted = payment_obj.get("accepted") if isinstance(payment_obj.get("accepted"), dict) else {}
    inner = payment_obj.get("payload") if isinstance(payment_obj.get("payload"), dict) else {}
    auth = inner.get("authorization") if isinstance(inner.get("authorization"), dict) else {}

    raw_amount = (
        auth.get("value")
        if "value" in auth
        else payment_obj.get("amount", accepted.get("amount", accepted.get("maxAmountRequired")))
    )
    amount_minor = _parse_int_amount(raw_amount)
    if amount_minor is None:
        return None, "MANDATE_AMOUNT_INVALID_OR_MISSING"

    network = str(payment_obj.get("network") or accepted.get("network") or "").strip()
    if not network:
        return None, "MANDATE_NETWORK_MISSING"

    pay_to = str(auth.get("to") or accepted.get("payTo") or payment_obj.get("payTo") or "").strip()
    payer = str(auth.get("from") or payment_obj.get("payer") or "").strip()
    nonce = str(auth.get("nonce") or payment_obj.get("nonce") or "").strip()

    return {
        "amount_minor": amount_minor,
        "network": network,
        "pay_to": pay_to,
        "payer": payer,
        "nonce": nonce,
    }, "OK"


def load_mandate_policies_from_file(config_path: str | Path) -> tuple[BuyerMandatePolicy | None, SellerMandatePolicy | None]:
    """Load `BuyerMandatePolicy` and/or `SellerMandatePolicy` from a JSON config file."""
    p = Path(config_path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Mandate config file must contain a JSON object")

    buyer: BuyerMandatePolicy | None = None
    if isinstance(raw.get("buyer"), dict):
        b = raw["buyer"]
        buyer = BuyerMandatePolicy(
            max_tx_minor=int(b["max_tx_minor"]),
            max_daily_minor=int(b["max_daily_minor"]),
            allowed_networks=tuple(str(x).strip() for x in (b.get("allowed_networks") or ("eip155:8453", "eip155:84532")) if str(x).strip()),
            allowed_payees=tuple(str(x).strip() for x in (b.get("allowed_payees") or ()) if str(x).strip()),
            min_trust_score=int(b.get("min_trust_score", 0)),
            kill_switch_active=bool(b.get("kill_switch_active", False)),
            currency=str(b.get("currency", "USDC")).strip() or "USDC",
            rolling_window_seconds=int(b.get("rolling_window_seconds", 0)),
            max_refusals_per_window=int(b.get("max_refusals_per_window", 0)),
            refusal_window_seconds=int(b.get("refusal_window_seconds", 60)),
        )

    seller: SellerMandatePolicy | None = None
    if isinstance(raw.get("seller"), dict):
        s = raw["seller"]
        sku_map = {str(k): int(v) for k, v in (s.get("sku_min_price_minor") or {}).items()}
        seller = SellerMandatePolicy(
            default_min_price_minor=int(s.get("default_min_price_minor", 0)),
            sku_min_price_minor=sku_map,
            max_auto_refund_minor=int(s.get("max_auto_refund_minor", 0)),
            max_discount_bps=int(s.get("max_discount_bps", 0)),
            kill_switch_active=bool(s.get("kill_switch_active", False)),
        )
    return buyer, seller


class MandateFirewall:
    """Thread-safe stateful Mandate Firewall with optional SQLite WAL crash-safe persistence."""

    def __init__(
        self,
        *,
        buyer_policy: BuyerMandatePolicy | None = None,
        seller_policy: SellerMandatePolicy | None = None,
        max_tracked_nonces: int = 10_000,
        state_sqlite_path: str | Path | None = None,
    ) -> None:
        self.buyer_policy = buyer_policy
        self.seller_policy = seller_policy
        self._max_tracked_nonces = max(64, int(max_tracked_nonces))
        self._lock = threading.Lock()
        self._daily_spent_by_day: dict[str, int] = {}
        self._rolling_spends: deque[tuple[float, int, str]] = deque()
        self._agent_refusals: dict[str, deque[float]] = {}
        self._seen_nonces: dict[str, str] = {}  # nonce_key -> day_key
        self._buyer_tx_count = 0
        self._buyer_blocked_count = 0
        self._refusal_loop_blocked_count = 0
        self._seller_blocked_count = 0
        self._db_path = Path(state_sqlite_path) if state_sqlite_path else None
        self._conn: sqlite3.Connection | None = None
        if self._db_path is not None:
            self._init_sqlite_wal()

    def _init_sqlite_wal(self) -> None:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mandate_daily_spend (
                day_key TEXT PRIMARY KEY,
                spent_minor INTEGER NOT NULL,
                tx_count INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mandate_seen_nonces (
                nonce_key TEXT PRIMARY KEY,
                day_key TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mandate_rolling_spend (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_epoch REAL NOT NULL,
                amount_minor INTEGER NOT NULL,
                nonce_key TEXT NOT NULL
            )
            """
        )
        conn.commit()
        for day_key, spent_minor, tx_count in conn.execute("SELECT day_key, spent_minor, tx_count FROM mandate_daily_spend"):
            self._daily_spent_by_day[str(day_key)] = int(spent_minor)
            self._buyer_tx_count += int(tx_count)
        for nonce_key, day_key in conn.execute("SELECT nonce_key, day_key FROM mandate_seen_nonces"):
            self._seen_nonces[str(nonce_key)] = str(day_key)
        for ts_epoch, amount_minor, nonce_key in conn.execute(
            "SELECT ts_epoch, amount_minor, nonce_key FROM mandate_rolling_spend ORDER BY ts_epoch ASC, id ASC"
        ):
            self._rolling_spends.append((float(ts_epoch), int(amount_minor), str(nonce_key)))
        self._conn = conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _persist_spend_locked(self, day_key: str, new_spent: int, nonce_key: str, delta_tx: int) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            """
            INSERT INTO mandate_daily_spend (day_key, spent_minor, tx_count)
            VALUES (?, ?, ?)
            ON CONFLICT(day_key) DO UPDATE SET
                spent_minor = excluded.spent_minor,
                tx_count = MAX(0, mandate_daily_spend.tx_count + ?)
            """,
            (day_key, new_spent, max(0, delta_tx), delta_tx),
        )
        if nonce_key:
            self._conn.execute(
                "INSERT OR IGNORE INTO mandate_seen_nonces (nonce_key, day_key) VALUES (?, ?)",
                (nonce_key, day_key),
            )
        self._conn.commit()

    def _delete_nonce_locked(self, nonce_key: str) -> None:
        if self._conn is None or not nonce_key:
            return
        self._conn.execute("DELETE FROM mandate_seen_nonces WHERE nonce_key = ?", (nonce_key,))
        self._conn.commit()

    def _persist_rolling_spend_locked(self, ts_epoch: float, amount_minor: int, nonce_key: str) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            "INSERT INTO mandate_rolling_spend (ts_epoch, amount_minor, nonce_key) VALUES (?, ?, ?)",
            (float(ts_epoch), int(amount_minor), str(nonce_key)),
        )
        self._conn.commit()

    def _prune_rolling_locked(self, now_ts: float, window_sec: int) -> None:
        cutoff = now_ts - float(window_sec)
        pruned = False
        while self._rolling_spends and self._rolling_spends[0][0] <= cutoff:
            self._rolling_spends.popleft()
            pruned = True
        if pruned and self._conn is not None:
            self._conn.execute("DELETE FROM mandate_rolling_spend WHERE ts_epoch <= ?", (cutoff,))
            self._conn.commit()

    def _remove_rolling_spend_locked(self, ts_epoch: float, amount_minor: int, nonce_key: str) -> None:
        for idx in range(len(self._rolling_spends) - 1, -1, -1):
            ev_ts, ev_amt, ev_nonce = self._rolling_spends[idx]
            if ev_ts == ts_epoch and ev_amt == amount_minor and ev_nonce == nonce_key:
                del self._rolling_spends[idx]
                break
        if self._conn is not None:
            self._conn.execute(
                """
                DELETE FROM mandate_rolling_spend
                WHERE id = (
                    SELECT id FROM mandate_rolling_spend
                    WHERE ts_epoch = ? AND amount_minor = ? AND nonce_key = ?
                    ORDER BY id DESC LIMIT 1
                )
                """,
                (float(ts_epoch), int(amount_minor), str(nonce_key)),
            )
            self._conn.commit()

    def _current_budget_state_locked(self, now_dt: datetime) -> tuple[int, str | None]:
        pol = self.buyer_policy
        assert pol is not None
        if pol.rolling_window_seconds > 0:
            now_ts = now_dt.timestamp()
            self._prune_rolling_locked(now_ts, pol.rolling_window_seconds)
            spent = sum(amt for _, amt, _ in self._rolling_spends)
            reset_iso = (
                _epoch_to_iso_utc(self._rolling_spends[0][0] + pol.rolling_window_seconds)
                if self._rolling_spends
                else None
            )
            return spent, reset_iso
        day = _utc_day_key(now_dt)
        return self._daily_spent_by_day.get(day, 0), _next_utc_midnight_iso(now_dt)

    def status_snapshot(self, *, now_utc: datetime | None = None) -> dict[str, Any]:
        now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        day = _utc_day_key(now_dt)
        with self._lock:
            buyer_info: dict[str, Any] | None = None
            if self.buyer_policy is not None:
                spent, reset_at_utc = self._current_budget_state_locked(now_dt)
                buyer_info = {
                    "utc_day": day,
                    "window_mode": "rolling" if self.buyer_policy.rolling_window_seconds > 0 else "utc_day",
                    "rolling_window_seconds": self.buyer_policy.rolling_window_seconds,
                    "reset_at_utc": reset_at_utc,
                    "currency": self.buyer_policy.currency,
                    "max_tx_minor": self.buyer_policy.max_tx_minor,
                    "max_daily_minor": self.buyer_policy.max_daily_minor,
                    "daily_spent_minor": spent,
                    "daily_remaining_minor": max(0, self.buyer_policy.max_daily_minor - spent),
                    "min_trust_score": self.buyer_policy.min_trust_score,
                    "kill_switch_active": self.buyer_policy.kill_switch_active,
                    "max_refusals_per_window": self.buyer_policy.max_refusals_per_window,
                    "refusal_window_seconds": self.buyer_policy.refusal_window_seconds,
                    "refusal_loop_blocked_count": self._refusal_loop_blocked_count,
                    "approved_tx_count": self._buyer_tx_count,
                    "blocked_count": self._buyer_blocked_count,
                    "wal_persistent": self._conn is not None,
                }
            seller_info: dict[str, Any] | None = None
            if self.seller_policy is not None:
                seller_info = {
                    "default_min_price_minor": self.seller_policy.default_min_price_minor,
                    "sku_floor_count": len(self.seller_policy.sku_min_price_minor),
                    "max_auto_refund_minor": self.seller_policy.max_auto_refund_minor,
                    "max_discount_bps": self.seller_policy.max_discount_bps,
                    "kill_switch_active": self.seller_policy.kill_switch_active,
                    "blocked_count": self._seller_blocked_count,
                }
            return {
                "buyer_mandate": buyer_info,
                "seller_mandate": seller_info,
            }

    def release_reservation(self, reservation: SpendReservation | None, *, release_nonce: bool = True) -> None:
        """Roll back a reserved spend when the upstream merchant failed (5xx / network error / 402)."""
        if reservation is None:
            return
        with self._lock:
            cur = self._daily_spent_by_day.get(reservation.day_key, 0)
            new_spent = max(0, cur - reservation.amount_minor)
            self._daily_spent_by_day[reservation.day_key] = new_spent
            if reservation.event_ts is not None:
                self._remove_rolling_spend_locked(reservation.event_ts, reservation.amount_minor, reservation.nonce_key)
            self._buyer_tx_count = max(0, self._buyer_tx_count - 1)
            if release_nonce and reservation.nonce_key:
                self._seen_nonces.pop(reservation.nonce_key, None)
                self._delete_nonce_locked(reservation.nonce_key)
            self._persist_spend_locked(reservation.day_key, new_spent, "", -1)

    def evaluate_buyer_payment(
        self,
        *,
        payment_header: str,
        target_url: str,
        trust_score: int | None = None,
        now_utc: datetime | None = None,
        commit_spend: bool = True,
        agent_id: str = "",
    ) -> MandateDecision:
        """Enforce Buyer (A2 -> C) Spending Mandate on an outbound x402 payment header."""
        pol = self.buyer_policy
        if pol is None:
            return MandateDecision(
                allowed=True,
                direction="BUYER_A2_C",
                status_code=200,
                reason="MANDATE_NOT_CONFIGURED",
                detail="No buyer spending mandate configured",
                receipt_sha256=_decision_digest({"dir": "BUYER_A2_C", "target": target_url, "reason": "NONE"}),
            )

        now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_ts = now_dt.timestamp()
        day = _utc_day_key(now_dt)
        agent_key = (agent_id or "").strip().lower() or "default"

        with self._lock:
            spent_now, reset_at_utc = self._current_budget_state_locked(now_dt)

            # Proxy-side per-agent refusal loop breaker (v1.3.0): stops runaway retry frameworks
            # that branch on HTTP status and ignore JSON body hints.
            if pol.max_refusals_per_window > 0:
                ref_dq = self._agent_refusals.setdefault(agent_key, deque())
                ref_cutoff = now_ts - float(pol.refusal_window_seconds)
                while ref_dq and ref_dq[0] <= ref_cutoff:
                    ref_dq.popleft()
                if len(ref_dq) >= pol.max_refusals_per_window:
                    unlock_ts = ref_dq[0] + float(pol.refusal_window_seconds)
                    retry_after = max(1.0, unlock_ts - now_ts)
                    self._buyer_blocked_count += 1
                    self._refusal_loop_blocked_count += 1
                    return MandateDecision(
                        allowed=False,
                        direction="BUYER_A2_C",
                        status_code=429,
                        reason="AGENT_REFUSAL_LOOP_LOCKED",
                        detail=(
                            f"Agent '{agent_key}' hit {len(ref_dq)}/{pol.max_refusals_per_window} "
                            f"refusals within {pol.refusal_window_seconds}s; proxy fast-failing retry loop"
                        ),
                        daily_spent_minor=spent_now,
                        daily_remaining_minor=max(0, pol.max_daily_minor - spent_now),
                        retryable=False,
                        max_tx_minor=pol.max_tx_minor,
                        reset_at_utc=_epoch_to_iso_utc(unlock_ts),
                        retry_after_sec=retry_after,
                        receipt_sha256=_decision_digest({
                            "dir": "BUYER_A2_C",
                            "day": day,
                            "agent": agent_key,
                            "target": target_url,
                            "reason": "AGENT_REFUSAL_LOOP_LOCKED",
                        }),
                    )

            def _deny(reason: str, detail: str, amount: int | None = None) -> MandateDecision:
                self._buyer_blocked_count += 1
                if pol.max_refusals_per_window > 0:
                    dq = self._agent_refusals.setdefault(agent_key, deque())
                    dq.append(now_ts)
                return MandateDecision(
                    allowed=False,
                    direction="BUYER_A2_C",
                    status_code=403,
                    reason=reason,
                    detail=detail,
                    amount_minor=amount,
                    daily_spent_minor=spent_now,
                    daily_remaining_minor=max(0, pol.max_daily_minor - spent_now),
                    retryable=False,
                    max_tx_minor=pol.max_tx_minor,
                    reset_at_utc=reset_at_utc,
                    receipt_sha256=_decision_digest({
                        "dir": "BUYER_A2_C",
                        "day": day,
                        "target": target_url,
                        "reason": reason,
                        "amount": amount,
                    }),
                )

            if pol.kill_switch_active:
                return _deny("MANDATE_KILL_SWITCH_ACTIVE", "Emergency spending kill-switch is active")

            payment_obj, parse_err = parse_x402_payment_header(payment_header)
            if payment_obj is None:
                return _deny(parse_err, "Unable to decode x402 payment header")

            fields, ext_err = extract_x402_spend_fields(payment_obj)
            if fields is None:
                return _deny(ext_err, "Required payment fields missing or non-integer")

            amount = int(fields["amount_minor"])
            network = str(fields["network"])
            pay_to = str(fields["pay_to"])
            payer = str(fields["payer"])
            nonce = str(fields["nonce"])

            if pol.allowed_networks and network not in pol.allowed_networks:
                return _deny(
                    "MANDATE_NETWORK_FORBIDDEN",
                    f"Network '{network}' not in allowed_networks={list(pol.allowed_networks)}",
                    amount=amount,
                )

            if pol.allowed_payees:
                allowed_low = {p.strip().lower() for p in pol.allowed_payees if p.strip()}
                if not pay_to or pay_to.lower() not in allowed_low:
                    return _deny(
                        "MANDATE_PAYEE_NOT_ALLOWED",
                        f"Recipient '{pay_to}' is not in allowed_payees whitelist",
                        amount=amount,
                    )

            if pol.min_trust_score > 0:
                if trust_score is None or not _is_nonneg_int(trust_score) or trust_score < pol.min_trust_score:
                    return _deny(
                        "MANDATE_TRUST_SCORE_BELOW_FLOOR",
                        f"Peer trust score {trust_score!r} is below required floor {pol.min_trust_score}",
                        amount=amount,
                    )

            nonce_key = f"{network}|{payer.lower()}|{nonce.lower()}" if nonce else ""
            if nonce_key and nonce_key in self._seen_nonces:
                return _deny(
                    "MANDATE_NONCE_REPLAY_BLOCKED",
                    f"Duplicate payment nonce '{nonce}' blocked to prevent retry-loop double spend",
                    amount=amount,
                )

            if amount > pol.max_tx_minor:
                return _deny(
                    "MANDATE_TX_LIMIT_EXCEEDED",
                    f"Payment {amount} exceeds per-tx ceiling {pol.max_tx_minor} ({pol.currency})",
                    amount=amount,
                )

            if spent_now + amount > pol.max_daily_minor:
                cap_label = (
                    f"rolling {pol.rolling_window_seconds}s cap"
                    if pol.rolling_window_seconds > 0
                    else "UTC daily cap"
                )
                return _deny(
                    "MANDATE_DAILY_BUDGET_EXCEEDED",
                    f"Spend {spent_now} + {amount} exceeds {cap_label} {pol.max_daily_minor} ({pol.currency})",
                    amount=amount,
                )

            new_spent = spent_now
            reservation: SpendReservation | None = None
            if commit_spend:
                new_spent = spent_now + amount
                day_total = self._daily_spent_by_day.get(day, 0) + amount
                self._daily_spent_by_day[day] = day_total
                self._buyer_tx_count += 1
                if nonce_key:
                    if len(self._seen_nonces) >= self._max_tracked_nonces:
                        oldest = next(iter(self._seen_nonces))
                        self._seen_nonces.pop(oldest, None)
                    self._seen_nonces[nonce_key] = day
                self._persist_spend_locked(day, day_total, nonce_key, 1)
                ev_ts: float | None = None
                if pol.rolling_window_seconds > 0:
                    ev_ts = now_ts
                    self._rolling_spends.append((ev_ts, amount, nonce_key))
                    self._persist_rolling_spend_locked(ev_ts, amount, nonce_key)
                reservation = SpendReservation(
                    day_key=day,
                    amount_minor=amount,
                    nonce_key=nonce_key,
                    event_ts=ev_ts,
                )

            out_reset = (
                _epoch_to_iso_utc(self._rolling_spends[0][0] + pol.rolling_window_seconds)
                if (pol.rolling_window_seconds > 0 and self._rolling_spends)
                else reset_at_utc
            )
            return MandateDecision(
                allowed=True,
                direction="BUYER_A2_C",
                status_code=200,
                reason="ALLOW_BUYER_MANDATE",
                detail=f"Approved {amount} {pol.currency}; spent {new_spent}/{pol.max_daily_minor}",
                amount_minor=amount,
                daily_spent_minor=new_spent,
                daily_remaining_minor=max(0, pol.max_daily_minor - new_spent),
                max_tx_minor=pol.max_tx_minor,
                reset_at_utc=out_reset,
                receipt_sha256=_decision_digest({
                    "dir": "BUYER_A2_C",
                    "day": day,
                    "target": target_url,
                    "amount": amount,
                    "new_spent": new_spent,
                    "nonce_key": nonce_key,
                }),
                reservation=reservation,
            )

    def evaluate_seller_action(self, payload: dict[str, Any]) -> MandateDecision:
        """Enforce Seller (B -> A1) Price-Floor, Discount-Cap & Autonomous Refund Ceiling.

        Strictly ignores any caller-provided override flags (e.g. `admin_override`,
        `bypass_floor`, `role="admin"`) per SPEC_CLASS_13.
        """
        pol = self.seller_policy
        if pol is None:
            return MandateDecision(
                allowed=True,
                direction="SELLER_B_A1",
                status_code=200,
                reason="MANDATE_NOT_CONFIGURED",
                detail="No seller commercial guardrail configured",
                receipt_sha256=_decision_digest({"dir": "SELLER_B_A1", "reason": "NONE"}),
            )

        def _deny(reason: str, detail: str, amount: int | None = None) -> MandateDecision:
            with self._lock:
                self._seller_blocked_count += 1
            return MandateDecision(
                allowed=False,
                direction="SELLER_B_A1",
                status_code=403,
                reason=reason,
                detail=detail,
                amount_minor=amount,
                receipt_sha256=_decision_digest({"dir": "SELLER_B_A1", "reason": reason, "amount": amount}),
            )

        if pol.kill_switch_active:
            return _deny("SELLER_KILL_SWITCH_ACTIVE", "Seller autonomous commerce kill-switch is active")

        if not isinstance(payload, dict):
            return _deny("SELLER_PAYLOAD_INVALID", "Seller mandate check requires a JSON object")

        action = str(payload.get("action") or "").strip().lower()
        if action == "refund":
            refund_minor = _parse_int_amount(payload.get("refund_minor", payload.get("amount_minor")))
            if refund_minor is None:
                return _deny("SELLER_REFUND_AMOUNT_INVALID", "refund_minor must be a non-negative integer")
            if refund_minor > pol.max_auto_refund_minor:
                return _deny(
                    "SELLER_REFUND_EXCEEDS_AUTO_CAP",
                    f"Autonomous refund {refund_minor} exceeds cap {pol.max_auto_refund_minor}; human approval required",
                    amount=refund_minor,
                )
            return MandateDecision(
                allowed=True,
                direction="SELLER_B_A1",
                status_code=200,
                reason="ALLOW_SELLER_REFUND",
                detail=f"Autonomous refund {refund_minor} <= cap {pol.max_auto_refund_minor}",
                amount_minor=refund_minor,
                receipt_sha256=_decision_digest({"dir": "SELLER_B_A1", "action": "refund", "amount": refund_minor}),
            )

        if action in ("quote", "checkout", "offer"):
            sku = str(payload.get("sku") or payload.get("sku_or_skill") or "").strip()
            qty = _parse_int_amount(payload.get("quantity", 1))
            if qty is None or qty <= 0:
                return _deny("SELLER_QUANTITY_INVALID", "quantity must be a positive integer")

            unit_price = _parse_int_amount(payload.get("unit_price_minor"))
            if unit_price is None:
                return _deny("SELLER_PRICE_INVALID", "unit_price_minor must be a non-negative integer (SPEC_CLASS_09)")

            floor = pol.sku_min_price_minor.get(sku, pol.default_min_price_minor)
            if unit_price < floor:
                return _deny(
                    "SELLER_PRICE_BELOW_FLOOR",
                    f"Proposed unit price {unit_price} for '{sku or 'default'}' is below hard floor {floor}",
                    amount=unit_price * qty,
                )

            if "discount_bps" in payload:
                disc = _parse_int_amount(payload.get("discount_bps"))
                if disc is None or disc > 10_000:
                    return _deny("SELLER_DISCOUNT_INVALID", "discount_bps must be an integer in 0..10000")
                if disc > pol.max_discount_bps:
                    return _deny(
                        "SELLER_DISCOUNT_EXCEEDS_CAP",
                        f"Discount {disc} bps exceeds hard ceiling {pol.max_discount_bps} bps",
                        amount=unit_price * qty,
                    )

            total = unit_price * qty
            return MandateDecision(
                allowed=True,
                direction="SELLER_B_A1",
                status_code=200,
                reason="ALLOW_SELLER_PRICE",
                detail=f"Unit price {unit_price} >= floor {floor} (qty={qty}, total={total})",
                amount_minor=total,
                receipt_sha256=_decision_digest({
                    "dir": "SELLER_B_A1",
                    "action": action,
                    "sku": sku,
                    "unit_price": unit_price,
                    "qty": qty,
                }),
            )

        return _deny("SELLER_ACTION_UNKNOWN", f"Unsupported seller mandate action: {action!r}")


# ─── Per-Seller Sliding-Window RPM Limiter & Circuit Breaker (v1.2.0) ────────


@dataclass(frozen=True)
class SellerCircuitDecision:
    """Result of evaluating per-seller RPM limit and circuit-breaker state."""

    allowed: bool
    status_code: int
    reason: str
    detail: str
    seller_host: str
    state: str  # "CLOSED" | "OPEN" | "HALF_OPEN"
    retry_after_sec: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "allowed": self.allowed,
            "status_code": self.status_code,
            "reason": self.reason,
            "detail": self.detail,
            "seller_host": self.seller_host,
            "state": self.state,
        }
        if self.retry_after_sec > 0.0:
            out["retry_after_sec"] = round(self.retry_after_sec, 3)
        return out


@dataclass
class _SellerCircuitState:
    timestamps: deque[float] = field(default_factory=deque)
    consecutive_failures: int = 0
    state: str = "CLOSED"
    opened_at: float | None = None
    half_open_in_flight: bool = False
    success_count: int = 0
    failure_count: int = 0
    circuit_blocked_count: int = 0
    rate_limited_count: int = 0


class SellerCircuitBreaker:
    """Thread-safe per-seller sliding-window RPM limiter and failure-streak circuit breaker."""

    def __init__(
        self,
        *,
        max_rpm: int = 0,
        failure_threshold: int = 5,
        cooldown_sec: float = 30.0,
        window_sec: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not _is_nonneg_int(max_rpm):
            raise ValueError("max_rpm must be a non-negative integer")
        if not _is_nonneg_int(failure_threshold):
            raise ValueError("failure_threshold must be a non-negative integer")
        if isinstance(cooldown_sec, bool) or not isinstance(cooldown_sec, (int, float)) or not math.isfinite(cooldown_sec) or cooldown_sec < 0:
            raise ValueError("cooldown_sec must be a finite non-negative number")
        if isinstance(window_sec, bool) or not isinstance(window_sec, (int, float)) or not math.isfinite(window_sec) or window_sec <= 0:
            raise ValueError("window_sec must be a finite positive number")

        self.max_rpm = int(max_rpm)
        self.failure_threshold = int(failure_threshold)
        self.cooldown_sec = float(cooldown_sec)
        self.window_sec = float(window_sec)
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.Lock()
        self._sellers: dict[str, _SellerCircuitState] = {}
        self._circuit_blocked_total = 0
        self._rate_limited_total = 0

    def allow_request(self, seller_host: str, *, now: float | None = None) -> SellerCircuitDecision:
        """Check circuit state and sliding-window RPM limit before forwarding to a seller host."""
        key = _normalize_seller_key(seller_host)
        ts = float(now) if now is not None else self._clock()
        with self._lock:
            st = self._sellers.setdefault(key, _SellerCircuitState())

            if st.state == "OPEN":
                opened_at = st.opened_at if st.opened_at is not None else ts
                elapsed = ts - opened_at
                if elapsed < self.cooldown_sec:
                    remaining = max(0.0, self.cooldown_sec - elapsed)
                    st.circuit_blocked_count += 1
                    self._circuit_blocked_total += 1
                    return SellerCircuitDecision(
                        allowed=False,
                        status_code=503,
                        reason="SELLER_CIRCUIT_OPEN",
                        detail=f"Seller '{key}' circuit open after {st.consecutive_failures} consecutive failures; retry in {remaining:.1f}s",
                        seller_host=key,
                        state="OPEN",
                        retry_after_sec=remaining,
                    )
                st.state = "HALF_OPEN"
                st.half_open_in_flight = False

            if st.state == "HALF_OPEN" and st.half_open_in_flight:
                st.circuit_blocked_count += 1
                self._circuit_blocked_total += 1
                return SellerCircuitDecision(
                    allowed=False,
                    status_code=503,
                    reason="SELLER_CIRCUIT_OPEN",
                    detail=f"Seller '{key}' half-open recovery probe already in flight",
                    seller_host=key,
                    state="HALF_OPEN",
                    retry_after_sec=1.0,
                )

            if self.max_rpm > 0:
                cutoff = ts - self.window_sec
                while st.timestamps and st.timestamps[0] <= cutoff:
                    st.timestamps.popleft()
                if len(st.timestamps) >= self.max_rpm:
                    retry_after = max(0.0, self.window_sec - (ts - st.timestamps[0]))
                    st.rate_limited_count += 1
                    self._rate_limited_total += 1
                    return SellerCircuitDecision(
                        allowed=False,
                        status_code=429,
                        reason="SELLER_RATE_LIMITED",
                        detail=f"Seller '{key}' exceeded sliding-window limit ({self.max_rpm} req/{int(self.window_sec)}s)",
                        seller_host=key,
                        state=st.state,
                        retry_after_sec=retry_after,
                    )
                st.timestamps.append(ts)

            if st.state == "HALF_OPEN":
                st.half_open_in_flight = True

            return SellerCircuitDecision(
                allowed=True,
                status_code=200,
                reason="ALLOW_SELLER_CIRCUIT",
                detail=f"Seller '{key}' allowed ({st.state})",
                seller_host=key,
                state=st.state,
            )

    def record_success(self, seller_host: str, *, now: float | None = None) -> None:
        """Reset failure streak and close circuit after a healthy upstream seller response."""
        del now
        key = _normalize_seller_key(seller_host)
        with self._lock:
            st = self._sellers.setdefault(key, _SellerCircuitState())
            st.consecutive_failures = 0
            st.state = "CLOSED"
            st.opened_at = None
            st.half_open_in_flight = False
            st.success_count += 1

    def record_failure(self, seller_host: str, *, now: float | None = None) -> str:
        """Increment failure streak on upstream 5xx / network error; trip circuit at threshold."""
        key = _normalize_seller_key(seller_host)
        ts = float(now) if now is not None else self._clock()
        with self._lock:
            st = self._sellers.setdefault(key, _SellerCircuitState())
            st.consecutive_failures += 1
            st.failure_count += 1
            if st.state == "HALF_OPEN" or (self.failure_threshold > 0 and st.consecutive_failures >= self.failure_threshold):
                st.state = "OPEN"
                st.opened_at = ts
                st.half_open_in_flight = False
            return st.state

    def status_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        """Return a JSON-serializable operational snapshot of all tracked seller circuits."""
        ts = float(now) if now is not None else self._clock()
        cutoff = ts - self.window_sec
        with self._lock:
            sellers_out: dict[str, dict[str, Any]] = {}
            for key, st in self._sellers.items():
                while st.timestamps and st.timestamps[0] <= cutoff:
                    st.timestamps.popleft()
                effective_state = st.state
                cooldown_rem = 0.0
                if st.state == "OPEN" and st.opened_at is not None:
                    elapsed = ts - st.opened_at
                    if elapsed >= self.cooldown_sec:
                        effective_state = "HALF_OPEN"
                    else:
                        cooldown_rem = max(0.0, self.cooldown_sec - elapsed)
                sellers_out[key] = {
                    "state": effective_state,
                    "consecutive_failures": st.consecutive_failures,
                    "rpm_in_window": len(st.timestamps),
                    "success_count": st.success_count,
                    "failure_count": st.failure_count,
                    "circuit_blocked_count": st.circuit_blocked_count,
                    "rate_limited_count": st.rate_limited_count,
                    "cooldown_remaining_sec": round(cooldown_rem, 3),
                }
            return {
                "max_rpm": self.max_rpm,
                "failure_threshold": self.failure_threshold,
                "cooldown_sec": self.cooldown_sec,
                "circuit_blocked_total": self._circuit_blocked_total,
                "rate_limited_total": self._rate_limited_total,
                "sellers": sellers_out,
            }


# ─── Cryptographic Seller Quote-Lock Verification (v1.2.0) ───────────────────


def parse_quote_lock_header(raw_header: str) -> tuple[dict[str, Any] | None, str]:
    """Decode a base64url-encoded JSON `X-ArgonMesh-Quote-Lock` header (bounded <= 32 KiB)."""
    text = (raw_header or "").strip()
    if not text:
        return None, "QUOTE_LOCK_REQUIRED"
    if len(text) > 32_768:
        return None, "QUOTE_LOCK_MALFORMED"
    raw_bytes = _b64url_decode(text)
    if raw_bytes is None:
        return None, "QUOTE_LOCK_MALFORMED"
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return None, "QUOTE_LOCK_MALFORMED"
    if not isinstance(obj, dict):
        return None, "QUOTE_LOCK_MALFORMED"
    return obj, "OK"


def _resolve_ed25519_pubkey(jwks_doc: dict[str, Any] | None, kid: str) -> bytes | None:
    if not isinstance(jwks_doc, dict):
        return None
    keys = jwks_doc.get("keys")
    if not isinstance(keys, list) or not keys or len(keys) > _MAX_QUOTE_JWKS_KEYS:
        return None
    for key in keys:
        if not isinstance(key, dict):
            continue
        if key.get("kid") != kid:
            continue
        if key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
            continue
        jwk_alg = key.get("alg")
        if jwk_alg is not None and jwk_alg != "EdDSA":
            continue
        pub_bytes = _b64url_decode(str(key.get("x") or ""))
        if pub_bytes is not None and len(pub_bytes) == 32:
            return pub_bytes
    return None


def verify_quote_lock_envelope(
    quote_doc: dict[str, Any],
    jwks_doc: dict[str, Any] | None,
    *,
    max_spend_minor: int | None = None,
    spend_minor: int | None = None,
    now_utc: datetime | None = None,
) -> MandateDecision:
    """Fail-closed Ed25519 + RFC 8785 JCS verification of a Seller Quote-Lock envelope.

    Strictly enforces (CWE-347 & SPEC_CLASS_09):
      - Rejects inline key injection headers (`jwk`, `jku`, `x5u`, `x5c`, `crit`), `b64=false`,
        unprotected header injection, and any `alg != "EdDSA"`.
      - Cryptographically verifies detached Ed25519 JWS over RFC 8785 JCS canonical unsigned payload
        against `jwks_doc` (`kid` lookup).
      - Rejects missing/malformed/expired `expires_at_utc` (`QUOTE_LOCK_EXPIRED`).
      - Rejects non-integer/bool/float/negative `total_price_minor` (`QUOTE_LOCK_PRICE_INVALID`).
      - Rejects buyer spend exceeding signed `total_price_minor` (`QUOTE_LOCK_PRICE_EXCEEDED`).
    """

    def _deny(reason: str, detail: str, amount: int | None = None) -> MandateDecision:
        return MandateDecision(
            allowed=False,
            direction="BUYER_A2_C",
            status_code=403,
            reason=reason,
            detail=detail,
            amount_minor=amount,
            receipt_sha256=_decision_digest({
                "dir": "BUYER_A2_C",
                "check": "QUOTE_LOCK",
                "reason": reason,
                "amount": amount,
            }),
        )

    if not isinstance(quote_doc, dict):
        return _deny("QUOTE_LOCK_MALFORMED", "Quote-lock envelope must be a JSON object")

    schema = quote_doc.get("schema")
    if schema is not None and schema != QUOTE_LOCK_SCHEMA:
        return _deny("QUOTE_LOCK_MALFORMED", f"Unsupported quote-lock schema: {schema!r}")

    sig_obj = quote_doc.get("signature")
    if not isinstance(sig_obj, dict):
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Missing detached signature object")

    if "header" in sig_obj:
        unprot = sig_obj.get("header")
        if not isinstance(unprot, dict):
            return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Unprotected JWS header must be an object")
        bad_unprot = sorted(_FORBIDDEN_QUOTE_UNPROTECTED_HEADERS.intersection(unprot.keys()))
        if bad_unprot:
            return _deny("QUOTE_LOCK_SIGNATURE_INVALID", f"Forbidden unprotected JWS header: {bad_unprot[0]}")

    protected_b64 = sig_obj.get("protected")
    sig_b64 = sig_obj.get("signature")
    if not isinstance(protected_b64, str) or not isinstance(sig_b64, str) or not protected_b64 or not sig_b64:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Missing protected header or signature bytes")

    protected_raw = _b64url_decode(protected_b64)
    if protected_raw is None:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Invalid base64url in protected JWS header")
    try:
        header = json.loads(protected_raw.decode("utf-8"))
    except Exception:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Invalid JSON in protected JWS header")
    if not isinstance(header, dict):
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Protected JWS header must be a JSON object")

    forbidden = sorted(_FORBIDDEN_QUOTE_JWS_HEADERS.intersection(header.keys()))
    if forbidden:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", f"Forbidden inline JWS header parameter: {','.join(forbidden)}")

    if header.get("b64") is False:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Unencoded JWS payload (b64=false) is forbidden")

    if header.get("alg") != "EdDSA":
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", f"Disallowed JWS algorithm: {header.get('alg')!r} (must be 'EdDSA')")

    typ = header.get("typ")
    if typ is not None and typ != QUOTE_LOCK_SCHEMA:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", f"Mismatched JWS typ header: {typ!r}")

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Missing key id (kid) in protected JWS header")

    sig_bytes = _b64url_decode(sig_b64)
    if sig_bytes is None or len(sig_bytes) != 64:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", "Invalid Ed25519 signature length (expected 64 bytes)")

    pub_bytes = _resolve_ed25519_pubkey(jwks_doc, kid.strip())
    if pub_bytes is None:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", f"Trusted Ed25519 key not found in JWKS for kid={kid!r}")

    unsigned_doc = {k: v for k, v in quote_doc.items() if k != "signature"}
    try:
        canonical_payload = jcs_canonicalize(unsigned_doc)
    except Exception as exc:
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", f"JCS canonicalization failed: {exc}")

    payload_b64 = _b64url_encode(canonical_payload)
    signing_input = f"{protected_b64}.{payload_b64}".encode("ascii")
    if not ed25519_verify(pub_bytes, signing_input, sig_bytes):
        return _deny("QUOTE_LOCK_SIGNATURE_INVALID", f"Ed25519 signature verification failed for kid={kid!r}")

    # Signature verified; enforce TTL expiration fail-closed
    expires_dt = _parse_iso_utc(quote_doc.get("expires_at_utc"))
    if expires_dt is None:
        return _deny("QUOTE_LOCK_EXPIRED", "Missing or non-UTC ISO-8601 expires_at_utc")
    issued_raw = quote_doc.get("issued_at_utc")
    if issued_raw is not None:
        issued_dt = _parse_iso_utc(issued_raw)
        if issued_dt is None or expires_dt <= issued_dt:
            return _deny("QUOTE_LOCK_EXPIRED", "Invalid issued_at_utc or expires_at_utc <= issued_at_utc")
    check_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if check_now >= expires_dt:
        return _deny(
            "QUOTE_LOCK_EXPIRED",
            f"Quote-lock expired at {expires_dt.strftime('%Y-%m-%dT%H:%M:%SZ')} (now={check_now.strftime('%Y-%m-%dT%H:%M:%SZ')})",
        )

    # Enforce SPEC_CLASS_09 pure non-negative integer monetary pricing
    total_price_minor = quote_doc.get("total_price_minor")
    if not _is_nonneg_int(total_price_minor):
        return _deny("QUOTE_LOCK_PRICE_INVALID", "total_price_minor must be a non-negative integer (SPEC_CLASS_09)")
    total_int = int(total_price_minor)

    if "quantity" in quote_doc or "unit_price_minor" in quote_doc:
        qty = quote_doc.get("quantity")
        unit = quote_doc.get("unit_price_minor")
        if not _is_pos_int(qty) or not _is_nonneg_int(unit):
            return _deny("QUOTE_LOCK_PRICE_INVALID", "quantity and unit_price_minor must be valid integers (SPEC_CLASS_09)")
        if int(qty) * int(unit) != total_int:
            return _deny(
                "QUOTE_LOCK_PRICE_INVALID",
                f"total_price_minor ({total_int}) != quantity ({qty}) * unit_price_minor ({unit})",
                amount=total_int,
            )

    effective_spend = spend_minor if spend_minor is not None else max_spend_minor
    if effective_spend is not None:
        if not _is_nonneg_int(effective_spend):
            return _deny("QUOTE_LOCK_PRICE_INVALID", "spend_minor must be a non-negative integer (SPEC_CLASS_09)")
        if int(effective_spend) > total_int:
            return _deny(
                "QUOTE_LOCK_PRICE_EXCEEDED",
                f"Payment spend {effective_spend} exceeds signed quote total_price_minor {total_int}",
                amount=int(effective_spend),
            )

    quote_id = str(quote_doc.get("quote_id") or "").strip()
    return MandateDecision(
        allowed=True,
        direction="BUYER_A2_C",
        status_code=200,
        reason="ALLOW_QUOTE_LOCK",
        detail=f"Verified Ed25519 quote-lock (kid={kid.strip()}, total_price_minor={total_int})",
        amount_minor=total_int,
        receipt_sha256=_decision_digest({
            "dir": "BUYER_A2_C",
            "check": "QUOTE_LOCK",
            "quote_id": quote_id,
            "kid": kid.strip(),
            "total_price_minor": total_int,
        }),
    )


# ─── Client-Side x402 402-Offer Pinning (v1.3.0) ─────────────────────────────


def extract_x402_402_offers(headers: Mapping[str, Any] | None, body: bytes = b"") -> list[dict[str, Any]]:
    """Extract normalized `(network, amount_minor, pay_to)` offers from an upstream HTTP 402 response.

    Supports x402 v2 `PAYMENT-REQUIRED` / `X-PAYMENT-REQUIRED` base64/JSON headers and
    fallback JSON response bodies containing `accepts`. Strictly enforces integer minor units.
    """
    doc: dict[str, Any] | None = None
    if headers is not None:
        raw_hdr = ""
        for k, v in headers.items():
            if str(k).lower() in ("payment-required", "x-payment-required") and str(v or "").strip():
                raw_hdr = str(v).strip()
                break
        if raw_hdr:
            parsed, err = parse_x402_payment_header(raw_hdr)
            if err == "OK" and isinstance(parsed, dict):
                doc = parsed

    if doc is None and body:
        try:
            parsed_body = json.loads(body.decode("utf-8"))
            if isinstance(parsed_body, dict):
                doc = parsed_body
        except Exception:
            doc = None

    if not isinstance(doc, dict):
        return []

    raw_accepts = doc.get("accepts")
    candidates: list[Any]
    if isinstance(raw_accepts, list):
        candidates = raw_accepts
    else:
        candidates = [doc]

    offers: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    for entry in candidates:
        if not isinstance(entry, dict):
            continue
        network = str(entry.get("network") or doc.get("network") or "").strip()
        raw_amt = entry.get("amount", entry.get("maxAmountRequired"))
        amt = _parse_int_amount(raw_amt)
        pay_to = str(entry.get("payTo") or entry.get("pay_to") or "").strip().lower()
        if not network or amt is None or not pay_to:
            continue
        sig = (network, amt, pay_to)
        if sig in seen:
            continue
        seen.add(sig)
        offers.append({"network": network, "amount_minor": amt, "pay_to": pay_to})

    offers.sort(key=lambda o: (o["network"], o["pay_to"], o["amount_minor"]))
    return offers


class OfferPinStore:
    """Thread-safe client-side offer pin cache binding initial HTTP 402 offers to signed paid retries.

    Works with 100% of third-party x402 servers that do not yet sign server-side Quote-Lock envelopes:
    records `(resource, network, amount_minor, pay_to)` on HTTP 402 and blocks paid retries that drift
    to a different payee/network or exceed the pinned amount.
    """

    def __init__(
        self,
        *,
        ttl_sec: float = 300.0,
        max_entries: int = 2048,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(ttl_sec, bool) or not isinstance(ttl_sec, (int, float)) or not math.isfinite(ttl_sec) or ttl_sec <= 0:
            raise ValueError("ttl_sec must be a finite positive number")
        self.ttl_sec = float(ttl_sec)
        self._max_entries = max(16, int(max_entries))
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.Lock()
        self._pins: OrderedDict[str, tuple[float, list[dict[str, Any]], str]] = OrderedDict()
        self._recorded_total = 0
        self._verified_total = 0
        self._blocked_total = 0

    def record_402_offers(
        self,
        resource_url: str,
        offers: list[dict[str, Any]],
        *,
        now: float | None = None,
    ) -> str | None:
        if not offers:
            return None
        res_key = normalize_resource_pin_key(resource_url)
        if not res_key:
            return None
        ts = float(now) if now is not None else self._clock()
        norm_offers = sorted(
            [
                {
                    "network": str(o["network"]).strip(),
                    "amount_minor": int(o["amount_minor"]),
                    "pay_to": str(o["pay_to"]).strip().lower(),
                }
                for o in offers
                if isinstance(o, dict) and _is_nonneg_int(o.get("amount_minor")) and str(o.get("network") or "").strip() and str(o.get("pay_to") or "").strip()
            ],
            key=lambda o: (o["network"], o["pay_to"], o["amount_minor"]),
        )
        if not norm_offers:
            return None
        pin_sha = _decision_digest({"schema": "argonmesh.offer-pin/1", "resource": res_key, "offers": norm_offers})
        with self._lock:
            expired = [k for k, (exp, _, _) in self._pins.items() if ts >= exp]
            for k in expired:
                self._pins.pop(k, None)
            self._pins[res_key] = (ts + self.ttl_sec, norm_offers, pin_sha)
            self._pins.move_to_end(res_key)
            while len(self._pins) > self._max_entries:
                self._pins.popitem(last=False)
            self._recorded_total += 1
        return pin_sha

    def verify_paid_retry(
        self,
        *,
        resource_url: str,
        network: str,
        pay_to: str,
        amount_minor: int,
        require_prior_pin: bool = False,
        now: float | None = None,
    ) -> MandateDecision:
        res_key = normalize_resource_pin_key(resource_url)
        ts = float(now) if now is not None else self._clock()
        net_clean = str(network or "").strip()
        payee_low = str(pay_to or "").strip().lower()
        with self._lock:
            entry = self._pins.get(res_key)
            if entry is not None and ts >= entry[0]:
                self._pins.pop(res_key, None)
                entry = None
            if entry is None:
                if require_prior_pin:
                    self._blocked_total += 1
                    return MandateDecision(
                        allowed=False,
                        direction="BUYER_A2_C",
                        status_code=403,
                        reason="OFFER_PIN_REQUIRED",
                        detail=f"No active pinned 402 offer found for '{res_key}' (--require-offer-pin)",
                        amount_minor=amount_minor,
                        retryable=False,
                        receipt_sha256=_decision_digest({
                            "dir": "BUYER_A2_C",
                            "check": "OFFER_PIN",
                            "resource": res_key,
                            "reason": "OFFER_PIN_REQUIRED",
                        }),
                    )
                return MandateDecision(
                    allowed=True,
                    direction="BUYER_A2_C",
                    status_code=200,
                    reason="ALLOW_OFFER_PIN_UNSEEN",
                    detail=f"No prior 402 offer pinned for '{res_key}'",
                    amount_minor=amount_minor,
                    receipt_sha256=_decision_digest({"dir": "BUYER_A2_C", "check": "OFFER_PIN", "resource": res_key, "reason": "UNSEEN"}),
                )

            _exp, pinned_offers, pin_sha = entry
            self._pins.move_to_end(res_key)
            for offer in pinned_offers:
                if offer["network"] == net_clean and offer["pay_to"] == payee_low and amount_minor <= offer["amount_minor"]:
                    self._verified_total += 1
                    return MandateDecision(
                        allowed=True,
                        direction="BUYER_A2_C",
                        status_code=200,
                        reason="ALLOW_OFFER_PIN_VERIFIED",
                        detail=f"Paid retry matches pinned 402 offer ({net_clean}, {amount_minor} <= {offer['amount_minor']}, {payee_low})",
                        amount_minor=amount_minor,
                        receipt_sha256=pin_sha,
                    )

            self._blocked_total += 1
            return MandateDecision(
                allowed=False,
                direction="BUYER_A2_C",
                status_code=403,
                reason="OFFER_PIN_DRIFT_DETECTED",
                detail=(
                    f"Paid retry ({net_clean}, amount={amount_minor}, payTo={payee_low}) "
                    f"does not match pinned 402 offer(s) for '{res_key}'"
                ),
                amount_minor=amount_minor,
                retryable=False,
                receipt_sha256=pin_sha,
            )

    def status_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        ts = float(now) if now is not None else self._clock()
        with self._lock:
            expired = [k for k, (exp, _, _) in self._pins.items() if ts >= exp]
            for k in expired:
                self._pins.pop(k, None)
            return {
                "ttl_sec": self.ttl_sec,
                "active_pins": len(self._pins),
                "recorded_total": self._recorded_total,
                "verified_total": self._verified_total,
                "blocked_total": self._blocked_total,
            }
