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
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

from .policy import jcs_canonicalize


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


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

    def __post_init__(self) -> None:
        if not _is_nonneg_int(self.max_tx_minor):
            raise ValueError("max_tx_minor must be a non-negative integer (SPEC_CLASS_09)")
        if not _is_nonneg_int(self.max_daily_minor):
            raise ValueError("max_daily_minor must be a non-negative integer (SPEC_CLASS_09)")
        if not _is_nonneg_int(self.min_trust_score) or self.min_trust_score > 100:
            raise ValueError("min_trust_score must be an integer in 0..100")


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
        self._seen_nonces: dict[str, str] = {}  # nonce_key -> day_key
        self._buyer_tx_count = 0
        self._buyer_blocked_count = 0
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
        conn.commit()
        for day_key, spent_minor, tx_count in conn.execute("SELECT day_key, spent_minor, tx_count FROM mandate_daily_spend"):
            self._daily_spent_by_day[str(day_key)] = int(spent_minor)
            self._buyer_tx_count += int(tx_count)
        for nonce_key, day_key in conn.execute("SELECT nonce_key, day_key FROM mandate_seen_nonces"):
            self._seen_nonces[str(nonce_key)] = str(day_key)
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

    def status_snapshot(self, *, now_utc: datetime | None = None) -> dict[str, Any]:
        day = _utc_day_key(now_utc)
        with self._lock:
            spent = self._daily_spent_by_day.get(day, 0)
            buyer_info: dict[str, Any] | None = None
            if self.buyer_policy is not None:
                buyer_info = {
                    "utc_day": day,
                    "currency": self.buyer_policy.currency,
                    "max_tx_minor": self.buyer_policy.max_tx_minor,
                    "max_daily_minor": self.buyer_policy.max_daily_minor,
                    "daily_spent_minor": spent,
                    "daily_remaining_minor": max(0, self.buyer_policy.max_daily_minor - spent),
                    "min_trust_score": self.buyer_policy.min_trust_score,
                    "kill_switch_active": self.buyer_policy.kill_switch_active,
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

        day = _utc_day_key(now_utc)

        def _deny(reason: str, detail: str, amount: int | None = None, spent_now: int = 0) -> MandateDecision:
            self._buyer_blocked_count += 1
            return MandateDecision(
                allowed=False,
                direction="BUYER_A2_C",
                status_code=403,
                reason=reason,
                detail=detail,
                amount_minor=amount,
                daily_spent_minor=spent_now,
                daily_remaining_minor=max(0, pol.max_daily_minor - spent_now),
                receipt_sha256=_decision_digest({
                    "dir": "BUYER_A2_C",
                    "day": day,
                    "target": target_url,
                    "reason": reason,
                    "amount": amount,
                }),
            )

        with self._lock:
            spent_today = self._daily_spent_by_day.get(day, 0)
            if pol.kill_switch_active:
                return _deny("MANDATE_KILL_SWITCH_ACTIVE", "Emergency spending kill-switch is active", spent_now=spent_today)

            payment_obj, parse_err = parse_x402_payment_header(payment_header)
            if payment_obj is None:
                return _deny(parse_err, "Unable to decode x402 payment header", spent_now=spent_today)

            fields, ext_err = extract_x402_spend_fields(payment_obj)
            if fields is None:
                return _deny(ext_err, "Required payment fields missing or non-integer", spent_now=spent_today)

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
                    spent_now=spent_today,
                )

            if pol.allowed_payees:
                allowed_low = {p.strip().lower() for p in pol.allowed_payees if p.strip()}
                if not pay_to or pay_to.lower() not in allowed_low:
                    return _deny(
                        "MANDATE_PAYEE_NOT_ALLOWED",
                        f"Recipient '{pay_to}' is not in allowed_payees whitelist",
                        amount=amount,
                        spent_now=spent_today,
                    )

            if pol.min_trust_score > 0:
                if trust_score is None or not _is_nonneg_int(trust_score) or trust_score < pol.min_trust_score:
                    return _deny(
                        "MANDATE_TRUST_SCORE_BELOW_FLOOR",
                        f"Peer trust score {trust_score!r} is below required floor {pol.min_trust_score}",
                        amount=amount,
                        spent_now=spent_today,
                    )

            nonce_key = f"{network}|{payer.lower()}|{nonce.lower()}" if nonce else ""
            if nonce_key and nonce_key in self._seen_nonces:
                return _deny(
                    "MANDATE_NONCE_REPLAY_BLOCKED",
                    f"Duplicate payment nonce '{nonce}' blocked to prevent retry-loop double spend",
                    amount=amount,
                    spent_now=spent_today,
                )

            if amount > pol.max_tx_minor:
                return _deny(
                    "MANDATE_TX_LIMIT_EXCEEDED",
                    f"Payment {amount} exceeds per-tx ceiling {pol.max_tx_minor} ({pol.currency})",
                    amount=amount,
                    spent_now=spent_today,
                )

            if spent_today + amount > pol.max_daily_minor:
                return _deny(
                    "MANDATE_DAILY_BUDGET_EXCEEDED",
                    f"Spend {spent_today} + {amount} exceeds UTC daily cap {pol.max_daily_minor} ({pol.currency})",
                    amount=amount,
                    spent_now=spent_today,
                )

            new_spent = spent_today
            reservation: SpendReservation | None = None
            if commit_spend:
                new_spent = spent_today + amount
                self._daily_spent_by_day[day] = new_spent
                self._buyer_tx_count += 1
                if nonce_key:
                    if len(self._seen_nonces) >= self._max_tracked_nonces:
                        oldest = next(iter(self._seen_nonces))
                        self._seen_nonces.pop(oldest, None)
                    self._seen_nonces[nonce_key] = day
                self._persist_spend_locked(day, new_spent, nonce_key, 1)
                reservation = SpendReservation(day_key=day, amount_minor=amount, nonce_key=nonce_key)

            return MandateDecision(
                allowed=True,
                direction="BUYER_A2_C",
                status_code=200,
                reason="ALLOW_BUYER_MANDATE",
                detail=f"Approved {amount} {pol.currency}; daily spent {new_spent}/{pol.max_daily_minor}",
                amount_minor=amount,
                daily_spent_minor=new_spent,
                daily_remaining_minor=max(0, pol.max_daily_minor - new_spent),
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
