"""SQLite persistence for RB Interbank: RICS v0.2, PayID handles, Blind Pay Codes,
Automated Schedules & Payroll, Hosted Checkout Intents, Enrolled Banks, and Secure RB Cards.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from rb_interbank.addressing import (
    format_card_number,
    generate_cvv,
    generate_pay_code,
    generate_rb_card_number,
    is_valid_rb_card_number,
    normalize_card_number,
    normalize_pay_code,
    sanitize_memo,
)
from rb_interbank.totp import build_otpauth_uri, generate_totp_secret, render_qr_svg, verify_totp

INTERVAL_DELTAS: dict[str, timedelta] = {
    "hourly": timedelta(hours=1),
    "daily": timedelta(days=1),
    "weekly": timedelta(weeks=1),
    "biweekly": timedelta(weeks=2),
    "monthly": timedelta(days=30),
}

MAX_FAILED_CVV_ATTEMPTS = 5
CARD_TOKEN_TTL_SECONDS = 300
CHALLENGE_TTL_SECONDS = 300
ROUTING_TOKEN_TTL_SECONDS = 900
IDEMPOTENCY_TTL_HOURS = 24


def _default_db_path() -> Path:
    env_path = os.getenv("RB_DB_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parents[2] / "data" / "interbank.db"


def _now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now_dt().strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(raw: str) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.strptime(raw.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        try:
            return datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return None


def normalize_handle(raw: str) -> str:
    return (raw or "").strip().lstrip("@").lower()


def _hash_secret(value: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return dk.hex()


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class InterbankStore:
    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else _default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        self._pepper = self._load_or_create_pepper()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_column(self, conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS handles (
                    handle TEXT PRIMARY KEY,
                    display_handle TEXT NOT NULL,
                    discord_id TEXT NOT NULL DEFAULT '',
                    rail TEXT NOT NULL,
                    bank_code TEXT NOT NULL DEFAULT '',
                    account_id TEXT NOT NULL DEFAULT '',
                    qash_routing_no TEXT NOT NULL DEFAULT '',
                    label TEXT NOT NULL DEFAULT '',
                    party_type TEXT NOT NULL DEFAULT 'individual',
                    display_name TEXT NOT NULL DEFAULT '',
                    avatar_url TEXT NOT NULL DEFAULT '',
                    minecraft_username TEXT NOT NULL DEFAULT '',
                    minecraft_uuid TEXT NOT NULL DEFAULT '',
                    preferred_processor TEXT NOT NULL DEFAULT 'rb-interbank',
                    opted_in INTEGER NOT NULL DEFAULT 1,
                    tos_accepted_at TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS routing_tokens (
                    token TEXT PRIMARY KEY,
                    handle TEXT NOT NULL DEFAULT '',
                    rail TEXT NOT NULL,
                    bank_code TEXT NOT NULL DEFAULT '',
                    account_id TEXT NOT NULL DEFAULT '',
                    qash_routing_no TEXT NOT NULL DEFAULT '',
                    display_name TEXT NOT NULL DEFAULT '',
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS compat_transfers (
                    transfer_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    origin_processor TEXT NOT NULL,
                    origin_bank TEXT NOT NULL,
                    destination_raw TEXT NOT NULL DEFAULT '',
                    resolved_rail TEXT NOT NULL,
                    resolved_bank TEXT NOT NULL DEFAULT '',
                    resolved_account TEXT NOT NULL DEFAULT '',
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    amount_cents INTEGER NOT NULL,
                    memo TEXT NOT NULL DEFAULT '',
                    rail_hint TEXT NOT NULL DEFAULT '',
                    original_transfer_id TEXT NOT NULL DEFAULT '',
                    reversal_transfer_id TEXT NOT NULL DEFAULT '',
                    settled_at TEXT NOT NULL DEFAULT '',
                    failure_reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    key TEXT PRIMARY KEY,
                    request_hash TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS webhook_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    received_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reserve_transfers (
                    reserve_id TEXT PRIMARY KEY,
                    from_partner TEXT NOT NULL,
                    to_partner TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    frb_reference TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS payment_intents (
                    intent_id TEXT PRIMARY KEY,
                    merchant_name TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    destination_rail TEXT NOT NULL,
                    destination_address TEXT NOT NULL,
                    memo TEXT NOT NULL DEFAULT '',
                    webhook_url TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    tx_ref TEXT NOT NULL DEFAULT '',
                    payer_address TEXT NOT NULL DEFAULT '',
                    payment_method TEXT NOT NULL DEFAULT '',
                    card_last4 TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    paid_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS pay_codes (
                    code TEXT PRIMARY KEY,
                    payee_name TEXT NOT NULL,
                    payee_type TEXT NOT NULL DEFAULT 'individual',
                    payee_avatar_url TEXT NOT NULL DEFAULT '',
                    destination_rail TEXT NOT NULL,
                    destination_address TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    memo TEXT NOT NULL DEFAULT '',
                    reusable INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    uses_count INTEGER NOT NULL DEFAULT 0,
                    webhook_url TEXT NOT NULL DEFAULT '',
                    expires_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    last_paid_at TEXT NOT NULL DEFAULT '',
                    last_tx_ref TEXT NOT NULL DEFAULT '',
                    last_payer TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS schedules (
                    schedule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    payer_bank TEXT NOT NULL,
                    payer_account TEXT NOT NULL,
                    destination_raw TEXT NOT NULL,
                    destination_rail TEXT NOT NULL,
                    destination_address TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    interval TEXT NOT NULL,
                    custom_hours INTEGER NOT NULL DEFAULT 0,
                    memo TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    runs_count INTEGER NOT NULL DEFAULT 0,
                    max_runs INTEGER NOT NULL DEFAULT 0,
                    next_run_at TEXT NOT NULL,
                    last_run_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS schedule_runs (
                    run_id TEXT PRIMARY KEY,
                    schedule_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    tx_ref TEXT NOT NULL DEFAULT '',
                    error TEXT NOT NULL DEFAULT '',
                    executed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS payroll_batches (
                    payroll_id TEXT PRIMARY KEY,
                    company_name TEXT NOT NULL,
                    payer_bank TEXT NOT NULL,
                    payer_account TEXT NOT NULL,
                    interval TEXT NOT NULL DEFAULT 'once',
                    memo_prefix TEXT NOT NULL DEFAULT 'Payroll',
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    runs_count INTEGER NOT NULL DEFAULT 0,
                    next_run_at TEXT NOT NULL DEFAULT '',
                    last_run_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS payroll_items (
                    item_id TEXT PRIMARY KEY,
                    payroll_id TEXT NOT NULL,
                    employee_name TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT '',
                    destination_raw TEXT NOT NULL,
                    destination_rail TEXT NOT NULL,
                    destination_address TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    memo TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS payroll_runs (
                    run_id TEXT PRIMARY KEY,
                    payroll_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    total_cents INTEGER NOT NULL,
                    succeeded_count INTEGER NOT NULL,
                    failed_count INTEGER NOT NULL,
                    receipts_json TEXT NOT NULL,
                    executed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS bin_holds (
                    hold_id TEXT PRIMARY KEY,
                    bin_start TEXT NOT NULL,
                    bin_end TEXT NOT NULL,
                    holder_name TEXT NOT NULL,
                    holder_code TEXT NOT NULL DEFAULT '',
                    holder_type TEXT NOT NULL DEFAULT 'bank',
                    reason TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'HELD',
                    expires_at TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS enrolled_banks (
                    bank_code TEXT PRIMARY KEY,
                    bank_name TEXT NOT NULL,
                    bin_prefix TEXT UNIQUE NOT NULL,
                    api_key_hash TEXT NOT NULL,
                    webhook_url TEXT NOT NULL DEFAULT '',
                    allow_self_service_cards INTEGER NOT NULL DEFAULT 1,
                    max_self_service_cards INTEGER NOT NULL DEFAULT 5,
                    self_service_per_tx_limit_cents INTEGER NOT NULL DEFAULT 100000,
                    self_service_daily_limit_cents INTEGER NOT NULL DEFAULT 500000,
                    default_twofa_mode TEXT NOT NULL DEFAULT 'above_threshold',
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cards (
                    card_id TEXT PRIMARY KEY,
                    bank_code TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    cardholder_name TEXT NOT NULL,
                    owner_discord_id TEXT NOT NULL DEFAULT '',
                    bin_prefix TEXT NOT NULL,
                    last4 TEXT NOT NULL,
                    pan_hmac TEXT UNIQUE NOT NULL,
                    cvv_salt TEXT NOT NULL,
                    cvv_hash TEXT NOT NULL,
                    expiry_month INTEGER NOT NULL,
                    expiry_year INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    per_tx_limit_cents INTEGER NOT NULL DEFAULT 100000,
                    daily_limit_cents INTEGER NOT NULL DEFAULT 500000,
                    require_3ds_above_cents INTEGER NOT NULL DEFAULT 50000,
                    twofa_mode TEXT NOT NULL DEFAULT 'above_threshold',
                    merchant_lock TEXT NOT NULL DEFAULT '',
                    single_use INTEGER NOT NULL DEFAULT 0,
                    issued_via TEXT NOT NULL DEFAULT 'bank',
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS card_tokens (
                    token TEXT PRIMARY KEY,
                    card_id TEXT NOT NULL,
                    merchant_id TEXT NOT NULL,
                    merchant_name TEXT NOT NULL,
                    intent_id TEXT NOT NULL DEFAULT '',
                    amount_cents INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'READY',
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    used_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS card_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    card_id TEXT NOT NULL,
                    bank_code TEXT NOT NULL DEFAULT '',
                    owner_discord_id TEXT NOT NULL DEFAULT '',
                    card_last4 TEXT NOT NULL DEFAULT '',
                    merchant_id TEXT NOT NULL,
                    merchant_name TEXT NOT NULL,
                    intent_id TEXT NOT NULL DEFAULT '',
                    amount_cents INTEGER NOT NULL,
                    channel TEXT NOT NULL DEFAULT 'discord_dm',
                    otp_salt TEXT NOT NULL,
                    otp_hash TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    card_token TEXT NOT NULL DEFAULT '',
                    decision_reason TEXT NOT NULL DEFAULT '',
                    decided_at TEXT NOT NULL DEFAULT '',
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS card_authorizations (
                    auth_id TEXT PRIMARY KEY,
                    card_id TEXT NOT NULL,
                    bank_code TEXT NOT NULL,
                    card_last4 TEXT NOT NULL,
                    merchant_id TEXT NOT NULL,
                    merchant_name TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    decline_reason TEXT NOT NULL DEFAULT '',
                    tx_ref TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS card_repayments (
                    repayment_id TEXT PRIMARY KEY,
                    card_id TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    balance_after_cents INTEGER NOT NULL,
                    source_account TEXT NOT NULL DEFAULT '',
                    tx_ref TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS card_designs (
                    design_id TEXT PRIMARY KEY,
                    bank_code TEXT NOT NULL,
                    design_name TEXT NOT NULL,
                    image_filename TEXT NOT NULL DEFAULT '',
                    bank_logo_url TEXT NOT NULL DEFAULT '',
                    chip_style TEXT NOT NULL DEFAULT 'silver',
                    text_theme TEXT NOT NULL DEFAULT 'light',
                    bg_color TEXT NOT NULL DEFAULT '#16325C',
                    accent_color TEXT NOT NULL DEFAULT '#0E1E38',
                    border_color TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS totp_credentials (
                    owner_discord_id TEXT PRIMARY KEY,
                    account_label TEXT NOT NULL DEFAULT '',
                    secret TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    last_used_step INTEGER NOT NULL DEFAULT -1,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    enabled_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS user_preferences (
                    owner_discord_id TEXT PRIMARY KEY,
                    checkout_security_mode TEXT NOT NULL DEFAULT 'cvv',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS card_payouts (
                    payout_id TEXT PRIMARY KEY,
                    card_id TEXT NOT NULL,
                    bank_code TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    card_last4 TEXT NOT NULL,
                    card_type TEXT NOT NULL DEFAULT 'debit',
                    source_name TEXT NOT NULL DEFAULT '',
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    memo TEXT NOT NULL DEFAULT '',
                    payout_mode TEXT NOT NULL DEFAULT 'debit_credit',
                    status TEXT NOT NULL DEFAULT 'SETTLED',
                    tx_ref TEXT NOT NULL DEFAULT '',
                    idempotency_key TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS refunds (
                    refund_id TEXT PRIMARY KEY,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    merchant_name TEXT NOT NULL DEFAULT '',
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    reason TEXT NOT NULL DEFAULT '',
                    destination_type TEXT NOT NULL DEFAULT 'account',
                    destination_card_id TEXT NOT NULL DEFAULT '',
                    destination_address TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'SETTLED',
                    tx_ref TEXT NOT NULL DEFAULT '',
                    idempotency_key TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS merchants (
                    merchant_id TEXT PRIMARY KEY,
                    merchant_name TEXT NOT NULL,
                    destination_rail TEXT NOT NULL,
                    destination_address TEXT NOT NULL,
                    webhook_url TEXT NOT NULL DEFAULT '',
                    owner_discord_id TEXT NOT NULL DEFAULT '',
                    api_key_salt TEXT NOT NULL,
                    api_key_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mandates (
                    mandate_id TEXT PRIMARY KEY,
                    merchant_name TEXT NOT NULL,
                    destination_rail TEXT NOT NULL,
                    destination_address TEXT NOT NULL,
                    payer_bank TEXT NOT NULL,
                    payer_account TEXT NOT NULL,
                    payer_discord_id TEXT NOT NULL DEFAULT '',
                    max_amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    interval TEXT NOT NULL DEFAULT 'monthly',
                    description TEXT NOT NULL DEFAULT '',
                    webhook_url TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                    charges_count INTEGER NOT NULL DEFAULT 0,
                    total_charged_cents INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    approved_at TEXT NOT NULL DEFAULT '',
                    revoked_at TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS mandate_charges (
                    charge_id TEXT PRIMARY KEY,
                    mandate_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL DEFAULT '',
                    amount_cents INTEGER NOT NULL,
                    memo TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    tx_ref TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS escrows (
                    escrow_id TEXT PRIMARY KEY,
                    escrow_code TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    buyer_account TEXT NOT NULL DEFAULT '',
                    seller_name TEXT NOT NULL,
                    seller_rail TEXT NOT NULL,
                    seller_address TEXT NOT NULL,
                    arbitrator TEXT NOT NULL DEFAULT '',
                    amount_cents INTEGER NOT NULL,
                    currency TEXT NOT NULL DEFAULT 'RMD',
                    memo TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    funded_tx_ref TEXT NOT NULL DEFAULT '',
                    settled_tx_ref TEXT NOT NULL DEFAULT '',
                    dispute_reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ingame_deposits (
                    dc_txn_id TEXT PRIMARY KEY,
                    received_firm TEXT NOT NULL DEFAULT 'RB',
                    sender TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL,
                    memo TEXT NOT NULL DEFAULT '',
                    settled_type TEXT NOT NULL,
                    settled_ref TEXT NOT NULL,
                    routing_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            # Upgrade older databases cleanly if columns were missing
            self._ensure_column(conn, "handles", "party_type", "TEXT NOT NULL DEFAULT 'individual'")
            self._ensure_column(conn, "handles", "display_name", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "handles", "avatar_url", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "handles", "minecraft_username", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "handles", "minecraft_uuid", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "handles", "preferred_processor", "TEXT NOT NULL DEFAULT 'rb-interbank'")
            self._ensure_column(conn, "handles", "opted_in", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column(conn, "handles", "tos_accepted_at", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "payment_intents", "payment_method", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "payment_intents", "card_last4", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "payment_intents", "splits_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "pay_codes", "splits_json", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "enrolled_banks", "allow_self_service_cards", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column(conn, "enrolled_banks", "max_self_service_cards", "INTEGER NOT NULL DEFAULT 5")
            self._ensure_column(conn, "enrolled_banks", "self_service_per_tx_limit_cents", "INTEGER NOT NULL DEFAULT 100000")
            self._ensure_column(conn, "enrolled_banks", "self_service_daily_limit_cents", "INTEGER NOT NULL DEFAULT 500000")
            self._ensure_column(conn, "enrolled_banks", "default_twofa_mode", "TEXT NOT NULL DEFAULT 'above_threshold'")
            self._ensure_column(conn, "enrolled_banks", "bank_logo_url", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "enrolled_banks", "default_card_design_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "enrolled_banks", "ingame_business_name", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "enrolled_banks", "applicant_discord_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "cards", "owner_discord_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "cards", "twofa_mode", "TEXT NOT NULL DEFAULT 'above_threshold'")
            self._ensure_column(conn, "cards", "issued_via", "TEXT NOT NULL DEFAULT 'bank'")
            self._ensure_column(conn, "cards", "card_type", "TEXT NOT NULL DEFAULT 'debit'")
            self._ensure_column(conn, "cards", "credit_limit_cents", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "cards", "balance_used_cents", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "cards", "apr_bps", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "cards", "billing_cycle_day", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column(conn, "cards", "card_design_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "cards", "quick_pay_mode", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(conn, "payment_intents", "card_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "payment_intents", "refunded_cents", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "pay_codes", "last_card_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "pay_codes", "refunded_cents", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "card_challenges", "bank_code", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "card_challenges", "owner_discord_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "card_challenges", "card_last4", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "card_challenges", "channel", "TEXT NOT NULL DEFAULT 'discord_dm'")
            self._ensure_column(conn, "card_challenges", "card_token", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "card_challenges", "decision_reason", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "card_challenges", "decided_at", "TEXT NOT NULL DEFAULT ''")

    def _load_or_create_pepper(self) -> str:
        env_pepper = os.getenv("RB_CARD_PEPPER", "").strip()
        if env_pepper:
            return env_pepper
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'card_pepper'").fetchone()
            if row:
                return str(row["value"])
            pepper = secrets.token_hex(32)
            conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('card_pepper', ?)", (pepper,))
            row2 = conn.execute("SELECT value FROM meta WHERE key = 'card_pepper'").fetchone()
            return str(row2["value"]) if row2 else pepper

    def _pan_hmac(self, pan_digits: str) -> str:
        return hmac.new(self._pepper.encode("utf-8"), pan_digits.encode("utf-8"), hashlib.sha256).hexdigest()

    # ------------------------------------------------------------------
    # Universal Handles (PayID) & RICS v0.2 Identity / Routing Tokens
    # ------------------------------------------------------------------

    def upsert_handle(
        self,
        *,
        handle: str,
        rail: str,
        bank_code: str = "",
        account_id: str = "",
        qash_routing_no: str = "",
        discord_id: str = "",
        label: str = "",
        party_type: str = "individual",
        display_name: str = "",
        avatar_url: str = "",
        minecraft_username: str = "",
        minecraft_uuid: str = "",
        preferred_processor: str = "",
        opted_in: bool = True,
        tos_accepted: bool = True,
    ) -> dict[str, Any]:
        key = normalize_handle(handle)
        if not key:
            raise ValueError("Handle cannot be empty")
        display = (handle or "").strip().lstrip("@")
        now = _now_iso()
        ptype = "business" if (party_type or "").strip().lower() == "business" else "individual"
        pref_proc = preferred_processor.strip() or ("qash" if rail == "qash" else "rb-interbank")
        dname = display_name.strip() or label.strip() or display
        mc_user = minecraft_username.strip() or (display if ptype == "individual" else "")
        tos_ts = now if tos_accepted else ""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO handles (
                    handle, display_handle, discord_id, rail, bank_code, account_id,
                    qash_routing_no, label, party_type, display_name, avatar_url,
                    minecraft_username, minecraft_uuid, preferred_processor,
                    opted_in, tos_accepted_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(handle) DO UPDATE SET
                    display_handle=excluded.display_handle,
                    discord_id=excluded.discord_id,
                    rail=excluded.rail,
                    bank_code=excluded.bank_code,
                    account_id=excluded.account_id,
                    qash_routing_no=excluded.qash_routing_no,
                    label=excluded.label,
                    party_type=excluded.party_type,
                    display_name=excluded.display_name,
                    avatar_url=excluded.avatar_url,
                    minecraft_username=excluded.minecraft_username,
                    minecraft_uuid=excluded.minecraft_uuid,
                    preferred_processor=excluded.preferred_processor,
                    opted_in=excluded.opted_in,
                    tos_accepted_at=CASE WHEN excluded.tos_accepted_at != '' THEN excluded.tos_accepted_at ELSE handles.tos_accepted_at END,
                    updated_at=excluded.updated_at
                """,
                (
                    key,
                    display,
                    discord_id.strip(),
                    rail,
                    bank_code.strip().upper(),
                    account_id.strip().upper(),
                    qash_routing_no.strip().upper(),
                    label.strip(),
                    ptype,
                    dname,
                    avatar_url.strip(),
                    mc_user,
                    minecraft_uuid.strip(),
                    pref_proc,
                    1 if opted_in else 0,
                    tos_ts,
                    now,
                ),
            )
        return self.get_handle(key) or {}

    def get_handle(self, handle: str) -> dict[str, Any] | None:
        key = normalize_handle(handle)
        if not key:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM handles WHERE handle = ?", (key,)).fetchone()
        return dict(row) if row else None

    def find_opted_in_handles(self, query: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """
        RICS v0.2 §4.1 live authoritative lookup.
        Returns (exact_match, candidate_matches). Only opted-in handles are returned.
        """
        key = normalize_handle(query)
        if not key:
            return None, []
        with self._connect() as conn:
            exact = conn.execute(
                """
                SELECT * FROM handles
                WHERE opted_in = 1 AND (
                    handle = ? OR LOWER(minecraft_username) = ? OR LOWER(minecraft_uuid) = ? OR discord_id = ?
                )
                """,
                (key, key, key, key),
            ).fetchall()
            if len(exact) == 1:
                return dict(exact[0]), []
            if len(exact) > 1:
                return None, [dict(r) for r in exact]
            like = f"%{key}%"
            partial = conn.execute(
                """
                SELECT * FROM handles
                WHERE opted_in = 1 AND (
                    handle LIKE ? OR LOWER(display_name) LIKE ? OR LOWER(minecraft_username) LIKE ?
                )
                ORDER BY updated_at DESC LIMIT 8
                """,
                (like, like, like),
            ).fetchall()
        if len(partial) == 1:
            return None, [dict(partial[0])]
        return None, [dict(r) for r in partial]

    def list_handles(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM handles ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def issue_routing_token(
        self,
        *,
        handle: str = "",
        rail: str,
        bank_code: str = "",
        account_id: str = "",
        qash_routing_no: str = "",
        display_name: str = "",
        ttl_seconds: int = ROUTING_TOKEN_TTL_SECONDS,
    ) -> dict[str, Any]:
        token = f"rtok_{secrets.token_urlsafe(18)}"
        now = _now_dt()
        expires = now + timedelta(seconds=max(30, ttl_seconds))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO routing_tokens (
                    token, handle, rail, bank_code, account_id, qash_routing_no,
                    display_name, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token,
                    normalize_handle(handle),
                    rail,
                    bank_code.strip().upper(),
                    account_id.strip().upper(),
                    qash_routing_no.strip().upper(),
                    display_name.strip(),
                    _iso(expires),
                    _iso(now),
                ),
            )
        return {
            "token": token,
            "expires_at": _iso(expires),
            "rail": rail,
            "bank_code": bank_code.strip().upper(),
            "account_id": account_id.strip().upper(),
            "qash_routing_no": qash_routing_no.strip().upper(),
        }

    def resolve_routing_token(self, token: str) -> dict[str, Any] | None:
        tok = (token or "").strip()
        if not tok:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM routing_tokens WHERE token = ?", (tok,)).fetchone()
        if not row:
            return None
        rec = dict(row)
        exp = _parse_iso(rec["expires_at"])
        if exp is None or _now_dt() > exp:
            return None
        return rec

    # ------------------------------------------------------------------
    # RICS v0.2 Idempotency, Transfers, Webhooks, Reserves
    # ------------------------------------------------------------------

    def get_idempotency(self, key: str) -> dict[str, Any] | None:
        k = (key or "").strip()
        if not k:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM idempotency_keys WHERE key = ?", (k,)).fetchone()
        if not row:
            return None
        rec = dict(row)
        created = _parse_iso(rec["created_at"])
        if created and (_now_dt() - created) > timedelta(hours=IDEMPOTENCY_TTL_HOURS):
            with self._connect() as conn:
                conn.execute("DELETE FROM idempotency_keys WHERE key = ?", (k,))
            return None
        return rec

    def save_idempotency(self, key: str, request_hash: str, status_code: int, response_obj: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO idempotency_keys (key, request_hash, status_code, response_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (key.strip(), request_hash, int(status_code), json.dumps(response_obj), _now_iso()),
            )

    def record_compat_transfer(
        self,
        *,
        origin_processor: str,
        origin_bank: str,
        destination_raw: str,
        resolved_rail: str,
        resolved_bank: str,
        resolved_account: str,
        amount_cents: int,
        currency: str = "RMD",
        memo: str = "",
        rail_hint: str = "",
        status: str = "settled",
        original_transfer_id: str = "",
        failure_reason: str = "",
    ) -> dict[str, Any]:
        transfer_id = f"tr_{secrets.token_hex(10)}"
        now = _now_iso()
        settled_at = now if status == "settled" else ""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO compat_transfers (
                    transfer_id, status, origin_processor, origin_bank, destination_raw,
                    resolved_rail, resolved_bank, resolved_account, currency, amount_cents,
                    memo, rail_hint, original_transfer_id, settled_at, failure_reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    transfer_id,
                    status,
                    origin_processor.strip(),
                    origin_bank.strip().upper(),
                    destination_raw.strip(),
                    resolved_rail,
                    resolved_bank.strip().upper(),
                    resolved_account.strip(),
                    currency.strip().upper() or "RMD",
                    int(amount_cents),
                    sanitize_memo(memo),
                    rail_hint.strip(),
                    original_transfer_id.strip(),
                    settled_at,
                    failure_reason.strip(),
                    now,
                ),
            )
            if original_transfer_id and status == "settled":
                conn.execute(
                    """
                    UPDATE compat_transfers
                    SET status = 'reversed', reversal_transfer_id = ?
                    WHERE transfer_id = ? AND status = 'settled'
                    """,
                    (transfer_id, original_transfer_id.strip()),
                )
        return self.get_compat_transfer(transfer_id) or {}

    def get_compat_transfer(self, transfer_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM compat_transfers WHERE transfer_id = ?", (transfer_id.strip(),)
            ).fetchone()
        return dict(row) if row else None

    def list_compat_transfers(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM compat_transfers ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def record_webhook_event(self, event_id: str, event_type: str) -> bool:
        """Return True if newly recorded, False if duplicate X-Event-Id."""
        eid = (event_id or "").strip()
        if not eid:
            return True
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO webhook_events (event_id, event_type, received_at) VALUES (?, ?, ?)",
                (eid, event_type.strip(), _now_iso()),
            )
            return cur.rowcount == 1

    def record_reserve_transfer(
        self, *, from_partner: str, to_partner: str, amount_cents: int, frb_reference: str, status: str
    ) -> dict[str, Any]:
        rid = f"rsv_{secrets.token_hex(8)}"
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reserve_transfers (reserve_id, from_partner, to_partner, amount_cents, frb_reference, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rid, from_partner.strip().upper(), to_partner.strip().upper(), int(amount_cents), frb_reference.strip(), status, now),
            )
        return {
            "reserve_id": rid,
            "from_partner": from_partner.strip().upper(),
            "to_partner": to_partner.strip().upper(),
            "amount_cents": int(amount_cents),
            "frb_reference": frb_reference.strip(),
            "status": status,
            "created_at": now,
        }

    # ------------------------------------------------------------------
    # Hosted Payment Intents (Checkout)
    # ------------------------------------------------------------------

    @staticmethod
    def compute_splits(amount_cents: int, splits: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Compute exact cent-level split allocations for an incoming payment.
        Each split item specifies `destination`, optional `label`, and either `percent_bps` (sum == 10000)
        or `amount_cents` (sum == total amount_cents).
        """
        if not splits:
            return []
        has_bps = any("percent_bps" in s and s["percent_bps"] is not None for s in splits)
        out: list[dict[str, Any]] = []
        if has_bps:
            total_bps = sum(int(s.get("percent_bps") or 0) for s in splits)
            if total_bps != 10_000:
                raise ValueError(f"Split percent_bps must sum to 10000 (100%), got {total_bps}")
            allocated = 0
            for idx, s in enumerate(splits):
                bps = int(s.get("percent_bps") or 0)
                if bps <= 0:
                    raise ValueError("Every split percent_bps must be positive")
                part = (amount_cents * bps) // 10_000
                allocated += part
                out.append(
                    {
                        "destination": str(s.get("destination") or "").strip(),
                        "label": str(s.get("label") or s.get("destination") or "").strip(),
                        "percent_bps": bps,
                        "amount_cents": part,
                    }
                )
            # Assign any integer rounding remainder to the first split so zero cents are lost
            rem = amount_cents - allocated
            if rem > 0 and out:
                out[0]["amount_cents"] += rem
            return out

        total_fixed = sum(int(s.get("amount_cents") or 0) for s in splits)
        if total_fixed != amount_cents:
            raise ValueError(f"Fixed split amounts ({total_fixed}) must equal payment amount ({amount_cents})")
        for s in splits:
            amt = int(s.get("amount_cents") or 0)
            if amt <= 0:
                raise ValueError("Every split amount_cents must be positive")
            out.append(
                {
                    "destination": str(s.get("destination") or "").strip(),
                    "label": str(s.get("label") or s.get("destination") or "").strip(),
                    "amount_cents": amt,
                }
            )
        return out

    def create_payment_intent(
        self,
        *,
        merchant_name: str,
        amount_cents: int,
        destination_rail: str,
        destination_address: str,
        memo: str = "",
        webhook_url: str = "",
        currency: str = "RMD",
        splits: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        computed_splits = self.compute_splits(int(amount_cents), splits or [])
        intent_id = f"pi_{secrets.token_hex(8)}"
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO payment_intents (
                    intent_id, merchant_name, amount_cents, currency,
                    destination_rail, destination_address, memo, webhook_url,
                    splits_json, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
                """,
                (
                    intent_id,
                    merchant_name.strip() or "RBSoft Merchant",
                    int(amount_cents),
                    currency.strip().upper() or "RMD",
                    destination_rail,
                    destination_address.strip(),
                    sanitize_memo(memo),
                    webhook_url.strip(),
                    json.dumps(computed_splits),
                    now,
                ),
            )
        return self.get_payment_intent(intent_id) or {}

    def get_payment_intent(self, intent_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM payment_intents WHERE intent_id = ?", (intent_id.strip(),)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["splits"] = json.loads(d.pop("splits_json", "[]") or "[]")
        return d

    def list_payment_intents(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM payment_intents ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["splits"] = json.loads(d.pop("splits_json", "[]") or "[]")
            out.append(d)
        return out

    def mark_intent_paid(
        self,
        intent_id: str,
        *,
        payer_address: str,
        tx_ref: str,
        payment_method: str = "account",
        card_last4: str = "",
        card_id: str = "",
    ) -> dict[str, Any] | None:
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE payment_intents
                SET status = 'PAID', payer_address = ?, tx_ref = ?, payment_method = ?, card_last4 = ?, card_id = ?, paid_at = ?
                WHERE intent_id = ? AND status = 'OPEN'
                """,
                (
                    payer_address.strip(),
                    tx_ref.strip(),
                    payment_method.strip(),
                    card_last4.strip(),
                    card_id.strip(),
                    now,
                    intent_id.strip(),
                ),
            )
        return self.get_payment_intent(intent_id)

    # ------------------------------------------------------------------
    # Blind Pay Codes ("pay X-AEGAG")
    # ------------------------------------------------------------------

    def create_pay_code(
        self,
        *,
        payee_name: str,
        destination_rail: str,
        destination_address: str,
        amount_cents: int,
        payee_type: str = "individual",
        payee_avatar_url: str = "",
        memo: str = "",
        currency: str = "RMD",
        reusable: bool = False,
        expires_in_minutes: int | None = None,
        webhook_url: str = "",
        prefix: str = "X",
        splits: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        computed_splits = self.compute_splits(int(amount_cents), splits or [])
        now = _now_dt()
        expires_at = (
            _iso(now + timedelta(minutes=int(expires_in_minutes)))
            if expires_in_minutes and int(expires_in_minutes) > 0
            else ""
        )
        ptype = "business" if (payee_type or "").strip().lower() == "business" else "individual"
        with self._connect() as conn:
            code = ""
            for _ in range(12):
                candidate = generate_pay_code(prefix=prefix, length=5)
                exists = conn.execute("SELECT 1 FROM pay_codes WHERE code = ?", (candidate,)).fetchone()
                if not exists:
                    code = candidate
                    break
            if not code:
                raise RuntimeError("Could not allocate unique pay code")
            conn.execute(
                """
                INSERT INTO pay_codes (
                    code, payee_name, payee_type, payee_avatar_url,
                    destination_rail, destination_address, amount_cents, currency,
                    memo, reusable, status, webhook_url, splits_json, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)
                """,
                (
                    code,
                    payee_name.strip() or "RB Payee",
                    ptype,
                    payee_avatar_url.strip(),
                    destination_rail,
                    destination_address.strip(),
                    int(amount_cents),
                    currency.strip().upper() or "RMD",
                    sanitize_memo(memo),
                    1 if reusable else 0,
                    webhook_url.strip(),
                    json.dumps(computed_splits),
                    expires_at,
                    _iso(now),
                ),
            )
        return self.get_pay_code(code) or {}

    def get_pay_code(self, raw_code: str) -> dict[str, Any] | None:
        code = normalize_pay_code(raw_code)
        if not code:
            return None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM pay_codes WHERE code = ?", (code,)).fetchone()
            if not row:
                return None
            rec = dict(row)
            if rec["status"] == "OPEN" and rec["expires_at"]:
                exp = _parse_iso(rec["expires_at"])
                if exp and _now_dt() > exp:
                    conn.execute("UPDATE pay_codes SET status = 'EXPIRED' WHERE code = ?", (code,))
                    rec["status"] = "EXPIRED"
        rec["reusable"] = bool(rec["reusable"])
        rec["splits"] = json.loads(rec.pop("splits_json", "[]") or "[]")
        return rec

    @staticmethod
    def public_pay_code_view(rec: dict[str, Any]) -> dict[str, Any]:
        """Blind payer view: exposes ONLY who and how much, NEVER destination bank/account/rail."""
        return {
            "code": rec["code"],
            "pay_command": f"pay {rec['code']}",
            "pay_url": f"/pay/code/{rec['code']}",
            "payee_name": rec["payee_name"],
            "payee_type": rec["payee_type"],
            "payee_avatar_url": rec["payee_avatar_url"],
            "amount_cents": rec["amount_cents"],
            "currency": rec["currency"],
            "memo": rec["memo"],
            "reusable": bool(rec["reusable"]),
            "status": rec["status"],
            "uses_count": rec["uses_count"],
            "expires_at": rec["expires_at"],
            "created_at": rec["created_at"],
            "last_paid_at": rec["last_paid_at"],
            "last_tx_ref": rec["last_tx_ref"],
            "blind": True,
        }

    def list_pay_codes(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM pay_codes ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            rec = dict(r)
            rec["reusable"] = bool(rec["reusable"])
            out.append(self.public_pay_code_view(rec))
        return out

    def confirm_pay_code(
        self, raw_code: str, *, payer_label: str, tx_ref: str, card_id: str = ""
    ) -> dict[str, Any] | None:
        rec = self.get_pay_code(raw_code)
        if not rec:
            return None
        if rec["status"] != "OPEN":
            raise ValueError(f"Pay code is {rec['status'].lower()}")
        now = _now_iso()
        new_status = "OPEN" if rec["reusable"] else "PAID"
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE pay_codes
                SET status = ?, uses_count = uses_count + 1, last_paid_at = ?, last_tx_ref = ?, last_payer = ?, last_card_id = ?
                WHERE code = ? AND status = 'OPEN'
                """,
                (new_status, now, tx_ref.strip(), payer_label.strip(), card_id.strip(), rec["code"]),
            )
        return self.get_pay_code(rec["code"])

    def cancel_pay_code(self, raw_code: str) -> dict[str, Any] | None:
        rec = self.get_pay_code(raw_code)
        if not rec:
            return None
        with self._connect() as conn:
            conn.execute(
                "UPDATE pay_codes SET status = 'CANCELLED' WHERE code = ? AND status = 'OPEN'",
                (rec["code"],),
            )
        return self.get_pay_code(rec["code"])

    # ------------------------------------------------------------------
    # Automated Payments (Standing Orders / Schedules)
    # ------------------------------------------------------------------

    @staticmethod
    def _interval_delta(interval: str, custom_hours: int = 0) -> timedelta:
        key = (interval or "weekly").strip().lower()
        if key == "custom_hours":
            return timedelta(hours=max(1, int(custom_hours or 24)))
        if key not in INTERVAL_DELTAS:
            raise ValueError(f"Unsupported interval: {interval}")
        return INTERVAL_DELTAS[key]

    def create_schedule(
        self,
        *,
        name: str,
        payer_bank: str,
        payer_account: str,
        destination_raw: str,
        destination_rail: str,
        destination_address: str,
        amount_cents: int,
        interval: str = "weekly",
        custom_hours: int = 0,
        memo: str = "",
        currency: str = "RMD",
        max_runs: int = 0,
        next_run_at: str = "",
    ) -> dict[str, Any]:
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        delta = self._interval_delta(interval, custom_hours)
        now = _now_dt()
        next_dt = _parse_iso(next_run_at) if next_run_at else (now + delta)
        if next_dt is None:
            next_dt = now + delta
        sid = f"sch_{secrets.token_hex(8)}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO schedules (
                    schedule_id, name, payer_bank, payer_account,
                    destination_raw, destination_rail, destination_address,
                    amount_cents, currency, interval, custom_hours, memo,
                    status, runs_count, max_runs, next_run_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 0, ?, ?, ?)
                """,
                (
                    sid,
                    name.strip() or "Automated Transfer",
                    payer_bank.strip().upper(),
                    payer_account.strip().upper(),
                    destination_raw.strip(),
                    destination_rail,
                    destination_address.strip(),
                    int(amount_cents),
                    currency.strip().upper() or "RMD",
                    interval.strip().lower(),
                    int(custom_hours or 0),
                    sanitize_memo(memo),
                    max(0, int(max_runs or 0)),
                    _iso(next_dt),
                    _iso(now),
                ),
            )
        return self.get_schedule(sid) or {}

    def get_schedule(self, schedule_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM schedules WHERE schedule_id = ?", (schedule_id.strip(),)
            ).fetchone()
        return dict(row) if row else None

    def list_schedules(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM schedules WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status.strip().upper(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM schedules ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    def update_schedule(
        self,
        schedule_id: str,
        *,
        status: str | None = None,
        amount_cents: int | None = None,
        interval: str | None = None,
        memo: str | None = None,
    ) -> dict[str, Any] | None:
        cur = self.get_schedule(schedule_id)
        if not cur:
            return None
        new_status = cur["status"]
        if status:
            st = status.strip().upper()
            if st not in {"ACTIVE", "PAUSED", "CANCELLED"}:
                raise ValueError("status must be ACTIVE, PAUSED, or CANCELLED")
            new_status = st
        new_amount = cur["amount_cents"]
        if amount_cents is not None:
            if int(amount_cents) <= 0:
                raise ValueError("amount_cents must be positive")
            new_amount = int(amount_cents)
        new_interval = cur["interval"]
        if interval:
            self._interval_delta(interval, cur["custom_hours"])
            new_interval = interval.strip().lower()
        new_memo = sanitize_memo(memo) if memo is not None else cur["memo"]
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE schedules
                SET status = ?, amount_cents = ?, interval = ?, memo = ?
                WHERE schedule_id = ?
                """,
                (new_status, new_amount, new_interval, new_memo, cur["schedule_id"]),
            )
        return self.get_schedule(cur["schedule_id"])

    def get_due_schedules(self) -> list[dict[str, Any]]:
        now_str = _now_iso()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM schedules WHERE status = 'ACTIVE' AND next_run_at <= ? ORDER BY next_run_at ASC",
                (now_str,),
            ).fetchall()
        return [dict(r) for r in rows]

    def record_schedule_run(
        self, schedule_id: str, *, status: str, tx_ref: str = "", error: str = ""
    ) -> dict[str, Any]:
        sch = self.get_schedule(schedule_id)
        if not sch:
            raise ValueError("Schedule not found")
        now = _now_dt()
        run_id = f"run_{secrets.token_hex(8)}"
        delta = self._interval_delta(sch["interval"], sch["custom_hours"])
        new_runs = int(sch["runs_count"]) + (1 if status == "SETTLED" else 0)
        new_status = sch["status"]
        if sch["max_runs"] and new_runs >= int(sch["max_runs"]):
            new_status = "COMPLETED"
        next_run_at = _iso(now + delta)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO schedule_runs (run_id, schedule_id, status, amount_cents, tx_ref, error, executed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, sch["schedule_id"], status, sch["amount_cents"], tx_ref, error, _iso(now)),
            )
            conn.execute(
                """
                UPDATE schedules
                SET runs_count = ?, status = ?, last_run_at = ?, next_run_at = ?
                WHERE schedule_id = ?
                """,
                (new_runs, new_status, _iso(now), next_run_at, sch["schedule_id"]),
            )
        return {
            "run_id": run_id,
            "schedule_id": sch["schedule_id"],
            "status": status,
            "amount_cents": sch["amount_cents"],
            "tx_ref": tx_ref,
            "error": error,
            "executed_at": _iso(now),
        }

    def list_schedule_runs(self, schedule_id: str, limit: int = 30) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM schedule_runs WHERE schedule_id = ? ORDER BY executed_at DESC LIMIT ?",
                (schedule_id.strip(), limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Batch Payroll
    # ------------------------------------------------------------------

    def create_payroll(
        self,
        *,
        company_name: str,
        payer_bank: str,
        payer_account: str,
        items: list[dict[str, Any]],
        interval: str = "once",
        memo_prefix: str = "Payroll",
        currency: str = "RMD",
    ) -> dict[str, Any]:
        if not items:
            raise ValueError("Payroll requires at least one recipient")
        iv = (interval or "once").strip().lower()
        if iv != "once" and iv not in INTERVAL_DELTAS:
            raise ValueError(f"Unsupported payroll interval: {interval}")
        now = _now_dt()
        next_run = _iso(now + INTERVAL_DELTAS[iv]) if iv in INTERVAL_DELTAS else ""
        pid = f"payr_{secrets.token_hex(8)}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO payroll_batches (
                    payroll_id, company_name, payer_bank, payer_account,
                    interval, memo_prefix, currency, status, runs_count, next_run_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', 0, ?, ?)
                """,
                (
                    pid,
                    company_name.strip() or "RB Employer",
                    payer_bank.strip().upper(),
                    payer_account.strip().upper(),
                    iv,
                    sanitize_memo(memo_prefix, 80) or "Payroll",
                    currency.strip().upper() or "RMD",
                    next_run,
                    _iso(now),
                ),
            )
            for item in items:
                amt = int(item["amount_cents"])
                if amt <= 0:
                    raise ValueError("Every payroll recipient amount_cents must be positive")
                iid = f"pi_{secrets.token_hex(6)}"
                conn.execute(
                    """
                    INSERT INTO payroll_items (
                        item_id, payroll_id, employee_name, role,
                        destination_raw, destination_rail, destination_address,
                        amount_cents, memo
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        iid,
                        pid,
                        str(item.get("employee_name") or item["destination_raw"]).strip(),
                        str(item.get("role") or "").strip(),
                        str(item["destination_raw"]).strip(),
                        str(item["destination_rail"]),
                        str(item["destination_address"]).strip(),
                        amt,
                        sanitize_memo(str(item.get("memo") or "")),
                    ),
                )
        return self.get_payroll(pid) or {}

    def get_payroll(self, payroll_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM payroll_batches WHERE payroll_id = ?", (payroll_id.strip(),)
            ).fetchone()
            if not row:
                return None
            batch = dict(row)
            items = conn.execute(
                "SELECT * FROM payroll_items WHERE payroll_id = ?", (batch["payroll_id"],)
            ).fetchall()
            runs = conn.execute(
                "SELECT * FROM payroll_runs WHERE payroll_id = ? ORDER BY executed_at DESC LIMIT 20",
                (batch["payroll_id"],),
            ).fetchall()
        batch["items"] = [dict(i) for i in items]
        batch["total_cents"] = sum(int(i["amount_cents"]) for i in batch["items"])
        batch["recipient_count"] = len(batch["items"])
        parsed_runs = []
        for r in runs:
            d = dict(r)
            d["receipts"] = json.loads(d.pop("receipts_json", "[]"))
            parsed_runs.append(d)
        batch["runs"] = parsed_runs
        return batch

    def list_payrolls(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payroll_id FROM payroll_batches ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [p for r in rows if (p := self.get_payroll(r["payroll_id"]))]

    def update_payroll(self, payroll_id: str, *, status: str) -> dict[str, Any] | None:
        st = status.strip().upper()
        if st not in {"ACTIVE", "PAUSED", "CANCELLED"}:
            raise ValueError("status must be ACTIVE, PAUSED, or CANCELLED")
        with self._connect() as conn:
            conn.execute(
                "UPDATE payroll_batches SET status = ? WHERE payroll_id = ?",
                (st, payroll_id.strip()),
            )
        return self.get_payroll(payroll_id)

    def get_due_payrolls(self) -> list[dict[str, Any]]:
        now_str = _now_iso()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT payroll_id FROM payroll_batches
                WHERE status = 'ACTIVE' AND interval != 'once' AND next_run_at != '' AND next_run_at <= ?
                """,
                (now_str,),
            ).fetchall()
        return [p for r in rows if (p := self.get_payroll(r["payroll_id"]))]

    def record_payroll_run(self, payroll_id: str, receipts: list[dict[str, Any]]) -> dict[str, Any]:
        batch = self.get_payroll(payroll_id)
        if not batch:
            raise ValueError("Payroll batch not found")
        now = _now_dt()
        run_id = f"prun_{secrets.token_hex(8)}"
        succeeded = sum(1 for r in receipts if r.get("status") == "SETTLED")
        failed = len(receipts) - succeeded
        total_cents = sum(int(r.get("amount_cents") or 0) for r in receipts if r.get("status") == "SETTLED")
        run_status = "COMPLETED" if failed == 0 else ("PARTIAL" if succeeded > 0 else "FAILED")
        next_status = "COMPLETED" if batch["interval"] == "once" else batch["status"]
        next_run_at = (
            _iso(now + INTERVAL_DELTAS[batch["interval"]])
            if batch["interval"] in INTERVAL_DELTAS
            else ""
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO payroll_runs (
                    run_id, payroll_id, status, total_cents, succeeded_count, failed_count, receipts_json, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (run_id, batch["payroll_id"], run_status, total_cents, succeeded, failed, json.dumps(receipts), _iso(now)),
            )
            conn.execute(
                """
                UPDATE payroll_batches
                SET runs_count = runs_count + 1, status = ?, last_run_at = ?, next_run_at = ?
                WHERE payroll_id = ?
                """,
                (next_status, _iso(now), next_run_at, batch["payroll_id"]),
            )
        return {
            "run_id": run_id,
            "payroll_id": batch["payroll_id"],
            "status": run_status,
            "total_cents": total_cents,
            "succeeded_count": succeeded,
            "failed_count": failed,
            "receipts": receipts,
            "executed_at": _iso(now),
        }

    # ------------------------------------------------------------------
    # BIN Block Holds, Enrolled Banks & Anti-Skimming 12-Digit RB Cards
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_twofa_mode(mode: str | None, default: str = "above_threshold") -> str:
        val = (mode or default).strip().lower()
        if val not in {"always", "above_threshold", "off"}:
            raise ValueError("twofa_mode must be 'always', 'above_threshold', or 'off'")
        return val

    def _find_active_bin_hold(self, conn: sqlite3.Connection, bin_prefix: str) -> dict[str, Any] | None:
        now_str = _now_iso()
        rows = conn.execute(
            """
            SELECT * FROM bin_holds
            WHERE status = 'HELD' AND bin_start <= ? AND bin_end >= ?
              AND (expires_at = '' OR expires_at > ?)
            ORDER BY created_at ASC
            """,
            (bin_prefix, bin_prefix, now_str),
        ).fetchall()
        return dict(rows[0]) if rows else None

    def hold_bin_block(
        self,
        *,
        bin_start: str,
        bin_end: str = "",
        holder_name: str,
        holder_code: str = "",
        holder_type: str = "bank",
        reason: str = "",
        expires_in_days: int | None = None,
    ) -> dict[str, Any]:
        """Reserve/hold a 4-digit BIN or inclusive 4-digit BIN range (e.g. 4000-4099) for an issuer/bank/authority."""
        start = bin_start.strip()
        end = (bin_end or start).strip()
        if not (len(start) == 4 and start.isdigit() and len(end) == 4 and end.isdigit()):
            raise ValueError("bin_start and bin_end must be 4-digit numeric strings (e.g. 4000)")
        if int(start) > int(end):
            raise ValueError("bin_start must be <= bin_end")
        if int(end) - int(start) > 999:
            raise ValueError("Cannot hold more than 1000 BIN prefixes in a single block")
        htype = (holder_type or "bank").strip().lower()
        if htype not in {"bank", "authority", "issuer", "government", "reserved"}:
            raise ValueError("holder_type must be bank, authority, issuer, government, or reserved")
        now = _now_dt()
        exp = _iso(now + timedelta(days=int(expires_in_days))) if expires_in_days and int(expires_in_days) > 0 else ""
        hcode = holder_code.strip().upper()
        hold_id = f"binh_{secrets.token_hex(6)}"

        with self._connect() as conn:
            # Check overlap with already-assigned bank BINs
            assigned = conn.execute(
                "SELECT bank_code, bin_prefix FROM enrolled_banks WHERE bin_prefix >= ? AND bin_prefix <= ?",
                (start, end),
            ).fetchall()
            for row in assigned:
                if not hcode or row["bank_code"] != hcode:
                    raise ValueError(
                        f"BIN {row['bin_prefix']} in range {start}-{end} is already assigned to {row['bank_code']}"
                    )
            # Check overlap with existing active holds
            now_str = _iso(now)
            overlap = conn.execute(
                """
                SELECT * FROM bin_holds
                WHERE status = 'HELD' AND (expires_at = '' OR expires_at > ?)
                  AND NOT (bin_end < ? OR bin_start > ?)
                """,
                (now_str, start, end),
            ).fetchone()
            if overlap:
                raise ValueError(
                    f"BIN range {start}-{end} overlaps existing hold {overlap['hold_id']} "
                    f"({overlap['bin_start']}-{overlap['bin_end']} held by {overlap['holder_name']})"
                )
            conn.execute(
                """
                INSERT INTO bin_holds (
                    hold_id, bin_start, bin_end, holder_name, holder_code, holder_type, reason, status, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'HELD', ?, ?)
                """,
                (
                    hold_id,
                    start,
                    end,
                    holder_name.strip() or hcode or "Reserved Authority",
                    hcode,
                    htype,
                    sanitize_memo(reason, 140),
                    exp,
                    now_str,
                ),
            )
            row = conn.execute("SELECT * FROM bin_holds WHERE hold_id = ?", (hold_id,)).fetchone()
        return dict(row) if row else {}

    def list_bin_holds(self, active_only: bool = False) -> list[dict[str, Any]]:
        now_str = _now_iso()
        with self._connect() as conn:
            if active_only:
                rows = conn.execute(
                    """
                    SELECT * FROM bin_holds
                    WHERE status = 'HELD' AND (expires_at = '' OR expires_at > ?)
                    ORDER BY bin_start ASC
                    """,
                    (now_str,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM bin_holds ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def release_bin_hold(self, hold_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE bin_holds SET status = 'RELEASED' WHERE hold_id = ? AND status = 'HELD'",
                (hold_id.strip(),),
            )
            row = conn.execute("SELECT * FROM bin_holds WHERE hold_id = ?", (hold_id.strip(),)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def _public_bank_row(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "bank_code": row["bank_code"],
            "bank_name": row["bank_name"],
            "ingame_business_name": row.get("ingame_business_name") or "",
            "applicant_discord_id": row.get("applicant_discord_id") or "",
            "bin_prefix": row["bin_prefix"],
            "webhook_url": row["webhook_url"],
            "allow_self_service_cards": bool(row.get("allow_self_service_cards", 1)),
            "max_self_service_cards": int(row.get("max_self_service_cards", 5)),
            "self_service_per_tx_limit_cents": int(row.get("self_service_per_tx_limit_cents", 100_000)),
            "self_service_daily_limit_cents": int(row.get("self_service_daily_limit_cents", 500_000)),
            "default_twofa_mode": row.get("default_twofa_mode") or "above_threshold",
            "bank_logo_url": row.get("bank_logo_url") or "",
            "default_card_design_id": row.get("default_card_design_id") or "",
            "status": row["status"],
            "created_at": row["created_at"],
        }

    def enroll_bank(
        self,
        *,
        bank_code: str,
        bank_name: str,
        ingame_business_name: str = "",
        applicant_discord_id: str = "",
        bin_prefix: str = "",
        webhook_url: str = "",
        hold_id: str = "",
        allow_self_service_cards: bool = True,
        max_self_service_cards: int = 5,
        self_service_per_tx_limit_cents: int = 100_000,
        self_service_daily_limit_cents: int = 500_000,
        default_twofa_mode: str = "above_threshold",
        initial_status: str = "ACTIVE",
    ) -> tuple[dict[str, Any], str]:
        code = bank_code.strip().upper()
        if not code or len(code) < 2 or len(code) > 8 or not code.isalnum():
            raise ValueError("bank_code must be 2-8 alphanumeric characters")
        twofa_def = self._normalize_twofa_mode(default_twofa_mode)
        now = _now_iso()
        api_key = f"rbbk_{secrets.token_urlsafe(24)}"
        api_key_hash = _sha256_hex(api_key)
        with self._connect() as conn:
            existing = conn.execute("SELECT * FROM enrolled_banks WHERE bank_code = ?", (code,)).fetchone()
            if existing:
                raise ValueError(f"Bank {code} is already enrolled")
            chosen_bin = bin_prefix.strip()
            if chosen_bin:
                if not (len(chosen_bin) == 4 and chosen_bin.isdigit()):
                    raise ValueError("bin_prefix must be 4 digits (e.g. 4100)")
                clash = conn.execute("SELECT 1 FROM enrolled_banks WHERE bin_prefix = ?", (chosen_bin,)).fetchone()
                if clash:
                    raise ValueError(f"BIN {chosen_bin} is already assigned")
                hold = self._find_active_bin_hold(conn, chosen_bin)
                if hold:
                    matches_holder = bool(hold["holder_code"]) and hold["holder_code"].upper() == code
                    matches_hold_id = bool(hold_id.strip()) and hold["hold_id"] == hold_id.strip()
                    if not (matches_holder or matches_hold_id):
                        raise PermissionError(
                            f"BIN {chosen_bin} is held in block {hold['bin_start']}-{hold['bin_end']} "
                            f"for {hold['holder_name']} ({hold['holder_type']})"
                        )
            else:
                used = {
                    r["bin_prefix"]
                    for r in conn.execute("SELECT bin_prefix FROM enrolled_banks").fetchall()
                }
                chosen_bin = ""
                for candidate_int in range(4100, 4999, 10):
                    c = f"{candidate_int:04d}"
                    if c not in used and not self._find_active_bin_hold(conn, c):
                        chosen_bin = c
                        break
                if not chosen_bin:
                    raise RuntimeError("No free unheld BIN prefixes available")
            st = (initial_status or "ACTIVE").strip().upper()
            if st not in {"ACTIVE", "PENDING_REVIEW"}:
                st = "ACTIVE"
            conn.execute(
                """
                INSERT INTO enrolled_banks (
                    bank_code, bank_name, ingame_business_name, applicant_discord_id,
                    bin_prefix, api_key_hash, webhook_url,
                    allow_self_service_cards, max_self_service_cards,
                    self_service_per_tx_limit_cents, self_service_daily_limit_cents,
                    default_twofa_mode, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    code,
                    bank_name.strip() or code,
                    ingame_business_name.strip(),
                    applicant_discord_id.strip(),
                    chosen_bin,
                    api_key_hash,
                    webhook_url.strip(),
                    1 if allow_self_service_cards else 0,
                    max(0, int(max_self_service_cards)),
                    max(100, int(self_service_per_tx_limit_cents)),
                    max(100, int(self_service_daily_limit_cents)),
                    twofa_def,
                    st,
                    now,
                ),
            )
        return self.get_bank(code) or {}, api_key

    def approve_bank(self, bank_code: str) -> tuple[dict[str, Any] | None, str]:
        code = bank_code.strip().upper()
        cur = self.get_bank(code)
        if not cur:
            return None, ""
        api_key = f"rbbk_{secrets.token_urlsafe(24)}"
        with self._connect() as conn:
            conn.execute(
                "UPDATE enrolled_banks SET status = 'ACTIVE', api_key_hash = ? WHERE bank_code = ?",
                (_sha256_hex(api_key), code),
            )
        return self.get_bank(code), api_key

    def reject_bank(self, bank_code: str) -> dict[str, Any] | None:
        code = bank_code.strip().upper()
        cur = self.get_bank(code)
        if not cur:
            return None
        with self._connect() as conn:
            conn.execute("UPDATE enrolled_banks SET status = 'REJECTED' WHERE bank_code = ?", (code,))
        return self.get_bank(code)

    def ensure_sandbox_test_cards(self) -> list[dict[str, Any]]:
        """
        Idempotently ensure the built-in Sandbox Bank (SBOX) and two permanent test cards
        (1 Debit + 1 Credit) exist so /sandbox works immediately with zero setup clicks.
        """
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'sandbox_demo_cards'").fetchone()
            if row:
                try:
                    cached = json.loads(str(row["value"]))
                    if isinstance(cached, list) and len(cached) == 2:
                        # Verify both cards still exist and are ACTIVE
                        ids = [c["card_id"] for c in cached]
                        found = conn.execute(
                            "SELECT card_id, status FROM cards WHERE card_id IN (?, ?)",
                            (ids[0], ids[1]),
                        ).fetchall()
                        if len(found) == 2 and all(r["status"] == "ACTIVE" for r in found):
                            return cached
                except Exception:
                    pass

        if not self.get_bank("SBOX"):
            self.enroll_bank(
                bank_code="SBOX",
                bank_name="Sandbox Reserve Bank",
                ingame_business_name="RB Sandbox Bank",
                bin_prefix="4990",
                allow_self_service_cards=True,
                default_twofa_mode="above_threshold",
                initial_status="ACTIVE",
            )
        deb_card, deb_creds = self.issue_card(
            bank_code="SBOX",
            account_id="SBOX-DEBIT",
            cardholder_name="Sandbox Shopper",
            card_type="debit",
            per_tx_limit_cents=500_000,
            daily_limit_cents=5_000_000,
            require_3ds_above_cents=50_000,
            twofa_mode="above_threshold",
        )
        cr_card, cr_creds = self.issue_card(
            bank_code="SBOX",
            account_id="SBOX-CREDIT",
            cardholder_name="Sandbox Shopper",
            card_type="credit",
            credit_limit_cents=500_000,
            apr_bps=1800,
            per_tx_limit_cents=500_000,
            daily_limit_cents=5_000_000,
            require_3ds_above_cents=50_000,
            twofa_mode="above_threshold",
        )
        bundle = [
            {
                "label": "Test Debit Card",
                "card_type": "debit",
                "bank_name": "Sandbox Reserve Bank",
                "card_id": deb_card["card_id"],
                "card_number": deb_creds["card_number"],
                "expiry": deb_creds["expiry"],
                "cvv": deb_creds["cvv"],
            },
            {
                "label": "Test Credit Card",
                "card_type": "credit",
                "bank_name": "Sandbox Reserve Bank",
                "card_id": cr_card["card_id"],
                "card_number": cr_creds["card_number"],
                "expiry": cr_creds["expiry"],
                "cvv": cr_creds["cvv"],
            },
        ]
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('sandbox_demo_cards', ?)",
                (json.dumps(bundle),),
            )
        return bundle

    def update_bank_policy(
        self,
        bank_code: str,
        *,
        webhook_url: str | None = None,
        allow_self_service_cards: bool | None = None,
        max_self_service_cards: int | None = None,
        self_service_per_tx_limit_cents: int | None = None,
        self_service_daily_limit_cents: int | None = None,
        default_twofa_mode: str | None = None,
    ) -> dict[str, Any] | None:
        cur = self.get_bank(bank_code)
        if not cur:
            return None
        new_wh = webhook_url.strip() if webhook_url is not None else cur["webhook_url"]
        new_allow = cur["allow_self_service_cards"] if allow_self_service_cards is None else bool(allow_self_service_cards)
        new_max = cur["max_self_service_cards"] if max_self_service_cards is None else max(0, int(max_self_service_cards))
        new_ptx = (
            cur["self_service_per_tx_limit_cents"]
            if self_service_per_tx_limit_cents is None
            else max(100, int(self_service_per_tx_limit_cents))
        )
        new_daily = (
            cur["self_service_daily_limit_cents"]
            if self_service_daily_limit_cents is None
            else max(100, int(self_service_daily_limit_cents))
        )
        new_twofa = (
            self._normalize_twofa_mode(default_twofa_mode)
            if default_twofa_mode is not None
            else cur["default_twofa_mode"]
        )
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE enrolled_banks
                SET webhook_url = ?, allow_self_service_cards = ?, max_self_service_cards = ?,
                    self_service_per_tx_limit_cents = ?, self_service_daily_limit_cents = ?,
                    default_twofa_mode = ?
                WHERE bank_code = ?
                """,
                (new_wh, 1 if new_allow else 0, new_max, new_ptx, new_daily, new_twofa, cur["bank_code"]),
            )
        return self.get_bank(cur["bank_code"])

    def get_bank(self, bank_code: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM enrolled_banks WHERE bank_code = ?",
                (bank_code.strip().upper(),),
            ).fetchone()
        return self._public_bank_row(dict(row)) if row else None

    def list_banks(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM enrolled_banks ORDER BY created_at DESC"
            ).fetchall()
        return [self._public_bank_row(dict(r)) for r in rows]

    def verify_bank_key(self, bank_code: str, api_key: str) -> bool:
        if not bank_code or not api_key:
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT api_key_hash FROM enrolled_banks WHERE bank_code = ? AND status = 'ACTIVE'",
                (bank_code.strip().upper(),),
            ).fetchone()
        if not row:
            return False
        return hmac.compare_digest(str(row["api_key_hash"]), _sha256_hex(api_key.strip()))

    @staticmethod
    def _public_card_row(row: dict[str, Any]) -> dict[str, Any]:
        ctype = (row.get("card_type") or "debit").lower()
        climit = int(row.get("credit_limit_cents") or 0)
        bused = int(row.get("balance_used_cents") or 0)
        return {
            "card_id": row["card_id"],
            "bank_code": row["bank_code"],
            "account_id": row["account_id"],
            "cardholder_name": row["cardholder_name"],
            "owner_discord_id": row.get("owner_discord_id") or "",
            "card_type": ctype,
            "credit_limit_cents": climit,
            "balance_used_cents": bused,
            "available_credit_cents": max(0, climit - bused) if ctype == "credit" else 0,
            "apr_bps": int(row.get("apr_bps") or 0),
            "billing_cycle_day": int(row.get("billing_cycle_day") or 1),
            "card_design_id": row.get("card_design_id") or "",
            "bin_prefix": row["bin_prefix"],
            "last4": row["last4"],
            "masked_pan": f"{row['bin_prefix']} •••• {row['last4']}",
            "expiry": f"{int(row['expiry_month']):02d}/{int(row['expiry_year']) % 100:02d}",
            "expiry_month": int(row["expiry_month"]),
            "expiry_year": int(row["expiry_year"]),
            "status": row["status"],
            "per_tx_limit_cents": int(row["per_tx_limit_cents"]),
            "daily_limit_cents": int(row["daily_limit_cents"]),
            "require_3ds_above_cents": int(row["require_3ds_above_cents"]),
            "twofa_mode": row.get("twofa_mode") or "above_threshold",
            "quick_pay_mode": row.get("quick_pay_mode") or "default",
            "merchant_lock": row["merchant_lock"],
            "single_use": bool(row["single_use"]),
            "issued_via": row.get("issued_via") or "bank",
            "failed_attempts": int(row["failed_attempts"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def issue_card(
        self,
        *,
        bank_code: str,
        account_id: str,
        cardholder_name: str,
        owner_discord_id: str = "",
        card_type: str = "debit",
        credit_limit_cents: int = 0,
        apr_bps: int = 0,
        billing_cycle_day: int = 1,
        card_design_id: str = "",
        per_tx_limit_cents: int = 100_000,
        daily_limit_cents: int = 500_000,
        require_3ds_above_cents: int = 50_000,
        twofa_mode: str | None = None,
        merchant_lock: str = "",
        single_use: bool = False,
        issued_via: str = "bank",
        expiry_months: int = 36,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        bank = self.get_bank(bank_code)
        if not bank or bank["status"] != "ACTIVE":
            raise ValueError(f"Bank '{bank_code}' is not enrolled or inactive")
        if not account_id.strip():
            raise ValueError("account_id is required")
        ctype = (card_type or "debit").strip().lower()
        if ctype not in {"debit", "credit"}:
            raise ValueError("card_type must be 'debit' or 'credit'")
        climit = int(credit_limit_cents or 0)
        if ctype == "credit" and climit <= 0:
            climit = max(100_000, int(daily_limit_cents or 500_000))
        tmode = self._normalize_twofa_mode(twofa_mode, default=bank["default_twofa_mode"])
        now = _now_dt()
        exp_dt = now + timedelta(days=30 * max(1, min(60, int(expiry_months))))
        exp_month = exp_dt.month
        exp_year = exp_dt.year
        card_id = f"card_{secrets.token_hex(8)}"
        cvv = generate_cvv()
        cvv_salt = secrets.token_hex(16)
        cvv_hash = _hash_secret(cvv, cvv_salt)
        chosen_design = card_design_id.strip() or bank.get("default_card_design_id", "")

        with self._connect() as conn:
            pan = ""
            pan_hmac = ""
            for _ in range(10):
                candidate = generate_rb_card_number(bank["bin_prefix"])
                chmac = self._pan_hmac(candidate)
                if not conn.execute("SELECT 1 FROM cards WHERE pan_hmac = ?", (chmac,)).fetchone():
                    pan = candidate
                    pan_hmac = chmac
                    break
            if not pan:
                raise RuntimeError("Could not allocate unique card number")
            conn.execute(
                """
                INSERT INTO cards (
                    card_id, bank_code, account_id, cardholder_name, owner_discord_id,
                    card_type, credit_limit_cents, balance_used_cents, apr_bps, billing_cycle_day, card_design_id,
                    bin_prefix, last4, pan_hmac, cvv_salt, cvv_hash,
                    expiry_month, expiry_year, status,
                    per_tx_limit_cents, daily_limit_cents, require_3ds_above_cents,
                    twofa_mode, merchant_lock, single_use, issued_via, failed_attempts,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    card_id,
                    bank["bank_code"],
                    account_id.strip().upper(),
                    cardholder_name.strip() or account_id.strip().upper(),
                    owner_discord_id.strip(),
                    ctype,
                    climit,
                    max(0, int(apr_bps or 0)),
                    max(1, min(28, int(billing_cycle_day or 1))),
                    chosen_design,
                    bank["bin_prefix"],
                    pan[-4:],
                    pan_hmac,
                    cvv_salt,
                    cvv_hash,
                    exp_month,
                    exp_year,
                    max(100, int(per_tx_limit_cents)),
                    max(100, int(daily_limit_cents)),
                    max(0, int(require_3ds_above_cents)),
                    tmode,
                    merchant_lock.strip(),
                    1 if single_use else 0,
                    issued_via.strip() or "bank",
                    _iso(now),
                    _iso(now),
                ),
            )
        masked = self.get_card(card_id) or {}
        one_time = {
            "card_number": format_card_number(pan),
            "raw_number": pan,
            "expiry": f"{exp_month:02d}/{exp_year % 100:02d}",
            "expiry_month": f"{exp_month:02d}",
            "expiry_year": str(exp_year),
            "cvv": cvv,
        }
        return masked, one_time

    def issue_self_service_card(
        self,
        *,
        bank_code: str,
        account_id: str,
        cardholder_name: str,
        owner_discord_id: str,
        per_tx_limit_cents: int | None = None,
        daily_limit_cents: int | None = None,
        require_3ds_above_cents: int | None = None,
        twofa_mode: str | None = None,
        merchant_lock: str = "",
        single_use: bool = False,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """Issue a card directly for a user if their issuing bank allows self-service cards."""
        bank = self.get_bank(bank_code)
        if not bank or bank["status"] != "ACTIVE":
            raise ValueError(f"Bank '{bank_code}' is not enrolled or inactive")
        if not bank["allow_self_service_cards"]:
            raise PermissionError(f"{bank['bank_name']} does not allow self-service card issuance")
        if not owner_discord_id.strip():
            raise ValueError("owner_discord_id is required for self-service cards (used for Discord DM 2FA)")

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM cards
                WHERE bank_code = ? AND owner_discord_id = ? AND status != 'REVOKED'
                """,
                (bank["bank_code"], owner_discord_id.strip()),
            ).fetchone()
            active_count = int(row["cnt"]) if row else 0
        max_cards = int(bank["max_self_service_cards"])
        if max_cards > 0 and active_count >= max_cards:
            raise PermissionError(
                f"Self-service card limit reached ({max_cards} active/frozen cards at {bank['bank_code']})"
            )

        cap_ptx = int(bank["self_service_per_tx_limit_cents"])
        cap_daily = int(bank["self_service_daily_limit_cents"])
        ptx = min(cap_ptx, int(per_tx_limit_cents)) if per_tx_limit_cents is not None else cap_ptx
        daily = min(cap_daily, int(daily_limit_cents)) if daily_limit_cents is not None else cap_daily
        t3ds = int(require_3ds_above_cents) if require_3ds_above_cents is not None else min(50_000, ptx)
        return self.issue_card(
            bank_code=bank["bank_code"],
            account_id=account_id,
            cardholder_name=cardholder_name,
            owner_discord_id=owner_discord_id,
            per_tx_limit_cents=ptx,
            daily_limit_cents=daily,
            require_3ds_above_cents=t3ds,
            twofa_mode=twofa_mode or bank["default_twofa_mode"],
            merchant_lock=merchant_lock,
            single_use=single_use,
            issued_via="self_service",
        )

    def get_card(self, card_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cards WHERE card_id = ?", (card_id.strip(),)).fetchone()
        return self._public_card_row(dict(row)) if row else None

    def list_cards(
        self,
        bank_code: str | None = None,
        owner_discord_id: str | None = None,
        account_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if bank_code:
            clauses.append("bank_code = ?")
            params.append(bank_code.strip().upper())
        if owner_discord_id:
            clauses.append("owner_discord_id = ?")
            params.append(owner_discord_id.strip())
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id.strip().upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM cards {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [self._public_card_row(dict(r)) for r in rows]

    def update_card(
        self,
        card_id: str,
        *,
        status: str | None = None,
        per_tx_limit_cents: int | None = None,
        daily_limit_cents: int | None = None,
        require_3ds_above_cents: int | None = None,
        twofa_mode: str | None = None,
        quick_pay_mode: str | None = None,
        merchant_lock: str | None = None,
        rotate_cvv: bool = False,
        verify_owner_discord_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cards WHERE card_id = ?", (card_id.strip(),)).fetchone()
            if not row:
                return None, None
            cur = dict(row)
            if verify_owner_discord_id is not None:
                if not cur.get("owner_discord_id") or cur["owner_discord_id"] != verify_owner_discord_id.strip():
                    raise PermissionError("Card does not belong to the specified Discord user")
            if cur["status"] == "REVOKED" and status and status.upper() != "REVOKED":
                raise ValueError("Revoked cards cannot be reactivated")
            new_status = cur["status"]
            reset_failures = False
            if status:
                st = status.strip().upper()
                if st not in {"ACTIVE", "FROZEN", "REVOKED"}:
                    raise ValueError("status must be ACTIVE, FROZEN, or REVOKED")
                new_status = st
                if st == "ACTIVE":
                    reset_failures = True
            new_per_tx = int(per_tx_limit_cents) if per_tx_limit_cents is not None else int(cur["per_tx_limit_cents"])
            new_daily = int(daily_limit_cents) if daily_limit_cents is not None else int(cur["daily_limit_cents"])
            new_3ds = int(require_3ds_above_cents) if require_3ds_above_cents is not None else int(cur["require_3ds_above_cents"])
            new_twofa = (
                self._normalize_twofa_mode(twofa_mode)
                if twofa_mode is not None
                else (cur.get("twofa_mode") or "above_threshold")
            )
            new_quick_pay = (
                self._normalize_quick_pay_mode(quick_pay_mode, allow_default=True)
                if quick_pay_mode is not None
                else (cur.get("quick_pay_mode") or "default")
            )
            new_lock = merchant_lock.strip() if merchant_lock is not None else cur["merchant_lock"]
            cvv_salt = cur["cvv_salt"]
            cvv_hash = cur["cvv_hash"]
            rotated_cvv: str | None = None
            if rotate_cvv:
                rotated_cvv = generate_cvv()
                cvv_salt = secrets.token_hex(16)
                cvv_hash = _hash_secret(rotated_cvv, cvv_salt)
            conn.execute(
                """
                UPDATE cards
                SET status = ?, per_tx_limit_cents = ?, daily_limit_cents = ?,
                    require_3ds_above_cents = ?, twofa_mode = ?, quick_pay_mode = ?, merchant_lock = ?,
                    cvv_salt = ?, cvv_hash = ?,
                    failed_attempts = CASE WHEN ? THEN 0 ELSE failed_attempts END,
                    updated_at = ?
                WHERE card_id = ?
                """,
                (
                    new_status,
                    max(100, new_per_tx),
                    max(100, new_daily),
                    max(0, new_3ds),
                    new_twofa,
                    new_quick_pay,
                    new_lock,
                    cvv_salt,
                    cvv_hash,
                    1 if reset_failures else 0,
                    _now_iso(),
                    cur["card_id"],
                ),
            )
        return self.get_card(cur["card_id"]), rotated_cvv

    def _record_auth_event(
        self,
        conn: sqlite3.Connection,
        *,
        card_id: str,
        bank_code: str,
        card_last4: str,
        merchant_id: str,
        merchant_name: str,
        amount_cents: int,
        status: str,
        decline_reason: str = "",
        tx_ref: str = "",
    ) -> None:
        conn.execute(
            """
            INSERT INTO card_authorizations (
                auth_id, card_id, bank_code, card_last4, merchant_id, merchant_name,
                amount_cents, status, decline_reason, tx_ref, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"auth_{secrets.token_hex(8)}",
                card_id,
                bank_code,
                card_last4,
                merchant_id,
                merchant_name,
                int(amount_cents),
                status,
                decline_reason,
                tx_ref,
                _now_iso(),
            ),
        )

    def _daily_spend_cents(self, conn: sqlite3.Connection, card_id: str) -> int:
        day_start = _now_dt().strftime("%Y-%m-%dT00:00:00Z")
        row = conn.execute(
            """
            SELECT COALESCE(SUM(amount_cents), 0) AS total
            FROM card_authorizations
            WHERE card_id = ? AND status = 'APPROVED' AND created_at >= ?
            """,
            (card_id, day_start),
        ).fetchone()
        return int(row["total"]) if row else 0

    def _mint_card_token(
        self,
        conn: sqlite3.Connection,
        *,
        card_id: str,
        merchant_id: str,
        merchant_name: str,
        intent_id: str,
        amount_cents: int,
    ) -> dict[str, Any]:
        token = f"ctok_{secrets.token_urlsafe(20)}"
        now = _now_dt()
        exp = _iso(now + timedelta(seconds=CARD_TOKEN_TTL_SECONDS))
        conn.execute(
            """
            INSERT INTO card_tokens (
                token, card_id, merchant_id, merchant_name, intent_id, amount_cents, status, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'READY', ?, ?)
            """,
            (token, card_id, merchant_id, merchant_name, intent_id, int(amount_cents), exp, _iso(now)),
        )
        return {"token": token, "expires_at": exp}

    @staticmethod
    def _normalize_quick_pay_mode(mode: str | None, *, allow_default: bool = False) -> str:
        val = (mode or ("default" if allow_default else "cvv")).strip().lower()
        allowed = {"auto", "cvv", "2fa", "cvv_and_2fa"}
        if allow_default:
            allowed.add("default")
        if val not in allowed:
            raise ValueError(f"quick_pay_mode must be one of: {', '.join(sorted(allowed))}")
        return val

    def get_user_checkout_pref(self, owner_discord_id: str) -> dict[str, Any]:
        uid = (owner_discord_id or "").strip()
        if not uid:
            return {"owner_discord_id": "", "checkout_security_mode": "cvv"}
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM user_preferences WHERE owner_discord_id = ?", (uid,)
            ).fetchone()
        if not row:
            return {"owner_discord_id": uid, "checkout_security_mode": "cvv"}
        return {
            "owner_discord_id": uid,
            "checkout_security_mode": str(row["checkout_security_mode"]),
            "updated_at": str(row["updated_at"]),
        }

    def set_user_checkout_pref(
        self, owner_discord_id: str, checkout_security_mode: str, *, apply_to_all_cards: bool = False
    ) -> dict[str, Any]:
        uid = (owner_discord_id or "").strip()
        if not uid:
            raise ValueError("owner_discord_id is required")
        mode = self._normalize_quick_pay_mode(checkout_security_mode, allow_default=False)
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO user_preferences (owner_discord_id, checkout_security_mode, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(owner_discord_id) DO UPDATE SET
                    checkout_security_mode = excluded.checkout_security_mode,
                    updated_at = excluded.updated_at
                """,
                (uid, mode, now),
            )
            if apply_to_all_cards:
                conn.execute(
                    "UPDATE cards SET quick_pay_mode = 'default', updated_at = ? WHERE owner_discord_id = ?",
                    (now, uid),
                )
        return {"owner_discord_id": uid, "checkout_security_mode": mode, "updated_at": now}

    def _resolve_card_design_in_conn(self, conn: sqlite3.Connection, card: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
        bank_row = conn.execute(
            "SELECT bank_name, webhook_url, bank_logo_url, default_card_design_id FROM enrolled_banks WHERE bank_code = ?",
            (card["bank_code"],),
        ).fetchone()
        bank_name = str(bank_row["bank_name"]) if bank_row else card["bank_code"]
        bank_wh = str(bank_row["webhook_url"]) if bank_row else ""
        design_id = (card.get("card_design_id") or "") or (str(bank_row["default_card_design_id"]) if bank_row else "")
        design_row = (
            conn.execute("SELECT * FROM card_designs WHERE design_id = ?", (design_id,)).fetchone()
            if design_id
            else None
        )
        design_info = self._public_design_row(dict(design_row)) if design_row else {
            "bank_code": card["bank_code"],
            "bank_logo_url": str(bank_row["bank_logo_url"]) if bank_row else "",
            "chip_style": "silver",
            "text_theme": "light",
            "bg_color": "#16325C",
            "accent_color": "#0E1E38",
            "image_url": "",
        }
        return bank_name, bank_wh, design_info

    def list_saved_cards_for_user(self, owner_discord_id: str, *, active_only: bool = True) -> list[dict[str, Any]]:
        uid = (owner_discord_id or "").strip()
        if not uid:
            return []
        default_mode = self.get_user_checkout_pref(uid)["checkout_security_mode"]
        with self._connect() as conn:
            sql = "SELECT * FROM cards WHERE owner_discord_id = ?"
            if active_only:
                sql += " AND status = 'ACTIVE'"
            sql += " ORDER BY created_at DESC LIMIT 30"
            rows = conn.execute(sql, (uid,)).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                raw = dict(r)
                pub = self._public_card_row(raw)
                bank_name, _, design_info = self._resolve_card_design_in_conn(conn, raw)
                card_mode = raw.get("quick_pay_mode") or "default"
                pub["effective_quick_pay_mode"] = default_mode if card_mode == "default" else card_mode
                pub["bank_name"] = bank_name
                pub["card_design"] = design_info
                out.append(pub)
        return out

    def authorize_saved_card_and_tokenize(
        self,
        *,
        owner_discord_id: str,
        card_id: str,
        merchant_id: str,
        merchant_name: str,
        amount_cents: int,
        intent_id: str = "",
        cvv: str = "",
    ) -> dict[str, Any]:
        """
        Authorize a saved RB Card for an authenticated Discord user inside hosted checkout,
        respecting their configured security mode (`auto`, `cvv`, `2fa`, `cvv_and_2fa`).
        """
        uid = (owner_discord_id or "").strip()
        if not uid:
            raise PermissionError("Discord sign-in required for saved card checkout")
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        default_mode = self.get_user_checkout_pref(uid)["checkout_security_mode"]
        now = _now_dt()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM cards WHERE card_id = ? AND owner_discord_id = ?",
                (card_id.strip(), uid),
            ).fetchone()
            if not row:
                raise PermissionError("Saved card not found for this Discord account")
            card = dict(row)
            if card["status"] != "ACTIVE":
                self._record_auth_event(
                    conn, card_id=card["card_id"], bank_code=card["bank_code"], card_last4=card["last4"],
                    merchant_id=merchant_id, merchant_name=merchant_name, amount_cents=amount_cents,
                    status="DECLINED", decline_reason=f"CARD_{card['status']}",
                )
                conn.commit()
                raise PermissionError(f"Card is {card['status'].lower()}")
            if (int(card["expiry_year"]), int(card["expiry_month"])) < (now.year, now.month):
                raise PermissionError("Card has expired")

            card_mode = card.get("quick_pay_mode") or "default"
            eff_mode = default_mode if card_mode == "default" else card_mode

            # Step 1: CVV verification when required by user's security preference
            if eff_mode in {"cvv", "cvv_and_2fa"}:
                cvv_clean = (cvv or "").strip()
                if not cvv_clean:
                    raise PermissionError("CVV is required by your card security settings")
                if not hmac.compare_digest(_hash_secret(cvv_clean, card["cvv_salt"]), card["cvv_hash"]):
                    fails = int(card["failed_attempts"]) + 1
                    new_status = "FROZEN" if fails >= MAX_CARD_FAILED_ATTEMPTS else card["status"]
                    conn.execute(
                        "UPDATE cards SET failed_attempts = ?, status = ?, updated_at = ? WHERE card_id = ?",
                        (fails, new_status, _iso(now), card["card_id"]),
                    )
                    self._record_auth_event(
                        conn, card_id=card["card_id"], bank_code=card["bank_code"], card_last4=card["last4"],
                        merchant_id=merchant_id, merchant_name=merchant_name, amount_cents=amount_cents,
                        status="DECLINED",
                        decline_reason="SKIMMING_LOCKOUT" if new_status == "FROZEN" else "INVALID_CVV",
                    )
                    conn.commit()
                    if new_status == "FROZEN":
                        raise PermissionError("Card automatically frozen after repeated invalid CVV attempts")
                    raise PermissionError("Invalid CVV")

            # Reset failure counter on valid saved-card auth
            if int(card["failed_attempts"]) > 0:
                conn.execute("UPDATE cards SET failed_attempts = 0 WHERE card_id = ?", (card["card_id"],))

            # Merchant lock check
            lock = (card["merchant_lock"] or "").strip()
            if lock and lock.upper() != "AUTO" and lock.lower() != merchant_name.strip().lower():
                self._record_auth_event(
                    conn, card_id=card["card_id"], bank_code=card["bank_code"], card_last4=card["last4"],
                    merchant_id=merchant_id, merchant_name=merchant_name, amount_cents=amount_cents,
                    status="DECLINED", decline_reason="MERCHANT_LOCK_MISMATCH",
                )
                conn.commit()
                raise PermissionError(f"Card is merchant-locked to '{lock}'")

            # Spend & credit limits
            if amount_cents > int(card["per_tx_limit_cents"]):
                self._record_auth_event(
                    conn, card_id=card["card_id"], bank_code=card["bank_code"], card_last4=card["last4"],
                    merchant_id=merchant_id, merchant_name=merchant_name, amount_cents=amount_cents,
                    status="DECLINED", decline_reason="PER_TX_LIMIT_EXCEEDED",
                )
                conn.commit()
                raise PermissionError("Amount exceeds card per-transaction limit")

            if self._daily_spend_cents(conn, card["card_id"]) + amount_cents > int(card["daily_limit_cents"]):
                self._record_auth_event(
                    conn, card_id=card["card_id"], bank_code=card["bank_code"], card_last4=card["last4"],
                    merchant_id=merchant_id, merchant_name=merchant_name, amount_cents=amount_cents,
                    status="DECLINED", decline_reason="DAILY_LIMIT_EXCEEDED",
                )
                conn.commit()
                raise PermissionError("Amount exceeds card daily spend limit")

            if (card.get("card_type") or "debit") == "credit":
                climit = int(card.get("credit_limit_cents") or 0)
                cused = int(card.get("balance_used_cents") or 0)
                if climit > 0 and cused + amount_cents > climit:
                    self._record_auth_event(
                        conn, card_id=card["card_id"], bank_code=card["bank_code"], card_last4=card["last4"],
                        merchant_id=merchant_id, merchant_name=merchant_name, amount_cents=amount_cents,
                        status="DECLINED", decline_reason="CREDIT_LIMIT_EXCEEDED",
                    )
                    conn.commit()
                    raise PermissionError("Amount exceeds credit card available credit limit")

            bank_name, bank_wh, design_info = self._resolve_card_design_in_conn(conn, card)
            totp_row = conn.execute(
                "SELECT enabled FROM totp_credentials WHERE owner_discord_id = ? AND enabled = 1",
                (uid,),
            ).fetchone()
            totp_enrolled = bool(totp_row)

            # Step 2: 2FA when required by user's quick-pay preference
            if eff_mode in {"2fa", "cvv_and_2fa"}:
                challenge_id = f"chl_{secrets.token_hex(8)}"
                otp = f"{secrets.randbelow(1_000_000):06d}"
                otp_salt = secrets.token_hex(12)
                otp_hash = _hash_secret(otp, otp_salt)
                exp = _iso(now + timedelta(seconds=CHALLENGE_TTL_SECONDS))
                conn.execute(
                    """
                    INSERT INTO card_challenges (
                        challenge_id, card_id, bank_code, owner_discord_id, card_last4,
                        merchant_id, merchant_name, intent_id, amount_cents, channel,
                        otp_salt, otp_hash, attempts, status, expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'discord_dm', ?, ?, 0, 'PENDING', ?, ?)
                    """,
                    (
                        challenge_id, card["card_id"], card["bank_code"], uid, card["last4"],
                        merchant_id, merchant_name, intent_id, int(amount_cents),
                        otp_salt, otp_hash, exp, _iso(now),
                    ),
                )
                return {
                    "status": "challenge_required",
                    "challenge_id": challenge_id,
                    "channel": "discord_dm",
                    "totp_enrolled": totp_enrolled,
                    "quick_pay_mode": eff_mode,
                    "expires_at": exp,
                    "card_id": card["card_id"],
                    "card_type": card.get("card_type") or "debit",
                    "card_last4": card["last4"],
                    "cardholder_name": card["cardholder_name"],
                    "bank_code": card["bank_code"],
                    "bank_name": bank_name,
                    "card_design": design_info,
                    "bank_webhook_url": bank_wh,
                    "owner_discord_id": uid,
                    "merchant_name": merchant_name,
                    "amount_cents": int(amount_cents),
                    "approval_code_preview": otp,
                }

            tok = self._mint_card_token(
                conn, card_id=card["card_id"], merchant_id=merchant_id,
                merchant_name=merchant_name, intent_id=intent_id, amount_cents=amount_cents,
            )
            return {
                "status": "tokenized",
                "quick_pay_mode": eff_mode,
                "card_token": tok["token"],
                "expires_at": tok["expires_at"],
                "card_id": card["card_id"],
                "card_type": card.get("card_type") or "debit",
                "card_last4": card["last4"],
                "cardholder_name": card["cardholder_name"],
                "bank_code": card["bank_code"],
                "bank_name": bank_name,
                "card_design": design_info,
            }

    def authorize_card_and_tokenize(
        self,
        *,
        card_number: str,
        expiry_month: int,
        expiry_year: int,
        cvv: str,
        merchant_id: str,
        merchant_name: str,
        amount_cents: int,
        intent_id: str = "",
    ) -> dict[str, Any]:
        """
        Validate a 12-digit RB card strictly inside RB Interbank hosted checkout and mint
        a single-use, merchant-bound, amount-bound token (or trigger 3DS step-up challenge).
        """
        pan = normalize_card_number(card_number)
        if not is_valid_rb_card_number(pan):
            raise ValueError("Invalid 12-digit RB Interbank card number (Luhn check failed)")
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        exp_y = int(expiry_year)
        if exp_y < 100:
            exp_y += 2000
        exp_m = int(expiry_month)
        if exp_m < 1 or exp_m > 12:
            raise ValueError("Invalid expiry month")

        pan_hmac = self._pan_hmac(pan)
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cards WHERE pan_hmac = ?", (pan_hmac,)).fetchone()
            if not row:
                raise PermissionError("Card not recognized")
            card = dict(row)

            if card["status"] != "ACTIVE":
                self._record_auth_event(
                    conn,
                    card_id=card["card_id"],
                    bank_code=card["bank_code"],
                    card_last4=card["last4"],
                    merchant_id=merchant_id,
                    merchant_name=merchant_name,
                    amount_cents=amount_cents,
                    status="DECLINED",
                    decline_reason=f"CARD_{card['status']}",
                )
                conn.commit()
                raise PermissionError(f"Card is {card['status'].lower()}")

            now = _now_dt()
            if (exp_y, exp_m) != (int(card["expiry_year"]), int(card["expiry_month"])):
                self._record_auth_event(
                    conn,
                    card_id=card["card_id"],
                    bank_code=card["bank_code"],
                    card_last4=card["last4"],
                    merchant_id=merchant_id,
                    merchant_name=merchant_name,
                    amount_cents=amount_cents,
                    status="DECLINED",
                    decline_reason="INVALID_EXPIRY",
                )
                conn.commit()
                raise PermissionError("Card expiry does not match")

            if (exp_y, exp_m) < (now.year, now.month):
                raise PermissionError("Card has expired")

            cvv_clean = (cvv or "").strip()
            expected_hash = _hash_secret(cvv_clean, card["cvv_salt"])
            if not hmac.compare_digest(expected_hash, card["cvv_hash"]):
                new_fails = int(card["failed_attempts"]) + 1
                new_status = "FROZEN" if new_fails >= MAX_FAILED_CVV_ATTEMPTS else card["status"]
                conn.execute(
                    "UPDATE cards SET failed_attempts = ?, status = ?, updated_at = ? WHERE card_id = ?",
                    (new_fails, new_status, _iso(now), card["card_id"]),
                )
                reason = "SKIMMING_LOCKOUT" if new_status == "FROZEN" else "INVALID_CVV"
                self._record_auth_event(
                    conn,
                    card_id=card["card_id"],
                    bank_code=card["bank_code"],
                    card_last4=card["last4"],
                    merchant_id=merchant_id,
                    merchant_name=merchant_name,
                    amount_cents=amount_cents,
                    status="DECLINED",
                    decline_reason=reason,
                )
                conn.commit()
                if new_status == "FROZEN":
                    raise PermissionError("Card frozen automatically after repeated invalid CVV attempts")
                raise PermissionError("Invalid CVV")

            # Reset failed attempt counter on valid CVV
            if int(card["failed_attempts"]) > 0:
                conn.execute(
                    "UPDATE cards SET failed_attempts = 0, updated_at = ? WHERE card_id = ?",
                    (_iso(now), card["card_id"]),
                )

            # Merchant-lock check
            lock = (card["merchant_lock"] or "").strip()
            if lock and lock.upper() != "AUTO" and lock.lower() != merchant_id.strip().lower():
                self._record_auth_event(
                    conn,
                    card_id=card["card_id"],
                    bank_code=card["bank_code"],
                    card_last4=card["last4"],
                    merchant_id=merchant_id,
                    merchant_name=merchant_name,
                    amount_cents=amount_cents,
                    status="DECLINED",
                    decline_reason="MERCHANT_LOCK_MISMATCH",
                )
                conn.commit()
                raise PermissionError("Card is locked to a different merchant")

            # Spending limit checks
            if amount_cents > int(card["per_tx_limit_cents"]):
                self._record_auth_event(
                    conn,
                    card_id=card["card_id"],
                    bank_code=card["bank_code"],
                    card_last4=card["last4"],
                    merchant_id=merchant_id,
                    merchant_name=merchant_name,
                    amount_cents=amount_cents,
                    status="DECLINED",
                    decline_reason="PER_TX_LIMIT_EXCEEDED",
                )
                conn.commit()
                raise PermissionError("Amount exceeds card per-transaction limit")

            spent_today = self._daily_spend_cents(conn, card["card_id"])
            if spent_today + amount_cents > int(card["daily_limit_cents"]):
                self._record_auth_event(
                    conn,
                    card_id=card["card_id"],
                    bank_code=card["bank_code"],
                    card_last4=card["last4"],
                    merchant_id=merchant_id,
                    merchant_name=merchant_name,
                    amount_cents=amount_cents,
                    status="DECLINED",
                    decline_reason="DAILY_LIMIT_EXCEEDED",
                )
                conn.commit()
                raise PermissionError("Amount exceeds card daily spending limit")

            # Credit card revolving credit limit check
            if (card.get("card_type") or "debit") == "credit":
                used = int(card.get("balance_used_cents") or 0)
                climit = int(card.get("credit_limit_cents") or 0)
                if used + amount_cents > climit:
                    self._record_auth_event(
                        conn,
                        card_id=card["card_id"],
                        bank_code=card["bank_code"],
                        card_last4=card["last4"],
                        merchant_id=merchant_id,
                        merchant_name=merchant_name,
                        amount_cents=amount_cents,
                        status="DECLINED",
                        decline_reason="CREDIT_LIMIT_EXCEEDED",
                    )
                    conn.commit()
                    raise PermissionError("Amount exceeds credit card available credit limit")

            # Resolve bank branding & custom card design for checkout animation
            bank_row = conn.execute(
                "SELECT bank_name, webhook_url, bank_logo_url, default_card_design_id FROM enrolled_banks WHERE bank_code = ?",
                (card["bank_code"],),
            ).fetchone()
            bank_name = str(bank_row["bank_name"]) if bank_row else card["bank_code"]
            bank_wh = str(bank_row["webhook_url"]) if bank_row else ""
            design_id = (card.get("card_design_id") or "") or (str(bank_row["default_card_design_id"]) if bank_row else "")
            design_row = (
                conn.execute("SELECT * FROM card_designs WHERE design_id = ?", (design_id,)).fetchone()
                if design_id
                else None
            )
            design_info = self._public_design_row(dict(design_row)) if design_row else {
                "bank_code": card["bank_code"],
                "bank_logo_url": str(bank_row["bank_logo_url"]) if bank_row else "",
                "chip_style": "silver",
                "text_theme": "light",
                "bg_color": "#16325C",
                "accent_color": "#0E1E38",
                "image_url": "",
            }
            totp_row = (
                conn.execute(
                    "SELECT enabled FROM totp_credentials WHERE owner_discord_id = ? AND enabled = 1",
                    (card.get("owner_discord_id") or "",),
                ).fetchone()
                if card.get("owner_discord_id")
                else None
            )
            totp_enrolled = bool(totp_row)

            # 2FA / 3DS step-up check (supports Discord DM Accept/Deny + TOTP Authenticator + OTP fallback)
            twofa_mode = (card.get("twofa_mode") or "above_threshold").lower()
            threshold = int(card["require_3ds_above_cents"])
            needs_2fa = (twofa_mode == "always") or (
                twofa_mode == "above_threshold" and threshold > 0 and amount_cents > threshold
            )
            if needs_2fa:
                challenge_id = f"chl_{secrets.token_hex(8)}"
                otp = f"{secrets.randbelow(1_000_000):06d}"
                otp_salt = secrets.token_hex(12)
                otp_hash = _hash_secret(otp, otp_salt)
                exp = _iso(now + timedelta(seconds=CHALLENGE_TTL_SECONDS))
                conn.execute(
                    """
                    INSERT INTO card_challenges (
                        challenge_id, card_id, bank_code, owner_discord_id, card_last4,
                        merchant_id, merchant_name, intent_id, amount_cents, channel,
                        otp_salt, otp_hash, attempts, status, expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'discord_dm', ?, ?, 0, 'PENDING', ?, ?)
                    """,
                    (
                        challenge_id,
                        card["card_id"],
                        card["bank_code"],
                        card.get("owner_discord_id") or "",
                        card["last4"],
                        merchant_id,
                        merchant_name,
                        intent_id,
                        int(amount_cents),
                        otp_salt,
                        otp_hash,
                        exp,
                        _iso(now),
                    ),
                )
                return {
                    "status": "challenge_required",
                    "challenge_id": challenge_id,
                    "channel": "discord_dm",
                    "totp_enrolled": totp_enrolled,
                    "expires_at": exp,
                    "card_id": card["card_id"],
                    "card_type": card.get("card_type") or "debit",
                    "card_last4": card["last4"],
                    "cardholder_name": card["cardholder_name"],
                    "owner_discord_id": card.get("owner_discord_id") or "",
                    "bank_code": card["bank_code"],
                    "bank_name": bank_name,
                    "bank_webhook_url": bank_wh,
                    "card_design": design_info,
                    "merchant_name": merchant_name,
                    "amount_cents": int(amount_cents),
                    "approval_code_preview": otp,
                }

            tok = self._mint_card_token(
                conn,
                card_id=card["card_id"],
                merchant_id=merchant_id,
                merchant_name=merchant_name,
                intent_id=intent_id,
                amount_cents=amount_cents,
            )
            return {
                "status": "tokenized",
                "card_token": tok["token"],
                "expires_at": tok["expires_at"],
                "card_type": card.get("card_type") or "debit",
                "card_last4": card["last4"],
                "bank_code": card["bank_code"],
                "bank_name": bank_name,
                "card_design": design_info,
            }

    def get_card_challenge(self, challenge_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM card_challenges WHERE challenge_id = ?", (challenge_id.strip(),)
            ).fetchone()
            if not row:
                return None
            chl = dict(row)
            if chl["status"] == "PENDING":
                exp = _parse_iso(chl["expires_at"])
                if exp and _now_dt() > exp:
                    conn.execute(
                        "UPDATE card_challenges SET status = 'EXPIRED' WHERE challenge_id = ?",
                        (chl["challenge_id"],),
                    )
                    chl["status"] = "EXPIRED"
        return {
            "challenge_id": chl["challenge_id"],
            "card_id": chl["card_id"],
            "bank_code": chl.get("bank_code") or "",
            "owner_discord_id": chl.get("owner_discord_id") or "",
            "card_last4": chl.get("card_last4") or "",
            "merchant_name": chl["merchant_name"],
            "amount_cents": int(chl["amount_cents"]),
            "channel": chl.get("channel") or "discord_dm",
            "status": chl["status"],
            "card_token": chl.get("card_token") or None,
            "decision_reason": chl.get("decision_reason") or "",
            "expires_at": chl["expires_at"],
            "decided_at": chl.get("decided_at") or "",
            "created_at": chl["created_at"],
        }

    def decide_card_challenge(
        self,
        challenge_id: str,
        *,
        decision: str,
        freeze_card: bool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """
        Called by the issuing bank's Discord bot after the cardholder clicks
        'Accept Payment' or 'Deny' (optionally 'Deny & Freeze') in their bank DM.
        """
        dec = (decision or "").strip().lower()
        if dec not in {"approve", "accept", "deny", "reject"}:
            raise ValueError("decision must be 'approve' or 'deny'")
        approved = dec in {"approve", "accept"}
        now = _now_dt()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM card_challenges WHERE challenge_id = ?", (challenge_id.strip(),)
            ).fetchone()
            if not row:
                raise ValueError("Challenge not found")
            chl = dict(row)
            if chl["status"] != "PENDING":
                raise PermissionError(f"Challenge is already {chl['status'].lower()}")
            exp = _parse_iso(chl["expires_at"])
            if exp is None or now > exp:
                conn.execute(
                    "UPDATE card_challenges SET status = 'EXPIRED' WHERE challenge_id = ?",
                    (chl["challenge_id"],),
                )
                conn.commit()
                raise PermissionError("2FA approval challenge has expired")

            card = conn.execute("SELECT * FROM cards WHERE card_id = ?", (chl["card_id"],)).fetchone()
            if not card:
                raise PermissionError("Card not found")

            if not approved:
                deny_reason = sanitize_memo(reason, 80) or "CARDHOLDER_DENIED_2FA"
                conn.execute(
                    """
                    UPDATE card_challenges
                    SET status = 'DENIED', decision_reason = ?, decided_at = ?
                    WHERE challenge_id = ?
                    """,
                    (deny_reason, _iso(now), chl["challenge_id"]),
                )
                if freeze_card and card["status"] != "REVOKED":
                    conn.execute(
                        "UPDATE cards SET status = 'FROZEN', updated_at = ? WHERE card_id = ?",
                        (_iso(now), card["card_id"]),
                    )
                self._record_auth_event(
                    conn,
                    card_id=card["card_id"],
                    bank_code=card["bank_code"],
                    card_last4=card["last4"],
                    merchant_id=chl["merchant_id"],
                    merchant_name=chl["merchant_name"],
                    amount_cents=int(chl["amount_cents"]),
                    status="DECLINED",
                    decline_reason="2FA_DENIED_AND_FROZEN" if freeze_card else "2FA_DENIED",
                )
                return {
                    "status": "DENIED",
                    "challenge_id": chl["challenge_id"],
                    "card_frozen": bool(freeze_card and card["status"] != "REVOKED"),
                    "card_last4": card["last4"],
                    "bank_code": card["bank_code"],
                }

            if card["status"] != "ACTIVE":
                raise PermissionError("Card is no longer active")
            tok = self._mint_card_token(
                conn,
                card_id=chl["card_id"],
                merchant_id=chl["merchant_id"],
                merchant_name=chl["merchant_name"],
                intent_id=chl["intent_id"],
                amount_cents=int(chl["amount_cents"]),
            )
            conn.execute(
                """
                UPDATE card_challenges
                SET status = 'APPROVED', card_token = ?, decided_at = ?
                WHERE challenge_id = ?
                """,
                (tok["token"], _iso(now), chl["challenge_id"]),
            )
            return {
                "status": "APPROVED",
                "challenge_id": chl["challenge_id"],
                "card_token": tok["token"],
                "expires_at": tok["expires_at"],
                "card_last4": card["last4"],
                "bank_code": card["bank_code"],
            }

    def verify_card_challenge(self, challenge_id: str, otp_code: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM card_challenges WHERE challenge_id = ?", (challenge_id.strip(),)
            ).fetchone()
            if not row:
                raise ValueError("Challenge not found")
            chl = dict(row)
            if chl["status"] != "PENDING":
                raise PermissionError(f"Challenge is already {chl['status'].lower()}")
            exp = _parse_iso(chl["expires_at"])
            if exp is None or _now_dt() > exp:
                conn.execute("UPDATE card_challenges SET status = 'EXPIRED' WHERE challenge_id = ?", (chl["challenge_id"],))
                conn.commit()
                raise PermissionError("3DS approval challenge has expired")
            code_clean = (otp_code or "").strip()
            matched = False
            # 1. Check enrolled RFC 6238 TOTP Authenticator App first (anti-replay protected)
            owner_id = chl.get("owner_discord_id") or ""
            if owner_id:
                trow = conn.execute(
                    "SELECT * FROM totp_credentials WHERE owner_discord_id = ? AND enabled = 1",
                    (owner_id,),
                ).fetchone()
                if trow:
                    step = verify_totp(
                        str(trow["secret"]),
                        code_clean,
                        last_used_step=int(trow["last_used_step"]),
                    )
                    if step is not None:
                        conn.execute(
                            "UPDATE totp_credentials SET last_used_step = ?, failed_attempts = 0 WHERE owner_discord_id = ?",
                            (step, owner_id),
                        )
                        matched = True
            # 2. Fall back to challenge 6-digit backup OTP
            if not matched:
                expected = _hash_secret(code_clean, chl["otp_salt"])
                matched = hmac.compare_digest(expected, chl["otp_hash"])

            if not matched:
                attempts = int(chl["attempts"]) + 1
                new_st = "FAILED" if attempts >= 3 else "PENDING"
                conn.execute(
                    "UPDATE card_challenges SET attempts = ?, status = ? WHERE challenge_id = ?",
                    (attempts, new_st, chl["challenge_id"]),
                )
                conn.commit()
                raise PermissionError("Invalid 2FA / Authenticator approval code")
            card = conn.execute("SELECT * FROM cards WHERE card_id = ?", (chl["card_id"],)).fetchone()
            if not card or card["status"] != "ACTIVE":
                raise PermissionError("Card is no longer active")
            tok = self._mint_card_token(
                conn,
                card_id=chl["card_id"],
                merchant_id=chl["merchant_id"],
                merchant_name=chl["merchant_name"],
                intent_id=chl["intent_id"],
                amount_cents=int(chl["amount_cents"]),
            )
            conn.execute(
                "UPDATE card_challenges SET status = 'APPROVED', card_token = ?, decided_at = ? WHERE challenge_id = ?",
                (tok["token"], _now_iso(), chl["challenge_id"]),
            )
            return {
                "status": "tokenized",
                "card_token": tok["token"],
                "expires_at": tok["expires_at"],
                "card_last4": card["last4"],
                "bank_code": card["bank_code"],
            }

    def consume_card_token(
        self,
        token: str,
        *,
        merchant_id: str,
        amount_cents: int,
        intent_id: str = "",
        tx_ref: str = "",
    ) -> dict[str, Any]:
        """Atomically redeem a single-use merchant+amount+intent-bound card token."""
        tok_str = (token or "").strip()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM card_tokens WHERE token = ?", (tok_str,)).fetchone()
            if not row:
                raise PermissionError("Invalid card token")
            tok = dict(row)
            if tok["status"] != "READY":
                raise PermissionError("Card token has already been used")
            exp = _parse_iso(tok["expires_at"])
            if exp is None or _now_dt() > exp:
                raise PermissionError("Card token has expired")
            if tok["merchant_id"].lower() != merchant_id.strip().lower():
                raise PermissionError("Card token is locked to a different merchant")
            if int(tok["amount_cents"]) != int(amount_cents):
                raise PermissionError("Card token amount mismatch")
            if tok["intent_id"] and intent_id and tok["intent_id"] != intent_id:
                raise PermissionError("Card token is locked to a different checkout session")

            card_row = conn.execute("SELECT * FROM cards WHERE card_id = ?", (tok["card_id"],)).fetchone()
            if not card_row or card_row["status"] != "ACTIVE":
                raise PermissionError("Card is no longer active")
            card = dict(card_row)

            now = _now_iso()
            cur = conn.execute(
                "UPDATE card_tokens SET status = 'USED', used_at = ? WHERE token = ? AND status = 'READY'",
                (now, tok_str),
            )
            if cur.rowcount != 1:
                raise PermissionError("Card token was already redeemed")

            # Increment credit card revolving balance atomically if credit card
            if (card.get("card_type") or "debit") == "credit":
                used = int(card.get("balance_used_cents") or 0)
                climit = int(card.get("credit_limit_cents") or 0)
                if used + amount_cents > climit:
                    raise PermissionError("Credit limit exceeded")
                conn.execute(
                    "UPDATE cards SET balance_used_cents = balance_used_cents + ?, updated_at = ? WHERE card_id = ?",
                    (int(amount_cents), now, card["card_id"]),
                )

            # Enforce AUTO merchant-lock and single-use virtual burner cards
            if (card["merchant_lock"] or "").strip().upper() == "AUTO":
                conn.execute(
                    "UPDATE cards SET merchant_lock = ?, updated_at = ? WHERE card_id = ?",
                    (merchant_id.strip(), now, card["card_id"]),
                )
            if int(card["single_use"]) == 1:
                conn.execute(
                    "UPDATE cards SET status = 'REVOKED', updated_at = ? WHERE card_id = ?",
                    (now, card["card_id"]),
                )

            ref = tx_ref or f"rbc_{secrets.token_hex(6)}"
            self._record_auth_event(
                conn,
                card_id=card["card_id"],
                bank_code=card["bank_code"],
                card_last4=card["last4"],
                merchant_id=merchant_id,
                merchant_name=tok["merchant_name"],
                amount_cents=amount_cents,
                status="APPROVED",
                tx_ref=ref,
            )
            return {
                "card_id": card["card_id"],
                "bank_code": card["bank_code"],
                "account_id": card["account_id"],
                "card_last4": card["last4"],
                "tx_ref": ref,
                "single_use_burned": bool(card["single_use"]),
            }

    def list_card_authorizations(self, card_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if card_id:
                rows = conn.execute(
                    "SELECT * FROM card_authorizations WHERE card_id = ? ORDER BY created_at DESC LIMIT ?",
                    (card_id.strip(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM card_authorizations ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Credit Card Repayments & Statements
    # ------------------------------------------------------------------

    def repay_credit_card(
        self, card_id: str, *, amount_cents: int, source_account: str = ""
    ) -> dict[str, Any]:
        if int(amount_cents) <= 0:
            raise ValueError("amount_cents must be positive")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cards WHERE card_id = ?", (card_id.strip(),)).fetchone()
            if not row:
                raise ValueError("Card not found")
            card = dict(row)
            if (card.get("card_type") or "debit") != "credit":
                raise ValueError("Only credit cards support balance repayments")
            used = int(card.get("balance_used_cents") or 0)
            applied = min(used, int(amount_cents))
            new_bal = max(0, used - applied)
            now = _now_iso()
            rep_id = f"rep_{secrets.token_hex(8)}"
            tx_ref = f"rbrep_{secrets.token_hex(6)}"
            conn.execute(
                "UPDATE cards SET balance_used_cents = ?, updated_at = ? WHERE card_id = ?",
                (new_bal, now, card["card_id"]),
            )
            conn.execute(
                """
                INSERT INTO card_repayments (repayment_id, card_id, amount_cents, balance_after_cents, source_account, tx_ref, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rep_id, card["card_id"], applied, new_bal, source_account.strip(), tx_ref, now),
            )
        return {
            "repayment_id": rep_id,
            "card_id": card["card_id"],
            "applied_cents": applied,
            "balance_after_cents": new_bal,
            "tx_ref": tx_ref,
            "created_at": now,
            "card": self.get_card(card["card_id"]),
        }

    def get_card_statement(self, card_id: str) -> dict[str, Any] | None:
        card = self.get_card(card_id)
        if not card:
            return None
        auths = self.list_card_authorizations(card_id=card_id, limit=100)
        with self._connect() as conn:
            reps = conn.execute(
                "SELECT * FROM card_repayments WHERE card_id = ? ORDER BY created_at DESC LIMIT 50",
                (card_id.strip(),),
            ).fetchall()
        return {
            "card": card,
            "authorizations": auths,
            "repayments": [dict(r) for r in reps],
        }

    # ------------------------------------------------------------------
    # Custom Bank Card Designs
    # ------------------------------------------------------------------

    @property
    def card_designs_dir(self) -> Path:
        d = self.db_path.parent / "card_designs"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @staticmethod
    def _public_design_row(row: dict[str, Any]) -> dict[str, Any]:
        fn = row.get("image_filename") or ""
        return {
            "design_id": row["design_id"],
            "bank_code": row["bank_code"],
            "design_name": row["design_name"],
            "image_url": f"/v1/card-designs/{fn}" if fn else "",
            "bank_logo_url": row.get("bank_logo_url") or "",
            "chip_style": row.get("chip_style") or "silver",
            "text_theme": row.get("text_theme") or "light",
            "bg_color": row.get("bg_color") or "#16325C",
            "accent_color": row.get("accent_color") or "#0E1E38",
            "border_color": row.get("border_color") or "",
            "created_at": row["created_at"],
        }

    def save_card_design(
        self,
        *,
        bank_code: str,
        design_name: str,
        image_filename: str = "",
        bank_logo_url: str = "",
        chip_style: str = "silver",
        text_theme: str = "light",
        bg_color: str = "#16325C",
        accent_color: str = "#0E1E38",
        border_color: str = "",
        set_as_default: bool = True,
    ) -> dict[str, Any]:
        bank = self.get_bank(bank_code)
        if not bank:
            raise ValueError(f"Bank '{bank_code}' is not enrolled")
        chip = "gold" if (chip_style or "").strip().lower() == "gold" else "silver"
        theme = "dark" if (text_theme or "").strip().lower() == "dark" else "light"
        did = f"dsn_{secrets.token_hex(6)}"
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO card_designs (
                    design_id, bank_code, design_name, image_filename, bank_logo_url,
                    chip_style, text_theme, bg_color, accent_color, border_color, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    did,
                    bank["bank_code"],
                    design_name.strip() or f"{bank['bank_code']} Card",
                    image_filename.strip(),
                    bank_logo_url.strip(),
                    chip,
                    theme,
                    bg_color.strip() or "#16325C",
                    accent_color.strip() or "#0E1E38",
                    border_color.strip(),
                    now,
                ),
            )
            if set_as_default:
                conn.execute(
                    """
                    UPDATE enrolled_banks
                    SET default_card_design_id = ?,
                        bank_logo_url = CASE WHEN ? != '' THEN ? ELSE bank_logo_url END
                    WHERE bank_code = ?
                    """,
                    (did, bank_logo_url.strip(), bank_logo_url.strip(), bank["bank_code"]),
                )
        return self.get_card_design(did) or {}

    def get_card_design(self, design_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM card_designs WHERE design_id = ?", (design_id.strip(),)
            ).fetchone()
        return self._public_design_row(dict(row)) if row else None

    def list_card_designs(self, bank_code: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if bank_code:
                rows = conn.execute(
                    "SELECT * FROM card_designs WHERE bank_code = ? ORDER BY created_at DESC",
                    (bank_code.strip().upper(),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM card_designs ORDER BY created_at DESC").fetchall()
        return [self._public_design_row(dict(r)) for r in rows]

    # ------------------------------------------------------------------
    # TOTP Authenticator App 2FA (Google Auth, NordPass, Authy, 1Password)
    # ------------------------------------------------------------------

    def enroll_totp(self, *, owner_discord_id: str, account_label: str = "") -> dict[str, Any]:
        uid = owner_discord_id.strip()
        if not uid:
            raise ValueError("owner_discord_id is required")
        secret = generate_totp_secret()
        label = account_label.strip() or uid
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO totp_credentials (owner_discord_id, account_label, secret, enabled, last_used_step, failed_attempts, created_at, enabled_at)
                VALUES (?, ?, ?, 0, -1, 0, ?, '')
                ON CONFLICT(owner_discord_id) DO UPDATE SET
                    account_label=excluded.account_label,
                    secret=excluded.secret,
                    enabled=0,
                    last_used_step=-1,
                    failed_attempts=0,
                    created_at=excluded.created_at,
                    enabled_at=''
                """,
                (uid, label, secret, now),
            )
        uri = build_otpauth_uri(secret, label)
        return {
            "owner_discord_id": uid,
            "account_label": label,
            "secret": secret,
            "otpauth_uri": uri,
            "qr_svg": render_qr_svg(uri),
            "enabled": False,
        }

    def confirm_totp(self, *, owner_discord_id: str, code: str) -> dict[str, Any]:
        uid = owner_discord_id.strip()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM totp_credentials WHERE owner_discord_id = ?", (uid,)
            ).fetchone()
            if not row:
                raise ValueError("No pending TOTP enrollment found for this user")
            rec = dict(row)
            step = verify_totp(str(rec["secret"]), code, last_used_step=int(rec["last_used_step"]))
            if step is None:
                raise PermissionError("Invalid 6-digit Authenticator code")
            now = _now_iso()
            conn.execute(
                "UPDATE totp_credentials SET enabled = 1, last_used_step = ?, failed_attempts = 0, enabled_at = ? WHERE owner_discord_id = ?",
                (step, now, uid),
            )
        return {"owner_discord_id": uid, "enabled": True, "enabled_at": now}

    def get_totp_status(self, owner_discord_id: str) -> dict[str, Any]:
        uid = owner_discord_id.strip()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT owner_discord_id, account_label, enabled, created_at, enabled_at FROM totp_credentials WHERE owner_discord_id = ?",
                (uid,),
            ).fetchone()
        if not row:
            return {"owner_discord_id": uid, "enabled": False}
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        return d

    def disable_totp(self, owner_discord_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM totp_credentials WHERE owner_discord_id = ?",
                (owner_discord_id.strip(),),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Direct Debit / Subscriptions ("Mandates")
    # ------------------------------------------------------------------

    def create_mandate(
        self,
        *,
        merchant_name: str,
        destination_rail: str,
        destination_address: str,
        payer_bank: str,
        payer_account: str,
        max_amount_cents: int,
        payer_discord_id: str = "",
        interval: str = "monthly",
        description: str = "",
        webhook_url: str = "",
        currency: str = "RMD",
    ) -> dict[str, Any]:
        if int(max_amount_cents) <= 0:
            raise ValueError("max_amount_cents must be positive")
        iv = (interval or "monthly").strip().lower()
        if iv not in {"daily", "weekly", "biweekly", "monthly", "on_demand"}:
            raise ValueError("interval must be daily, weekly, biweekly, monthly, or on_demand")
        mid = f"mnd_{secrets.token_hex(8)}"
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO mandates (
                    mandate_id, merchant_name, destination_rail, destination_address,
                    payer_bank, payer_account, payer_discord_id, max_amount_cents,
                    currency, interval, description, webhook_url, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL', ?)
                """,
                (
                    mid,
                    merchant_name.strip() or "RB Merchant",
                    destination_rail,
                    destination_address.strip(),
                    payer_bank.strip().upper(),
                    payer_account.strip().upper(),
                    payer_discord_id.strip(),
                    int(max_amount_cents),
                    currency.strip().upper() or "RMD",
                    iv,
                    sanitize_memo(description),
                    webhook_url.strip(),
                    now,
                ),
            )
        return self.get_mandate(mid) or {}

    def get_mandate(self, mandate_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mandates WHERE mandate_id = ?", (mandate_id.strip(),)
            ).fetchone()
            if not row:
                return None
            m = dict(row)
            charges = conn.execute(
                "SELECT * FROM mandate_charges WHERE mandate_id = ? ORDER BY created_at DESC LIMIT 20",
                (m["mandate_id"],),
            ).fetchall()
        m["charges"] = [dict(c) for c in charges]
        return m

    def list_mandates(
        self,
        *,
        payer_discord_id: str | None = None,
        payer_account: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if payer_discord_id:
            clauses.append("payer_discord_id = ?")
            params.append(payer_discord_id.strip())
        if payer_account:
            clauses.append("payer_account = ?")
            params.append(payer_account.strip().upper())
        if status:
            clauses.append("status = ?")
            params.append(status.strip().upper())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM mandates {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    def approve_mandate(self, mandate_id: str) -> dict[str, Any] | None:
        m = self.get_mandate(mandate_id)
        if not m:
            return None
        if m["status"] == "REVOKED":
            raise ValueError("Cannot approve a revoked mandate")
        with self._connect() as conn:
            conn.execute(
                "UPDATE mandates SET status = 'ACTIVE', approved_at = ? WHERE mandate_id = ?",
                (_now_iso(), m["mandate_id"]),
            )
        return self.get_mandate(m["mandate_id"])

    def revoke_mandate(self, mandate_id: str) -> dict[str, Any] | None:
        m = self.get_mandate(mandate_id)
        if not m:
            return None
        with self._connect() as conn:
            conn.execute(
                "UPDATE mandates SET status = 'REVOKED', revoked_at = ? WHERE mandate_id = ?",
                (_now_iso(), m["mandate_id"]),
            )
        return self.get_mandate(m["mandate_id"])

    def charge_mandate(
        self,
        mandate_id: str,
        *,
        amount_cents: int,
        memo: str = "",
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        amt = int(amount_cents)
        if amt <= 0:
            raise ValueError("amount_cents must be positive")
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM mandates WHERE mandate_id = ?", (mandate_id.strip(),)).fetchone()
            if not row:
                raise ValueError("Mandate not found")
            m = dict(row)
            if idempotency_key.strip():
                prev = conn.execute(
                    "SELECT * FROM mandate_charges WHERE mandate_id = ? AND idempotency_key = ?",
                    (m["mandate_id"], idempotency_key.strip()),
                ).fetchone()
                if prev:
                    return dict(prev)
            if m["status"] != "ACTIVE":
                raise PermissionError(f"Mandate is {m['status'].lower()} and cannot be charged")
            if amt > int(m["max_amount_cents"]):
                raise PermissionError(
                    f"Charge amount ({amt}) exceeds mandate cap ({m['max_amount_cents']})"
                )
            cid = f"mchg_{secrets.token_hex(8)}"
            tx_ref = f"rbmnd_{secrets.token_hex(6)}"
            now = _now_iso()
            conn.execute(
                """
                INSERT INTO mandate_charges (charge_id, mandate_id, idempotency_key, amount_cents, memo, status, tx_ref, created_at)
                VALUES (?, ?, ?, ?, ?, 'SETTLED', ?, ?)
                """,
                (cid, m["mandate_id"], idempotency_key.strip(), amt, sanitize_memo(memo), tx_ref, now),
            )
            conn.execute(
                """
                UPDATE mandates
                SET charges_count = charges_count + 1, total_charged_cents = total_charged_cents + ?
                WHERE mandate_id = ?
                """,
                (amt, m["mandate_id"]),
            )
        return {
            "charge_id": cid,
            "mandate_id": m["mandate_id"],
            "amount_cents": amt,
            "memo": sanitize_memo(memo),
            "status": "SETTLED",
            "tx_ref": tx_ref,
            "created_at": now,
        }

    # ------------------------------------------------------------------
    # Escrow & Milestone Payments (E-XXXXX)
    # ------------------------------------------------------------------

    def create_escrow(
        self,
        *,
        title: str,
        seller_name: str,
        seller_rail: str,
        seller_address: str,
        amount_cents: int,
        buyer_account: str = "",
        arbitrator: str = "",
        memo: str = "",
        currency: str = "RMD",
    ) -> dict[str, Any]:
        if int(amount_cents) <= 0:
            raise ValueError("amount_cents must be positive")
        eid = f"esc_{secrets.token_hex(8)}"
        now = _now_iso()
        with self._connect() as conn:
            code = ""
            for _ in range(12):
                cand = generate_pay_code(prefix="E", length=5)
                if not conn.execute("SELECT 1 FROM escrows WHERE escrow_code = ?", (cand,)).fetchone():
                    code = cand
                    break
            if not code:
                raise RuntimeError("Could not allocate escrow code")
            conn.execute(
                """
                INSERT INTO escrows (
                    escrow_id, escrow_code, title, buyer_account, seller_name,
                    seller_rail, seller_address, arbitrator, amount_cents, currency,
                    memo, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    eid,
                    code,
                    title.strip() or "Escrow Trade",
                    buyer_account.strip(),
                    seller_name.strip() or "Seller",
                    seller_rail,
                    seller_address.strip(),
                    arbitrator.strip(),
                    int(amount_cents),
                    currency.strip().upper() or "RMD",
                    sanitize_memo(memo),
                    now,
                    now,
                ),
            )
        return self.get_escrow(eid) or {}

    def get_escrow(self, id_or_code: str) -> dict[str, Any] | None:
        key = id_or_code.strip()
        code = normalize_pay_code(key) or key.upper()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM escrows WHERE escrow_id = ? OR escrow_code = ?",
                (key, code),
            ).fetchone()
        return dict(row) if row else None

    def list_escrows(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM escrows WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status.strip().upper(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM escrows ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    def fund_escrow(self, id_or_code: str, *, buyer_account: str) -> dict[str, Any]:
        esc = self.get_escrow(id_or_code)
        if not esc:
            raise ValueError("Escrow not found")
        if esc["status"] != "OPEN":
            raise PermissionError(f"Escrow is already {esc['status'].lower()}")
        tx_ref = f"rbesc_f_{secrets.token_hex(6)}"
        with self._connect() as conn:
            conn.execute(
                "UPDATE escrows SET status = 'FUNDED', buyer_account = ?, funded_tx_ref = ?, updated_at = ? WHERE escrow_id = ?",
                (buyer_account.strip() or esc["buyer_account"], tx_ref, _now_iso(), esc["escrow_id"]),
            )
        return self.get_escrow(esc["escrow_id"]) or {}

    def release_escrow(self, id_or_code: str) -> dict[str, Any]:
        esc = self.get_escrow(id_or_code)
        if not esc:
            raise ValueError("Escrow not found")
        if esc["status"] not in {"FUNDED", "DISPUTED"}:
            raise PermissionError(f"Cannot release escrow in status '{esc['status']}'")
        tx_ref = f"rbesc_r_{secrets.token_hex(6)}"
        with self._connect() as conn:
            conn.execute(
                "UPDATE escrows SET status = 'RELEASED', settled_tx_ref = ?, updated_at = ? WHERE escrow_id = ?",
                (tx_ref, _now_iso(), esc["escrow_id"]),
            )
        return self.get_escrow(esc["escrow_id"]) or {}

    def dispute_escrow(self, id_or_code: str, *, reason: str = "") -> dict[str, Any]:
        esc = self.get_escrow(id_or_code)
        if not esc:
            raise ValueError("Escrow not found")
        if esc["status"] != "FUNDED":
            raise PermissionError(f"Only funded escrows can be disputed (current: {esc['status']})")
        with self._connect() as conn:
            conn.execute(
                "UPDATE escrows SET status = 'DISPUTED', dispute_reason = ?, updated_at = ? WHERE escrow_id = ?",
                (sanitize_memo(reason), _now_iso(), esc["escrow_id"]),
            )
        return self.get_escrow(esc["escrow_id"]) or {}

    def refund_escrow(self, id_or_code: str) -> dict[str, Any]:
        esc = self.get_escrow(id_or_code)
        if not esc:
            raise ValueError("Escrow not found")
        if esc["status"] not in {"FUNDED", "DISPUTED"}:
            raise PermissionError(f"Cannot refund escrow in status '{esc['status']}'")
        tx_ref = f"rbesc_x_{secrets.token_hex(6)}"
        with self._connect() as conn:
            conn.execute(
                "UPDATE escrows SET status = 'REFUNDED', settled_tx_ref = ?, updated_at = ? WHERE escrow_id = ?",
                (tx_ref, _now_iso(), esc["escrow_id"]),
            )
        return self.get_escrow(esc["escrow_id"]) or {}

    # ------------------------------------------------------------------
    # In-Game "RB" Firm Deposit Bridge (Pay Codes & Universal Handles)
    # ------------------------------------------------------------------

    def get_ingame_deposit(self, dc_txn_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM ingame_deposits WHERE dc_txn_id = ?", (dc_txn_id.strip(),)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["routed_transfers"] = json.loads(d.pop("routing_json", "[]") or "[]")
        return d

    def record_ingame_deposit(
        self,
        *,
        dc_txn_id: str,
        received_firm: str,
        sender: str,
        amount_cents: int,
        memo: str,
        settled_type: str,
        settled_ref: str,
        routed_transfers: list[dict[str, Any]],
    ) -> dict[str, Any]:
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO ingame_deposits (
                    dc_txn_id, received_firm, sender, amount_cents, memo,
                    settled_type, settled_ref, routing_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dc_txn_id.strip(),
                    received_firm.strip().upper() or "RB",
                    sender.strip(),
                    int(amount_cents),
                    sanitize_memo(memo),
                    settled_type,
                    settled_ref,
                    json.dumps(routed_transfers),
                    now,
                ),
            )
        return self.get_ingame_deposit(dc_txn_id) or {}

    # ------------------------------------------------------------------
    # Accounting / Statement Export (CSV & JSON)
    # ------------------------------------------------------------------

    def export_statement_rows(self, category: str = "all", limit: int = 500) -> list[dict[str, Any]]:
        cat = (category or "all").strip().lower()
        rows: list[dict[str, Any]] = []
        with self._connect() as conn:
            if cat in {"all", "transfers"}:
                for r in conn.execute(
                    "SELECT * FROM compat_transfers ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["created_at"],
                            "category": "transfer",
                            "reference": r["transfer_id"],
                            "counterparty": f"{r['resolved_bank']}:{r['resolved_account']}",
                            "amount_rmd": f"{int(r['amount_cents']) / 100:.2f}",
                            "currency": r["currency"],
                            "status": r["status"],
                            "memo": r["memo"],
                        }
                    )
            if cat in {"all", "pay_codes"}:
                for r in conn.execute(
                    "SELECT * FROM pay_codes WHERE uses_count > 0 ORDER BY last_paid_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["last_paid_at"] or r["created_at"],
                            "category": "pay_code",
                            "reference": r["last_tx_ref"] or r["code"],
                            "counterparty": r["payee_name"],
                            "amount_rmd": f"{int(r['amount_cents']) / 100:.2f}",
                            "currency": r["currency"],
                            "status": r["status"],
                            "memo": f"{r['code']} {r['memo']}".strip(),
                        }
                    )
            if cat in {"all", "cards"}:
                for r in conn.execute(
                    "SELECT * FROM card_authorizations ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["created_at"],
                            "category": "card",
                            "reference": r["tx_ref"] or r["auth_id"],
                            "counterparty": f"{r['merchant_name']} (•••• {r['card_last4']})",
                            "amount_rmd": f"{int(r['amount_cents']) / 100:.2f}",
                            "currency": "RMD",
                            "status": r["status"],
                            "memo": r["decline_reason"],
                        }
                    )
            if cat in {"all", "payroll"}:
                for r in conn.execute(
                    "SELECT * FROM payroll_runs ORDER BY executed_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["executed_at"],
                            "category": "payroll",
                            "reference": r["run_id"],
                            "counterparty": r["payroll_id"],
                            "amount_rmd": f"{int(r['total_cents']) / 100:.2f}",
                            "currency": "RMD",
                            "status": r["status"],
                            "memo": f"{r['succeeded_count']} settled / {r['failed_count']} failed",
                        }
                    )
            if cat in {"all", "schedules"}:
                for r in conn.execute(
                    "SELECT * FROM schedule_runs ORDER BY executed_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["executed_at"],
                            "category": "schedule",
                            "reference": r["tx_ref"] or r["run_id"],
                            "counterparty": r["schedule_id"],
                            "amount_rmd": f"{int(r['amount_cents']) / 100:.2f}",
                            "currency": "RMD",
                            "status": r["status"],
                            "memo": r["error"],
                        }
                    )
            if cat in {"all", "mandates"}:
                for r in conn.execute(
                    "SELECT * FROM mandate_charges ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["created_at"],
                            "category": "mandate",
                            "reference": r["tx_ref"] or r["charge_id"],
                            "counterparty": r["mandate_id"],
                            "amount_rmd": f"{int(r['amount_cents']) / 100:.2f}",
                            "currency": "RMD",
                            "status": r["status"],
                            "memo": r["memo"],
                        }
                    )
            if cat in {"all", "escrows"}:
                for r in conn.execute(
                    "SELECT * FROM escrows ORDER BY updated_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["updated_at"],
                            "category": "escrow",
                            "reference": r["escrow_code"],
                            "counterparty": r["seller_name"],
                            "amount_rmd": f"{int(r['amount_cents']) / 100:.2f}",
                            "currency": r["currency"],
                            "status": r["status"],
                            "memo": r["title"],
                        }
                    )
            if cat in {"all", "payouts"}:
                for r in conn.execute(
                    "SELECT * FROM card_payouts ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["created_at"],
                            "category": "card_payout",
                            "reference": r["tx_ref"] or r["payout_id"],
                            "counterparty": f"{r['source_name'] or 'Payout'} -> {r['bank_code']} •••• {r['card_last4']}",
                            "amount_rmd": f"{int(r['amount_cents']) / 100:.2f}",
                            "currency": r["currency"],
                            "status": r["status"],
                            "memo": r["memo"],
                        }
                    )
            if cat in {"all", "refunds"}:
                for r in conn.execute(
                    "SELECT * FROM refunds ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall():
                    rows.append(
                        {
                            "timestamp": r["created_at"],
                            "category": "refund",
                            "reference": r["tx_ref"] or r["refund_id"],
                            "counterparty": f"{r['merchant_name']} -> {r['destination_address']}",
                            "amount_rmd": f"-{int(r['amount_cents']) / 100:.2f}",
                            "currency": r["currency"],
                            "status": r["status"],
                            "memo": r["reason"],
                        }
                    )
        rows.sort(key=lambda x: x["timestamp"], reverse=True)
        return rows[:limit]

    # ------------------------------------------------------------------
    # Card Payouts (Withdraw to Debit Card / Optional Credit Paydown)
    # ------------------------------------------------------------------

    def payout_to_card(
        self,
        *,
        card_id: str = "",
        card_number: str = "",
        amount_cents: int,
        source_name: str = "Service Payout",
        memo: str = "",
        currency: str = "RMD",
        allow_credit_paydown: bool = False,
        idempotency_key: str = "",
    ) -> tuple[dict[str, Any], bool]:
        """
        Push funds (e.g., cash-out / withdrawal from a service) into an RB Card.
        - Debit cards: credits the card's linked bank account directly.
        - Credit cards: rejected by default (no cash-out to credit); if `allow_credit_paydown=True`,
          pays down `balance_used_cents` up to the owed balance (never creates a negative balance).
        """
        amt = int(amount_cents or 0)
        if amt <= 0:
            raise ValueError("amount_cents must be positive")
        idem = (idempotency_key or "").strip()
        now = _now_iso()

        with self._connect() as conn:
            if idem:
                existing = conn.execute(
                    "SELECT * FROM card_payouts WHERE idempotency_key = ?", (idem,)
                ).fetchone()
                if existing:
                    return dict(existing), True

            card_row = None
            if card_id.strip():
                card_row = conn.execute(
                    "SELECT * FROM cards WHERE card_id = ?", (card_id.strip(),)
                ).fetchone()
            elif card_number.strip():
                pan = normalize_card_number(card_number)
                if not is_valid_rb_card_number(pan):
                    raise ValueError("Invalid 12-digit RB Card number")
                card_row = conn.execute(
                    "SELECT * FROM cards WHERE pan_hmac = ?", (self._pan_hmac(pan),)
                ).fetchone()
            else:
                raise ValueError("card_id or card_number is required")

            if not card_row:
                raise ValueError("Card not found")
            card = dict(card_row)
            if card["status"] == "REVOKED":
                raise PermissionError("Cannot withdraw into a revoked card")

            ctype = (card.get("card_type") or "debit").lower()
            payout_mode = "debit_credit"
            if ctype == "credit":
                if not allow_credit_paydown:
                    raise PermissionError(
                        "Withdrawals into credit cards are disabled by default (use a debit card, or pass allow_credit_paydown=true to pay down owed balance)"
                    )
                owed = int(card.get("balance_used_cents") or 0)
                if owed <= 0:
                    raise PermissionError("Credit card has R$ 0.00 balance owed; cannot overpay via payout")
                if amt > owed:
                    raise PermissionError(
                        f"Payout ({amt} cents) exceeds credit card balance owed ({owed} cents)"
                    )
                new_bal = owed - amt
                conn.execute(
                    "UPDATE cards SET balance_used_cents = ?, updated_at = ? WHERE card_id = ?",
                    (new_bal, now, card["card_id"]),
                )
                conn.execute(
                    """
                    INSERT INTO card_repayments (
                        repayment_id, card_id, amount_cents, balance_after_cents, source_account, tx_ref, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"rep_{secrets.token_hex(8)}",
                        card["card_id"],
                        amt,
                        new_bal,
                        source_name.strip() or "Service Payout",
                        f"rbpout_{secrets.token_hex(6)}",
                        now,
                    ),
                )
                payout_mode = "credit_paydown"

            payout_id = f"pout_{secrets.token_hex(8)}"
            tx_ref = f"rbpout_{secrets.token_hex(6)}"
            conn.execute(
                """
                INSERT INTO card_payouts (
                    payout_id, card_id, bank_code, account_id, card_last4, card_type,
                    source_name, amount_cents, currency, memo, payout_mode, status, tx_ref, idempotency_key, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SETTLED', ?, ?, ?)
                """,
                (
                    payout_id,
                    card["card_id"],
                    card["bank_code"],
                    card["account_id"],
                    card["last4"],
                    ctype,
                    source_name.strip() or "Service Payout",
                    amt,
                    currency.strip().upper() or "RMD",
                    sanitize_memo(memo),
                    payout_mode,
                    tx_ref,
                    idem,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM card_payouts WHERE payout_id = ?", (payout_id,)).fetchone()
        return dict(row), False

    def list_card_payouts(self, card_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if card_id:
                rows = conn.execute(
                    "SELECT * FROM card_payouts WHERE card_id = ? ORDER BY created_at DESC LIMIT ?",
                    (card_id.strip(), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM card_payouts ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Merchant Refunds (Full & Partial — Back to Card or Account)
    # ------------------------------------------------------------------

    def create_refund(
        self,
        *,
        intent_id: str = "",
        pay_code: str = "",
        amount_cents: int | None = None,
        reason: str = "",
        idempotency_key: str = "",
    ) -> tuple[dict[str, Any], bool]:
        """
        Issue a full or partial merchant refund for a PAID Payment Intent or Pay Code.
        Automatically routes back to the original RB Card (crediting debit account or paying
        down credit card balance) or original payer account/handle.
        """
        idem = (idempotency_key or "").strip()
        now = _now_iso()

        with self._connect() as conn:
            if idem:
                existing = conn.execute(
                    "SELECT * FROM refunds WHERE idempotency_key = ?", (idem,)
                ).fetchone()
                if existing:
                    return dict(existing), True

            if intent_id.strip():
                target_type = "intent"
                row = conn.execute(
                    "SELECT * FROM payment_intents WHERE intent_id = ?", (intent_id.strip(),)
                ).fetchone()
                if not row:
                    raise ValueError("Payment intent not found")
                rec = dict(row)
                if rec["status"] not in {"PAID", "PARTIALLY_REFUNDED"}:
                    raise PermissionError(f"Cannot refund payment intent in status {rec['status']}")
                target_id = rec["intent_id"]
                merchant_name = rec["merchant_name"]
                total_cents = int(rec["amount_cents"])
                already_refunded = int(rec.get("refunded_cents") or 0)
                currency = rec["currency"]
                card_id = (rec.get("card_id") or "").strip()
                payer_addr = (rec.get("payer_address") or "").strip()
            elif pay_code.strip():
                target_type = "pay_code"
                norm = normalize_pay_code(pay_code)
                row = conn.execute(
                    "SELECT * FROM pay_codes WHERE code = ?", (norm or pay_code.strip().upper(),)
                ).fetchone()
                if not row:
                    raise ValueError("Pay code not found")
                rec = dict(row)
                if int(rec.get("uses_count") or 0) <= 0 and rec["status"] not in {"PAID", "PARTIALLY_REFUNDED"}:
                    raise PermissionError("Cannot refund an unpaid pay code")
                target_id = rec["code"]
                merchant_name = rec["payee_name"]
                total_cents = int(rec["amount_cents"])
                already_refunded = int(rec.get("refunded_cents") or 0)
                currency = rec["currency"]
                card_id = (rec.get("last_card_id") or "").strip()
                payer_addr = (rec.get("last_payer") or "").strip()
            else:
                raise ValueError("intent_id or pay_code is required")

            remaining = total_cents - already_refunded
            if remaining <= 0:
                raise PermissionError("Payment has already been fully refunded")

            refund_amt = remaining if amount_cents is None else int(amount_cents)
            if refund_amt <= 0:
                raise ValueError("amount_cents must be positive")
            if refund_amt > remaining:
                raise PermissionError(
                    f"Refund amount ({refund_amt} cents) exceeds remaining refundable amount ({remaining} cents)"
                )

            dest_type = "account"
            dest_card_id = ""
            dest_address = payer_addr or "original_payer"

            if card_id:
                crow = conn.execute("SELECT * FROM cards WHERE card_id = ?", (card_id,)).fetchone()
                if crow:
                    card = dict(crow)
                    dest_card_id = card["card_id"]
                    if (card.get("card_type") or "debit").lower() == "credit":
                        dest_type = "credit_card_paydown"
                        dest_address = f"{card['bank_code']} Credit •••• {card['last4']}"
                        new_bal = max(0, int(card.get("balance_used_cents") or 0) - refund_amt)
                        conn.execute(
                            "UPDATE cards SET balance_used_cents = ?, updated_at = ? WHERE card_id = ?",
                            (new_bal, now, card["card_id"]),
                        )
                    else:
                        dest_type = "debit_card"
                        dest_address = f"{card['bank_code']}:{card['account_id']}"

            new_refunded = already_refunded + refund_amt
            new_status = "REFUNDED" if new_refunded >= total_cents else "PARTIALLY_REFUNDED"
            if target_type == "intent":
                conn.execute(
                    "UPDATE payment_intents SET refunded_cents = ?, status = ? WHERE intent_id = ?",
                    (new_refunded, new_status, target_id),
                )
            else:
                conn.execute(
                    "UPDATE pay_codes SET refunded_cents = ?, status = CASE WHEN reusable = 1 THEN status ELSE ? END WHERE code = ?",
                    (new_refunded, new_status, target_id),
                )

            refund_id = f"ref_{secrets.token_hex(8)}"
            tx_ref = f"rbref_{secrets.token_hex(6)}"
            conn.execute(
                """
                INSERT INTO refunds (
                    refund_id, target_type, target_id, merchant_name, amount_cents, currency,
                    reason, destination_type, destination_card_id, destination_address,
                    status, tx_ref, idempotency_key, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SETTLED', ?, ?, ?)
                """,
                (
                    refund_id,
                    target_type,
                    target_id,
                    merchant_name,
                    refund_amt,
                    currency,
                    sanitize_memo(reason),
                    dest_type,
                    dest_card_id,
                    dest_address,
                    tx_ref,
                    idem,
                    now,
                ),
            )
            out = conn.execute("SELECT * FROM refunds WHERE refund_id = ?", (refund_id,)).fetchone()
        return dict(out), False

    def list_refunds(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM refunds ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Self-Serve Merchant Onboarding
    # ------------------------------------------------------------------

    def register_merchant(
        self,
        *,
        merchant_name: str,
        destination_rail: str,
        destination_address: str,
        webhook_url: str = "",
        owner_discord_id: str = "",
    ) -> tuple[dict[str, Any], str]:
        name = merchant_name.strip()
        if not name:
            raise ValueError("merchant_name is required")
        if not destination_address.strip():
            raise ValueError("destination is required")
        mid = f"mch_{secrets.token_hex(8)}"
        api_key = f"rbmk_{secrets.token_urlsafe(24)}"
        salt = secrets.token_hex(16)
        key_hash = _hash_secret(api_key, salt)
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO merchants (
                    merchant_id, merchant_name, destination_rail, destination_address,
                    webhook_url, owner_discord_id, api_key_salt, api_key_hash, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                """,
                (
                    mid, name, destination_rail, destination_address.strip(),
                    webhook_url.strip(), owner_discord_id.strip(), salt, key_hash, now,
                ),
            )
        return (
            {
                "merchant_id": mid,
                "merchant_name": name,
                "destination_rail": destination_rail,
                "destination_address": destination_address.strip(),
                "webhook_url": webhook_url.strip(),
                "owner_discord_id": owner_discord_id.strip(),
                "status": "ACTIVE",
                "created_at": now,
            },
            api_key,
        )

    def list_merchants(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT merchant_id, merchant_name, destination_rail, destination_address,
                       webhook_url, owner_discord_id, status, created_at
                FROM merchants ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
