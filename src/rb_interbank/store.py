"""SQLite persistence for RB Interbank universal handles (PayID) and Payment Intents."""

from __future__ import annotations

import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _default_db_path() -> Path:
    env_path = os.getenv("RB_DB_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parents[2] / "data" / "interbank.db"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_handle(raw: str) -> str:
    return (raw or "").strip().lstrip("@").lower()


class InterbankStore:
    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else _default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS handles (
                    handle TEXT PRIMARY KEY,
                    display_handle TEXT NOT NULL,
                    discord_id TEXT NOT NULL DEFAULT '',
                    rail TEXT NOT NULL,
                    bank_code TEXT NOT NULL DEFAULT '',
                    account_id TEXT NOT NULL DEFAULT '',
                    qash_routing_no TEXT NOT NULL DEFAULT '',
                    label TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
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
                    created_at TEXT NOT NULL,
                    paid_at TEXT NOT NULL DEFAULT ''
                );
                """
            )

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
    ) -> dict[str, Any]:
        key = normalize_handle(handle)
        if not key:
            raise ValueError("Handle cannot be empty")
        display = (handle or "").strip().lstrip("@")
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO handles (handle, display_handle, discord_id, rail, bank_code, account_id, qash_routing_no, label, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(handle) DO UPDATE SET
                    display_handle=excluded.display_handle,
                    discord_id=excluded.discord_id,
                    rail=excluded.rail,
                    bank_code=excluded.bank_code,
                    account_id=excluded.account_id,
                    qash_routing_no=excluded.qash_routing_no,
                    label=excluded.label,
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

    def list_handles(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM handles ORDER BY updated_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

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
    ) -> dict[str, Any]:
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        intent_id = f"pi_{secrets.token_hex(8)}"
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO payment_intents (
                    intent_id, merchant_name, amount_cents, currency,
                    destination_rail, destination_address, memo, webhook_url,
                    status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
                """,
                (
                    intent_id,
                    merchant_name.strip() or "RBSoft Merchant",
                    int(amount_cents),
                    currency.strip().upper() or "RMD",
                    destination_rail,
                    destination_address.strip(),
                    memo.strip()[:140],
                    webhook_url.strip(),
                    now,
                ),
            )
        return self.get_payment_intent(intent_id) or {}

    def get_payment_intent(self, intent_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM payment_intents WHERE intent_id = ?", (intent_id.strip(),)
            ).fetchone()
        return dict(row) if row else None

    def mark_intent_paid(
        self, intent_id: str, *, payer_address: str, tx_ref: str
    ) -> dict[str, Any] | None:
        now = _now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE payment_intents
                SET status = 'PAID', payer_address = ?, tx_ref = ?, paid_at = ?
                WHERE intent_id = ? AND status = 'OPEN'
                """,
                (payer_address.strip(), tx_ref.strip(), now, intent_id.strip()),
            )
        return self.get_payment_intent(intent_id)
