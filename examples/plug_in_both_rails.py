"""
Drop-in starter for banks that want BOTH RB Interbank + M-009 Qash compliance
in one minimal integration.
"""

from __future__ import annotations

import os
from aiohttp import web

from rb_interbank import (
    InterbankNode,
    Payee,
    QashClient,
    RemoteHub,
    classify_recipient,
    mount_qash_webhooks,
)

BANK_CODE = os.getenv("BANK_CODE", "MYBANK")
HUB_URL = os.getenv("RB_HUB_URL", "https://interbank.rbsoft.dev")
RB_SECRET = os.environ["RB_BANK_SECRET"]

QASH_API_KEY = os.environ["QASH_API_KEY"]          # ak_...:...
QASH_WEBHOOK_SECRET = os.environ["QASH_WEBHOOK_SECRET"]

hub = RemoteHub(HUB_URL)
node = InterbankNode(BANK_CODE, secret=RB_SECRET, hub=hub)
qash = QashClient(api_key=QASH_API_KEY)


# --- 1. Plug in your bank's 3 ledger functions ---

@node.on_lookup
async def lookup(query: str) -> list[Payee]:
    # Return accounts matching ticker, IGN, or Discord ID.
    return []


@node.on_debit
async def debit(transfer) -> None:
    # Idempotently debit transfer.amount_cents from transfer.from_account.
    pass


@node.on_credit
async def credit(transfer) -> None:
    # Idempotently credit transfer.amount_cents to transfer.to_account.
    pass


# --- 2. Unified outbound sender (auto-picks RB Interbank vs Qash) ---

async def send_interbank_payment(
    *,
    from_account: str,
    from_qash_routing_no: str,
    recipient_input: str,
    amount_cents: int,
    memo: str = "",
) -> dict:
    route = classify_recipient(recipient_input)
    if route.rail == "qash":
        # M-009 compliant Qash Clearing House transfer (zero extra fee)
        return await qash.create_account_transfer(
            origin_account_no=from_qash_routing_no,
            destination_account_no=route.qash_routing_no,
            amount_cents=amount_cents,
            remarks=memo,
        )
    # Instant RB Interbank direct transfer
    payees = await hub.lookup(route.account or recipient_input, bank=route.bank)
    if not payees:
        raise ValueError(f"No RB Interbank payee found for {recipient_input!r}")
    return {"rail": "rb_interbank", "candidates": [p.to_dict() for p in payees]}


# --- 3. Mount both RB Interbank (/rb/v1/*) and Qash (/qash/webhook) ---

async def on_qash_incoming(dest_routing_no: str, amount_cents: int, remarks: str, tx: dict) -> bool:
    # Credit the customer's local account for `dest_routing_no`; return True to accept, False to reject.
    return True


def build_app() -> web.Application:
    app = web.Application()
    node.mount(app)
    mount_qash_webhooks(app, qash, QASH_WEBHOOK_SECRET, on_qash_incoming)
    return app
