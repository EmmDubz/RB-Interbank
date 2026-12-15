"""
Drop-in starter for banks that ALREADY have Qash integrated and want to add
RB Interbank using the shared Qash-vs-RBInterbank recipient classifier.
"""

from __future__ import annotations

import os
from aiohttp import web

from rb_interbank import InterbankNode, Payee, RemoteHub, classify_recipient

BANK_CODE = os.getenv("BANK_CODE", "MYBANK")
HUB_URL = os.getenv("RB_HUB_URL", "https://interbank.rbsoft.dev")
RB_SECRET = os.environ["RB_BANK_SECRET"]

hub = RemoteHub(HUB_URL)
node = InterbankNode(BANK_CODE, secret=RB_SECRET, hub=hub)


@node.on_lookup
async def lookup(query: str) -> list[Payee]:
    return []


@node.on_debit
async def debit(transfer) -> None:
    pass


@node.on_credit
async def credit(transfer) -> None:
    pass


async def route_from_single_input(
    *,
    recipient_input: str,
    send_via_existing_qash,
    send_via_rb_interbank,
) -> dict:
    """
    Decipher a single input box:
    - 14-char Luhn-valid Qash routing numbers -> bank's existing Qash handler
    - Everything else ('DRB-MDBZ', 'DRB:MDBZ', 'EmmDubz') -> RB Interbank
    """
    classified = classify_recipient(recipient_input)
    if classified.rail == "qash":
        return await send_via_existing_qash(classified.qash_routing_no)
    return await send_via_rb_interbank(bank=classified.bank, account=classified.account)


def build_app() -> web.Application:
    app = web.Application()
    node.mount(app)
    return app
