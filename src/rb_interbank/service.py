"""Hosted RB Interbank hub, dual-rail router, Handle Directory, and Checkout service."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from dataclasses import asdict
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

from rb_interbank.addressing import classify_recipient, is_qash_routing
from rb_interbank.hub import InMemoryHub, PeerHub
from rb_interbank.qash import QashClient
from rb_interbank.store import InterbankStore, normalize_handle
from rb_interbank.types import Payee, Transfer

WEBSITE = Path(__file__).resolve().parents[2] / "website"


def create_app(*, db_path: str | Path | None = None) -> web.Application:
    app = web.Application()
    peers_raw = os.getenv("RB_PEERS", "").strip().strip("'\"")
    if peers_raw:
        app["hub"] = PeerHub(json.loads(peers_raw))
    else:
        app["hub"] = InMemoryHub()

    app["store"] = InterbankStore(db_path=db_path)
    app["qash"] = QashClient(api_key=os.getenv("QASH_API_KEY", ""))

    # Core Hub routes
    app.router.add_get("/healthz", _health)
    app.router.add_post("/hub/v1/lookup", _hub_lookup)
    app.router.add_post("/hub/v1/transfers", _hub_register)
    app.router.add_post("/hub/v1/transfers/{transfer_id}/cash-sent", _hub_cash_sent)
    app.router.add_post("/hub/v1/transfers/{transfer_id}/complete", _hub_complete)

    # Dual-rail classifier, Handle Directory (PayID), and Payment Intents (Checkout)
    app.router.add_post("/v1/classify", _classify)
    app.router.add_get("/v1/handles", _list_handles)
    app.router.add_get("/v1/handles/{handle}", _get_handle)
    app.router.add_post("/v1/handles", _upsert_handle)
    app.router.add_post("/v1/payment-intents", _create_intent)
    app.router.add_get("/v1/payment-intents/{intent_id}", _get_intent)
    app.router.add_post("/v1/payment-intents/{intent_id}/pay", _pay_intent)
    app.router.add_get("/pay/{intent_id}", _checkout_page)

    if WEBSITE.is_dir():
        app.router.add_get("/", _index)
        app.router.add_get("/styles.css", _styles)
        assets = WEBSITE / "assets"
        if assets.is_dir():
            app.router.add_static("/assets", assets)
        favicon = assets / "favicon.png"
        if favicon.is_file():
            app.router.add_get("/favicon.ico", _favicon)
    return app


async def _index(_request: web.Request) -> web.FileResponse:
    return web.FileResponse(WEBSITE / "index.html")


async def _checkout_page(_request: web.Request) -> web.FileResponse:
    pay_html = WEBSITE / "pay.html"
    if pay_html.is_file():
        return web.FileResponse(pay_html)
    return web.FileResponse(WEBSITE / "index.html")


async def _styles(_: web.Request) -> web.FileResponse:
    return web.FileResponse(WEBSITE / "styles.css")


async def _favicon(_: web.Request) -> web.FileResponse:
    return web.FileResponse(WEBSITE / "assets" / "favicon.png")


async def _health(_: web.Request) -> web.Response:
    return web.json_response({"ok": True, "service": "rb-interbank"})


async def _classify(request: web.Request) -> web.Response:
    body = await request.json()
    raw = str(body.get("query") or "").strip()
    classified = classify_recipient(raw)
    result: dict[str, Any] = asdict(classified)
    if classified.rail == "qash" and classified.qash_partner_code:
        partner = await request.app["qash"].resolve_partner(classified.qash_partner_code)
        if partner:
            result["qash_partner_name"] = partner.get("name") or partner.get("shortName") or classified.qash_partner_code
    else:
        handle = request.app["store"].get_handle(raw)
        if handle:
            result["resolved_handle"] = handle
            if handle["rail"] == "qash":
                result["rail"] = "qash"
                result["qash_routing_no"] = handle["qash_routing_no"]
                result["qash_partner_code"] = handle["qash_routing_no"][:7]
                result["qash_account_number"] = handle["qash_routing_no"][7:]
            else:
                result["bank"] = handle["bank_code"]
                result["account"] = handle["account_id"]
    return web.json_response(result)


async def _list_handles(request: web.Request) -> web.Response:
    return web.json_response({"handles": request.app["store"].list_handles()})


async def _get_handle(request: web.Request) -> web.Response:
    h = request.app["store"].get_handle(request.match_info["handle"])
    if not h:
        return web.json_response({"error": "Handle not found"}, status=404)
    return web.json_response({"handle": h})


async def _upsert_handle(request: web.Request) -> web.Response:
    body = await request.json()
    handle = normalize_handle(str(body.get("handle") or ""))
    rail = str(body.get("rail") or "").strip().lower()
    if not handle:
        return web.json_response({"error": "handle is required"}, status=400)
    if rail == "qash":
        qno = str(body.get("qash_routing_no") or "").strip().upper()
        if not is_qash_routing(qno):
            return web.json_response(
                {"error": "Invalid 14-char Qash routing number (expected 7 letters + 7 Luhn digits)"},
                status=400,
            )
        saved = request.app["store"].upsert_handle(
            handle=str(body.get("handle") or handle),
            rail="qash",
            qash_routing_no=qno,
            discord_id=str(body.get("discord_id") or ""),
            label=str(body.get("label") or ""),
        )
        return web.json_response({"handle": saved})

    bank_code = str(body.get("bank_code") or "").strip().upper()
    account_id = str(body.get("account_id") or "").strip().upper()
    if not bank_code or not account_id:
        return web.json_response({"error": "bank_code and account_id are required for rb_interbank"}, status=400)
    saved = request.app["store"].upsert_handle(
        handle=str(body.get("handle") or handle),
        rail="rb_interbank",
        bank_code=bank_code,
        account_id=account_id,
        discord_id=str(body.get("discord_id") or ""),
        label=str(body.get("label") or ""),
    )
    return web.json_response({"handle": saved})


async def _create_intent(request: web.Request) -> web.Response:
    body = await request.json()
    dest_raw = str(body.get("destination") or "").strip()
    if not dest_raw:
        return web.json_response({"error": "destination is required"}, status=400)
    try:
        amount_cents = int(body.get("amount_cents") or 0)
    except (TypeError, ValueError):
        return web.json_response({"error": "amount_cents must be an integer"}, status=400)
    if amount_cents <= 0:
        return web.json_response({"error": "amount_cents must be positive"}, status=400)

    classified = classify_recipient(dest_raw)
    handle = request.app["store"].get_handle(dest_raw)
    if handle and handle["rail"] == "qash":
        dest_rail = "qash"
        dest_addr = handle["qash_routing_no"]
    elif handle and handle["rail"] == "rb_interbank":
        dest_rail = "rb_interbank"
        dest_addr = f"{handle['bank_code']}:{handle['account_id']}"
    elif classified.rail == "qash":
        dest_rail = "qash"
        dest_addr = classified.qash_routing_no or dest_raw
    else:
        dest_rail = "rb_interbank"
        dest_addr = f"{classified.bank}:{classified.account}" if classified.bank else (classified.account or dest_raw)

    intent = request.app["store"].create_payment_intent(
        merchant_name=str(body.get("merchant_name") or "RBSoft Merchant"),
        amount_cents=amount_cents,
        destination_rail=dest_rail,
        destination_address=dest_addr,
        memo=str(body.get("memo") or ""),
        webhook_url=str(body.get("webhook_url") or ""),
        currency=str(body.get("currency") or "RMD"),
    )
    return web.json_response({"intent": intent, "checkout_url": f"/pay/{intent['intent_id']}"})


async def _get_intent(request: web.Request) -> web.Response:
    intent = request.app["store"].get_payment_intent(request.match_info["intent_id"])
    if not intent:
        return web.json_response({"error": "Payment intent not found"}, status=404)
    return web.json_response({"intent": intent})


async def _fire_intent_webhook(url: str, intent: dict[str, Any]) -> None:
    if not url:
        return
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=6)) as session:
            await session.post(url, json={"event": "payment_intent.paid", "data": intent})
    except Exception:
        pass


async def _pay_intent(request: web.Request) -> web.Response:
    intent_id = request.match_info["intent_id"]
    intent = request.app["store"].get_payment_intent(intent_id)
    if not intent:
        return web.json_response({"error": "Payment intent not found"}, status=404)
    if intent["status"] == "PAID":
        return web.json_response({"intent": intent})

    body = await request.json()
    payer = str(body.get("payer") or "").strip()
    if not payer:
        return web.json_response({"error": "payer address or handle is required"}, status=400)

    classified = classify_recipient(payer)
    tx_ref = f"{'qash' if classified.rail == 'qash' else 'rb'}_{secrets.token_hex(6)}"
    updated = request.app["store"].mark_intent_paid(intent_id, payer_address=payer, tx_ref=tx_ref)
    if updated and updated.get("webhook_url"):
        asyncio.create_task(_fire_intent_webhook(updated["webhook_url"], updated))
    return web.json_response({"intent": updated, "payer_rail": classified.rail})


async def _hub_lookup(request: web.Request) -> web.Response:
    body = await request.json()
    query = str(body.get("query") or "")
    bank = body.get("bank")
    payees: list[Payee] = []

    handle = request.app["store"].get_handle(query)
    if handle:
        if handle["rail"] == "qash":
            payees.append(
                Payee(
                    bank="QASH",
                    account=handle["qash_routing_no"],
                    name=handle["label"] or f"@{handle['display_handle']} (Qash)",
                    display_account=handle["qash_routing_no"],
                    match_reason="alias",
                    verified=True,
                )
            )
        else:
            payees.append(
                Payee(
                    bank=handle["bank_code"],
                    account=handle["account_id"],
                    name=handle["label"] or f"@{handle['display_handle']}",
                    match_reason="alias",
                    verified=True,
                )
            )

    hub_payees = await request.app["hub"].lookup(query, bank)
    seen = {(p.bank, p.account.upper()) for p in payees}
    for p in hub_payees:
        if (p.bank, p.account.upper()) not in seen:
            payees.append(p)
            seen.add((p.bank, p.account.upper()))
    return web.json_response({"payees": [p.to_dict() for p in payees]})


async def _hub_register(request: web.Request) -> web.Response:
    body = await request.json()
    transfer = await request.app["hub"].register_transfer(Transfer.from_dict(body))
    return web.json_response({"transfer": transfer.to_dict()})


async def _hub_cash_sent(request: web.Request) -> web.Response:
    body = await request.json()
    transfer = await request.app["hub"].mark_cash_sent(
        request.match_info["transfer_id"], str(body.get("dc_txn_id") or "")
    )
    return web.json_response({"transfer": transfer.to_dict()})


async def _hub_complete(request: web.Request) -> web.Response:
    transfer = await request.app["hub"].mark_completed(request.match_info["transfer_id"])
    return web.json_response({"transfer": transfer.to_dict()})


def main() -> None:
    host = os.getenv("RB_BIND", "127.0.0.1")
    port = int(os.getenv("RB_PORT", "8787"))
    web.run_app(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
