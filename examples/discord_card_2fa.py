"""Example: Enrolled bank Discord bot handling RB Interbank 2FA DM approvals.

When a cardholder uses their 12-digit RB Card at checkout and 2FA is triggered
(either `twofa_mode="always"` or above the card's threshold), RB Interbank sends
a signed `card.2fa_requested` webhook to the issuing bank's `webhook_url`.

The bank's Discord bot DMs the cardholder with three interactive buttons:
  - Accept Payment
  - Deny
  - Deny & Freeze Card

Clicking a button calls `POST /v1/cards/challenges/{challenge_id}/decide` with
the bank's `X-RB-Bank-Key`, immediately updating the customer's hosted checkout!
"""

from __future__ import annotations

import json
import os

import aiohttp
from aiohttp import web

from rb_interbank import verify_rics

RB_BANK_API_KEY = os.getenv("RB_BANK_API_KEY", "rbbk_...")
RICS_WEBHOOK_SECRET = os.getenv("RICS_SHARED_SECRET", "")


async def post_2fa_decision(
    decide_url: str,
    decision: str,
    *,
    freeze_card: bool = False,
    reason: str = "",
) -> dict:
    """Call RB Interbank back after the user clicks Accept or Deny in Discord DM."""
    headers = {
        "Content-Type": "application/json",
        "X-RB-Bank-Key": RB_BANK_API_KEY,
    }
    payload = {
        "decision": decision,  # "approve" or "deny"
        "freeze_card": freeze_card,
        "reason": reason,
    }
    async with aiohttp.ClientSession() as session:
        async with session.post(decide_url, json=payload, headers=headers) as resp:
            return await resp.json()


def make_discord_2fa_view(discord_module, challenge: dict):
    """Build a discord.ui.View with Accept / Deny / Deny & Freeze buttons."""

    class Card2FAView(discord_module.ui.View):
        def __init__(self) -> None:
            super().__init__(timeout=300)

        @discord_module.ui.button(label="Accept Payment", style=discord_module.ButtonStyle.success)
        async def accept(self, interaction, _button):
            await post_2fa_decision(challenge["decide_url"], "approve")
            await interaction.response.edit_message(
                content=(
                    f"Approved **R$ {challenge['amount_cents'] / 100:,.2f}** at "
                    f"**{challenge['merchant_name']}** (Card `•••• {challenge['card_last4']}`)."
                ),
                view=None,
            )

        @discord_module.ui.button(label="Deny", style=discord_module.ButtonStyle.secondary)
        async def deny(self, interaction, _button):
            await post_2fa_decision(challenge["decide_url"], "deny", freeze_card=False)
            await interaction.response.edit_message(
                content=f"Denied payment of **R$ {challenge['amount_cents'] / 100:,.2f}** at **{challenge['merchant_name']}**.",
                view=None,
            )

        @discord_module.ui.button(label="Deny & Freeze Card", style=discord_module.ButtonStyle.danger)
        async def deny_and_freeze(self, interaction, _button):
            await post_2fa_decision(
                challenge["decide_url"],
                "deny",
                freeze_card=True,
                reason="Cardholder suspected fraud via Discord DM",
            )
            await interaction.response.edit_message(
                content=(
                    f"Denied payment and **FROZE** card `•••• {challenge['card_last4']}` immediately."
                ),
                view=None,
            )

    return Card2FAView()


def mount_bank_2fa_webhook(app: web.Application, bot, discord_module) -> None:
    """Mount POST /rb/card-webhook on the bank's existing aiohttp server."""

    async def handle_webhook(request: web.Request) -> web.Response:
        raw = await request.read()
        if RICS_WEBHOOK_SECRET:
            sig = request.headers.get("X-Signature", "")
            if not verify_rics(RICS_WEBHOOK_SECRET, raw, sig):
                return web.json_response({"error": "invalid signature"}, status=401)
        body = json.loads(raw.decode("utf-8") or "{}")
        if body.get("event") != "card.2fa_requested":
            return web.json_response({"ok": True})

        chl = body.get("data") or {}
        discord_id = chl.get("owner_discord_id")
        if discord_id and str(discord_id).isdigit():
            user = await bot.fetch_user(int(discord_id))
            amt = chl["amount_cents"] / 100
            await user.send(
                content=(
                    f"**Card Payment Confirmation ({chl['bank_code']})**\n"
                    f"Merchant: **{chl['merchant_name']}**\n"
                    f"Amount: **R$ {amt:,.2f}**\n"
                    f"Card: `•••• {chl['card_last4']}`\n\n"
                    "Click **Accept Payment** if you initiated this checkout, or **Deny & Freeze Card** if you didn't."
                ),
                view=make_discord_2fa_view(discord_module, chl),
            )
        return web.json_response({"ok": True})

    app.router.add_post("/rb/card-webhook", handle_webhook)
