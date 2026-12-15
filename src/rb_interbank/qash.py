"""Qash Clearing House V2 API client & webhook helper for dual-rail banks."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Awaitable, Callable

import aiohttp
from aiohttp import web

DEFAULT_QASH_API_URL = "https://api.qash.cloud"


class QashAPIError(RuntimeError):
    """Raised when a Qash V2 API call returns an error status."""

    def __init__(self, status: int, message: str, body: dict[str, Any] | None = None) -> None:
        super().__init__(f"Qash API ({status}): {message}")
        self.status = status
        self.message = message
        self.body = body or {}


def verify_qash_signature(
    signature_header: str,
    raw_body: bytes,
    secret: str,
    max_age_ms: int = 300_000,
) -> bool:
    """Verify Qash `X-Signature: t=<unix_ms>,s=<hex_hmac_sha256>` header."""
    if not signature_header or not secret:
        return False
    parts: dict[str, str] = {}
    for item in signature_header.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts[k.strip()] = v.strip()
    ts = parts.get("t", "")
    sig = parts.get("s", "")
    if not ts.isdigit() or not sig:
        return False
    if max_age_ms > 0 and abs(int(time.time() * 1000) - int(ts)) > max_age_ms:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("utf-8") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, sig)


class QashClient:
    """Async client for Qash Clearing House V2 (`Basic keyId:keySecret`, unencoded)."""

    def __init__(
        self,
        api_key: str,
        base_url: str = DEFAULT_QASH_API_URL,
        timeout_seconds: float = 12.0,
    ) -> None:
        self.api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self._partners_cache: dict[str, dict[str, Any]] = {}
        self._partners_cached_at: float = 0.0

    def _headers(self) -> dict[str, str]:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            # Per docs.qash.cloud: Basic <keyId>:<keySecret> is sent as-is, NOT base64-encoded.
            hdrs["Authorization"] = f"Basic {self.api_key}"
        return hdrs

    async def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.request(method, url, json=payload, headers=self._headers()) as resp:
                text = await resp.text()
                try:
                    data = json.loads(text) if text else {}
                except json.JSONDecodeError:
                    data = {"raw": text}
                if resp.status >= 400:
                    msg = data.get("message") or data.get("error") or text or f"HTTP {resp.status}"
                    raise QashAPIError(resp.status, str(msg), data if isinstance(data, dict) else {})
                return data if isinstance(data, dict) else {"data": data}

    async def list_partners(self, force_refresh: bool = False) -> dict[str, dict[str, Any]]:
        """Fetch and cache Qash partners keyed by uppercase 7-char `routingIdentifier`."""
        now = time.monotonic()
        if not force_refresh and self._partners_cache and (now - self._partners_cached_at) < 300:
            return self._partners_cache
        timeout = aiohttp.ClientTimeout(total=self.timeout_seconds)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(f"{self.base_url}/v2/partners", headers={"Accept": "application/json"}) as resp:
                if resp.status >= 400:
                    return self._partners_cache
                data = await resp.json()
        items = data if isinstance(data, list) else data.get("partners") or data.get("data") or []
        by_code: dict[str, dict[str, Any]] = {}
        for item in items:
            if isinstance(item, dict) and item.get("routingIdentifier"):
                by_code[str(item["routingIdentifier"]).upper()] = item
        if by_code:
            self._partners_cache = by_code
            self._partners_cached_at = now
        return self._partners_cache

    async def resolve_partner(self, routing_identifier: str) -> dict[str, Any] | None:
        partners = await self.list_partners()
        return partners.get(routing_identifier.strip().upper())

    async def create_account_transfer(
        self,
        *,
        origin_account_no: str,
        destination_account_no: str,
        amount_cents: int,
        remarks: str = "",
        currency: str = "RMD",
        account_identifier: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "type": "account_transfer",
            "originAccountNo": origin_account_no.strip().upper(),
            "destinationAccountNo": destination_account_no.strip().upper(),
            "currency": currency,
            "amount": int(amount_cents),
            "remarks": remarks[:140],
            "accountIdentifier": account_identifier
            or {"type": "INDIVIDUAL", "name": "RB Interbank", "virtual": False},
        }
        return await self._request("POST", "/v2/ch/network-transactions", body)

    async def accept_transaction(self, tx_id: str) -> dict[str, Any]:
        return await self._request("POST", f"/v2/ch/network-transaction/{tx_id}/accept", {})

    async def reject_transaction(self, tx_id: str, reason: str = "ACCOUNT_NOT_FOUND") -> dict[str, Any]:
        return await self._request(
            "POST", f"/v2/ch/network-transaction/{tx_id}/reject", {"reason": reason}
        )

    async def complete_transaction(self, tx_id: str) -> dict[str, Any]:
        return await self._request("POST", f"/v2/ch/network-transaction/{tx_id}/complete", {})


IncomingCreditHook = Callable[[str, int, str, dict[str, Any]], Awaitable[bool]]


def mount_qash_webhooks(
    app: web.Application,
    client: QashClient,
    webhook_secret: str,
    on_incoming_credit: IncomingCreditHook,
    path: str = "/qash/webhook",
) -> None:
    """
    Mount an M-009 compliant Qash Clearing House webhook handler on *app*.

    - On `NETWORK_TRANSACTION_REQUEST`: calls `on_incoming_credit(dest_acct, amount_cents, remarks, tx)`
      and automatically calls `accept_transaction` (or `reject_transaction` if False).
    - On `NETWORK_TRANSACTION_ACCEPTED`: automatically calls `complete_transaction`.
    """

    async def _handle(request: web.Request) -> web.Response:
        raw = await request.read()
        sig = request.headers.get("X-Signature", "")
        if webhook_secret and not verify_qash_signature(sig, raw, webhook_secret):
            return web.json_response({"error": "invalid signature"}, status=401)
        payload = json.loads(raw.decode("utf-8") or "{}")
        event = str(payload.get("event") or "")
        tx = (payload.get("data") or {}).get("networkTransaction") or {}
        tx_id = str(tx.get("id") or "")

        if event == "NETWORK_TRANSACTION_REQUEST" and tx_id:
            dest = str(tx.get("destinationAccountNo") or "")
            amount = int(tx.get("amount") or 0)
            remarks = str(tx.get("remarks") or "")
            ok = await on_incoming_credit(dest, amount, remarks, tx)
            if ok:
                await client.accept_transaction(tx_id)
            else:
                await client.reject_transaction(tx_id, "ACCOUNT_NOT_FOUND")
        elif event == "NETWORK_TRANSACTION_ACCEPTED" and tx_id:
            await client.complete_transaction(tx_id)

        return web.json_response({"ok": True})

    app.router.add_post(path, _handle)
