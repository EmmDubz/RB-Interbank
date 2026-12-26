"""Hosted RB Interbank hub, RICS v0.2 compatibility processor, dual-rail router,
Handle Directory (PayID), Blind Pay Codes, Automated Schedules & Payroll,
Hosted Checkout, and Anti-Skimming 12-Digit RB Cards service.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import hmac
import html
import io
import ipaddress
import json
import os
import secrets
import time
from collections import defaultdict, deque
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import aiohttp
from aiohttp import web

from rb_interbank.addressing import (
    classify_recipient,
    is_qash_routing,
    normalize_pay_code,
    parse_compat_address,
    sanitize_memo,
)
from rb_interbank.hub import InMemoryHub, PeerHub
from rb_interbank.qash import QashClient
from rb_interbank.signing import sign_rics, verify_rics
from rb_interbank.store import InterbankStore, normalize_handle
from rb_interbank.types import Payee, Transfer

WEBSITE = Path(__file__).resolve().parents[2] / "website"

HUB_KEY = web.AppKey("hub", object)
STORE_KEY = web.AppKey("store", InterbankStore)
QASH_KEY = web.AppKey("qash", QashClient)
RICS_SECRET_KEY = web.AppKey("rics_secret", str)
ADMIN_KEY = web.AppKey("admin_key", str)
SESSION_SECRET_KEY = web.AppKey("session_secret", str)
REQUIRE_BANK_AUTH_KEY = web.AppKey("require_bank_auth", bool)
RATE_LIMITER_KEY = web.AppKey("rate_limiter", dict)
SCHEDULER_TASK_KEY = web.AppKey("scheduler_task", Any)

DEFAULT_ALLOWED_HOSTS = {"interbank.rbsoft.dev", "interbank.redmontgroup.org"}
DEFAULT_TRUSTED_PROXIES = {"127.0.0.1", "::1"}

_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' https://cdn.discordapp.com https: data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _allowed_hosts() -> set[str]:
    extra = os.getenv("RB_ALLOWED_HOSTS", "").strip()
    if extra:
        return {h.strip().lower() for h in extra.split(",") if h.strip()}
    return set(DEFAULT_ALLOWED_HOSTS)


def _trusted_proxies() -> set[str]:
    extra = os.getenv("RB_TRUSTED_PROXY_IPS", "").strip()
    if extra:
        return {ip.strip() for ip in extra.split(",") if ip.strip()}
    return set(DEFAULT_TRUSTED_PROXIES)


def _is_trusted_proxy(request: web.Request) -> bool:
    return (request.remote or "") in _trusted_proxies()


def _trusted_host(request: web.Request) -> str:
    if _is_trusted_proxy(request):
        fwd = (request.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
        if fwd and fwd.split(":")[0].lower() in _allowed_hosts():
            return fwd
    return request.host or "interbank.rbsoft.dev"


def _client_ip(request: web.Request) -> str:
    if _is_trusted_proxy(request):
        cf = (request.headers.get("CF-Connecting-IP") or "").strip()
        if cf:
            return cf
        xff = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        if xff:
            return xff
    return request.remote or "local"


def _bound_str(value: Any, max_len: int = 80) -> str:
    return sanitize_memo(str(value or ""), max_len=max_len)


def _validate_safe_https_url(raw: str, *, field_name: str = "url") -> str:
    """Validate an outbound webhook or avatar URL: strictly https://, blocking private/loopback/metadata IPs."""
    url = (raw or "").strip()
    if not url:
        return ""
    if len(url) > 512:
        raise ValueError(f"{field_name} exceeds maximum length")
    parsed = urlparse(url)
    allow_insecure = os.getenv("RB_ALLOW_INSECURE_WEBHOOKS", "").strip() == "1"
    if parsed.scheme != "https":
        if not (allow_insecure and parsed.scheme == "http"):
            raise ValueError(f"{field_name} must use https://")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"{field_name} must include a valid hostname")
    if not allow_insecure:
        if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal")):
            raise ValueError(f"{field_name} cannot target local or internal hosts")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                raise ValueError(f"{field_name} cannot target private, loopback, or link-local IP addresses")
        except ValueError as exc:
            if "cannot target" in str(exc):
                raise
    return url


def _verify_rbsoft_session(request: web.Request) -> dict[str, Any] | None:
    """Verify the shared `rbsoft_session` HMAC-SHA256 cookie (compatible with RBSoft-Site)."""
    secret = request.app[SESSION_SECRET_KEY]
    token = request.cookies.get("rbsoft_session")
    if not secret or not token or "." not in token:
        return None
    raw, sig = token.rsplit(".", 1)
    expected = hmac.new(secret.encode("utf-8"), raw.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return data
    except Exception:
        return None


def _require_admin(request: web.Request) -> web.Response | None:
    admin_key = request.app[ADMIN_KEY]
    if not admin_key:
        return None
    supplied = (request.headers.get("X-RB-Admin-Key") or "").strip()
    if not supplied or not hmac.compare_digest(supplied, admin_key):
        return web.json_response({"code": "unauthorized", "error": "Valid X-RB-Admin-Key required"}, status=401)
    return None


def _check_rate_limit(request: web.Request, bucket: str, rpm: int) -> bool:
    if rpm <= 0:
        return True
    key = f"{bucket}:{_client_ip(request)}"
    now = time.monotonic()
    q: deque[float] = request.app[RATE_LIMITER_KEY][key]
    while q and (now - q[0]) > 60.0:
        q.popleft()
    if len(q) >= rpm:
        return False
    q.append(now)
    return True


def _rics_error(code: str, message: str, *, status: int, retryable: bool = False) -> web.Response:
    return web.json_response(
        {"code": code, "message": message, "retryable": retryable},
        status=status,
    )


def _public_base_url(request: web.Request) -> str:
    env_url = os.getenv("RB_PUBLIC_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    proto = request.scheme or "https"
    if _is_trusted_proxy(request):
        fwd_proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if fwd_proto in {"http", "https"}:
            proto = fwd_proto
    host = _trusted_host(request)
    return f"{proto}://{host}"


def _resolve_destination(store: InterbankStore, dest_raw: str) -> tuple[str, str]:
    """Resolve a user-supplied destination into (rail, canonical_address)."""
    classified = classify_recipient(dest_raw)
    handle = store.get_handle(dest_raw)
    if handle and handle["rail"] == "qash":
        return "qash", handle["qash_routing_no"]
    if handle and handle["rail"] == "rb_interbank":
        return "rb_interbank", f"{handle['bank_code']}:{handle['account_id']}"
    if classified.rail == "qash":
        return "qash", classified.qash_routing_no or dest_raw.strip().upper()
    bank, acct = parse_compat_address(dest_raw)
    if bank:
        return "rb_interbank", f"{bank}:{acct}"
    return "rb_interbank", (classified.account or dest_raw.strip())


def _is_same_origin_or_server(request: web.Request) -> bool:
    """
    Anti-skimming guard: reject cross-origin browser requests attempting to submit
    raw card numbers/CVVs from a third-party merchant site.
    """
    fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if fetch_site == "cross-site":
        return False
    origin = (request.headers.get("Origin") or "").strip()
    if origin:
        parsed = urlparse(origin)
        req_host = _trusted_host(request).lower()
        origin_host = (parsed.netloc or "").lower()
        if not origin_host or origin_host != req_host:
            return False
    return True


@web.middleware
async def _security_headers_middleware(
    request: web.Request, handler: web.Handler
) -> web.StreamResponse:
    proto = ""
    if _is_trusted_proxy(request):
        proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    host = _trusted_host(request)
    if proto == "http" and host.split(":")[0].lower() in _allowed_hosts():
        raise web.HTTPMovedPermanently(f"https://{host}{request.path_qs}")

    resp = await handler(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault("Content-Security-Policy", _CSP)
    if request.path.startswith("/pay/"):
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store, private"
    elif request.path.startswith(("/v1/", "/hub/")):
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers["Cache-Control"] = "no-store, private"
    elif request.path.startswith("/assets/") or request.path == "/styles.css":
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault("Cache-Control", "public, max-age=86400")
    else:
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")

    if proto == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp


@web.middleware
async def _not_found_middleware(
    request: web.Request, handler: web.Handler
) -> web.StreamResponse:
    try:
        return await handler(request)
    except web.HTTPNotFound:
        if request.path.startswith(("/v1/", "/hub/", "/.well-known/")):
            return web.json_response({"code": "not_found", "error": "Route not found"}, status=404)
        page_404 = WEBSITE / "404.html"
        if page_404.is_file():
            tpl = page_404.read_text(encoding="utf-8")
            rendered = tpl.replace("__PATH__", html.escape(request.path or "/"))
            return web.Response(text=rendered, status=404, content_type="text/html")
        raise


def create_app(
    *,
    db_path: str | Path | None = None,
    rics_secret: str | None = None,
    admin_key: str | None = None,
    session_secret: str | None = None,
    require_bank_auth: bool | None = None,
    enable_scheduler: bool = True,
) -> web.Application:
    app = web.Application(middlewares=[_security_headers_middleware, _not_found_middleware])
    peers_raw = os.getenv("RB_PEERS", "").strip().strip("'\"")
    if peers_raw:
        app[HUB_KEY] = PeerHub(json.loads(peers_raw))
    else:
        app[HUB_KEY] = InMemoryHub()

    app[STORE_KEY] = InterbankStore(db_path=db_path)
    app[QASH_KEY] = QashClient(api_key=os.getenv("QASH_API_KEY", ""))
    app[RICS_SECRET_KEY] = (
        rics_secret if rics_secret is not None else os.getenv("RICS_SHARED_SECRET", "")
    ).strip()
    app[ADMIN_KEY] = (admin_key if admin_key is not None else os.getenv("RB_ADMIN_KEY", "")).strip()
    app[SESSION_SECRET_KEY] = (
        session_secret
        if session_secret is not None
        else (os.getenv("RB_SESSION_SECRET") or os.getenv("PORTAL_SESSION_SECRET") or "")
    ).strip()
    app[REQUIRE_BANK_AUTH_KEY] = (
        require_bank_auth
        if require_bank_auth is not None
        else (os.getenv("RB_REQUIRE_BANK_AUTH", "").strip() == "1")
    )
    app[RATE_LIMITER_KEY] = defaultdict(deque)

    # Health, SEO & GDPR
    app.router.add_get("/healthz", _health)
    app.router.add_get("/robots.txt", _robots_txt)
    app.router.add_get("/sitemap.xml", _sitemap_xml)
    app.router.add_get("/v1/status", _network_status)
    app.router.add_post("/hub/v1/lookup", _hub_lookup)
    app.router.add_post("/hub/v1/transfers", _hub_register)
    app.router.add_post("/hub/v1/transfers/{transfer_id}/cash-sent", _hub_cash_sent)
    app.router.add_post("/hub/v1/transfers/{transfer_id}/complete", _hub_complete)

    # RICS v0.2 Discovery & Compatibility Protocol
    app.router.add_get("/.well-known/interbank-processor.json", _rics_discovery)
    app.router.add_get("/.well-known/jwks.json", _rics_jwks)
    app.router.add_get("/v1/compat/handles/{handle}", _rics_lookup_handle)
    app.router.add_post("/v1/compat/transfers", _rics_create_transfer)
    app.router.add_get("/v1/compat/transfers/{transfer_id}", _rics_get_transfer)
    app.router.add_get("/v1/compat/transfers", _rics_list_transfers)
    app.router.add_post("/v1/compat/webhook", _rics_webhook)
    app.router.add_post("/v1/compat/reserve-transfers", _rics_reserve_transfer)

    # Dual-rail classifier, Handle Directory (PayID), and Payment Intents (Checkout)
    app.router.add_post("/v1/classify", _classify)
    app.router.add_get("/v1/handles", _list_handles)
    app.router.add_get("/v1/handles/{handle}", _get_handle)
    app.router.add_post("/v1/handles", _upsert_handle)
    app.router.add_get("/v1/payment-intents", _list_intents)
    app.router.add_post("/v1/payment-intents", _create_intent)
    app.router.add_get("/v1/payment-intents/{intent_id}", _get_intent)
    app.router.add_post("/v1/payment-intents/{intent_id}/pay", _pay_intent)

    # Blind Pay Codes ("pay X-AEGAG")
    app.router.add_get("/v1/pay-codes", _list_pay_codes)
    app.router.add_post("/v1/pay-codes", _create_pay_code)
    app.router.add_get("/v1/pay-codes/{code}", _get_pay_code)
    app.router.add_post("/v1/pay-codes/{code}/confirm", _confirm_pay_code)
    app.router.add_post("/v1/pay-codes/{code}/cancel", _cancel_pay_code)

    # Automated Payments (Standing Orders) & Batch Payroll
    app.router.add_get("/v1/schedules", _list_schedules)
    app.router.add_post("/v1/schedules", _create_schedule)
    app.router.add_patch("/v1/schedules/{schedule_id}", _update_schedule)
    app.router.add_post("/v1/schedules/{schedule_id}/run", _run_schedule)
    app.router.add_get("/v1/schedules/{schedule_id}/runs", _list_schedule_runs)

    app.router.add_get("/v1/payroll", _list_payrolls)
    app.router.add_post("/v1/payroll", _create_payroll)
    app.router.add_get("/v1/payroll/{payroll_id}", _get_payroll)
    app.router.add_patch("/v1/payroll/{payroll_id}", _update_payroll)
    app.router.add_post("/v1/payroll/{payroll_id}/execute", _execute_payroll)

    # BIN Block Holds, Enrolled Banks, Self-Service Cards & Discord DM 2FA
    app.router.add_get("/v1/bins", _list_bins)
    app.router.add_post("/v1/bins/hold", _hold_bin_block)
    app.router.add_post("/v1/bins/holds/{hold_id}/release", _release_bin_hold)

    app.router.add_get("/v1/banks", _list_banks)
    app.router.add_post("/v1/banks/enroll", _enroll_bank)
    app.router.add_patch("/v1/banks/{bank_code}", _update_bank_policy)

    app.router.add_get("/v1/cards", _list_cards)
    app.router.add_post("/v1/cards/issue", _issue_card)
    app.router.add_patch("/v1/cards/{card_id}", _update_card)
    app.router.add_post("/v1/cards/{card_id}/repay", _repay_credit_card)
    app.router.add_get("/v1/cards/{card_id}/statement", _card_statement)
    app.router.add_post("/v1/cards/tokenize", _tokenize_card)
    app.router.add_get("/v1/cards/challenges/{challenge_id}", _get_card_challenge)
    app.router.add_post("/v1/cards/challenges/{challenge_id}/decide", _decide_card_challenge)
    app.router.add_post("/v1/cards/challenges/{challenge_id}/verify", _verify_card_challenge)
    app.router.add_get("/v1/cards/{card_id}/authorizations", _list_card_auths)

    # Custom Bank Card Designs
    app.router.add_get("/v1/card-designs", _list_card_designs)
    app.router.add_post("/v1/banks/{bank_code}/card-design", _upload_card_design)
    app.router.add_get("/v1/card-designs/{filename}", _serve_card_design_image)

    # TOTP Authenticator App 2FA (Google Auth / NordPass / Authy / 1Password)
    app.router.add_post("/v1/2fa/totp/enroll", _totp_enroll)
    app.router.add_post("/v1/2fa/totp/confirm", _totp_confirm)
    app.router.add_get("/v1/2fa/totp/status", _totp_status)
    app.router.add_delete("/v1/2fa/totp", _totp_disable)

    # Direct Debit / Subscriptions ("Mandates")
    app.router.add_get("/v1/mandates", _list_mandates)
    app.router.add_post("/v1/mandates", _create_mandate)
    app.router.add_get("/v1/mandates/{mandate_id}", _get_mandate)
    app.router.add_post("/v1/mandates/{mandate_id}/approve", _approve_mandate)
    app.router.add_post("/v1/mandates/{mandate_id}/charge", _charge_mandate)
    app.router.add_post("/v1/mandates/{mandate_id}/revoke", _revoke_mandate)

    # Escrow & Milestone Payments (E-XXXXX)
    app.router.add_get("/v1/escrows", _list_escrows)
    app.router.add_post("/v1/escrows", _create_escrow)
    app.router.add_get("/v1/escrows/{id_or_code}", _get_escrow)
    app.router.add_post("/v1/escrows/{id_or_code}/fund", _fund_escrow)
    app.router.add_post("/v1/escrows/{id_or_code}/release", _release_escrow)
    app.router.add_post("/v1/escrows/{id_or_code}/dispute", _dispute_escrow)
    app.router.add_post("/v1/escrows/{id_or_code}/refund", _refund_escrow)

    # In-Game "RB" Firm Deposit Bridge & Accounting Statement Export
    app.router.add_post("/v1/ingame/deposit", _ingame_deposit)
    app.router.add_get("/v1/statements/export", _export_statement)

    app.router.add_get("/v1/self-service/cards", _self_service_list_cards)
    app.router.add_post("/v1/self-service/cards/issue", _self_service_issue_card)
    app.router.add_patch("/v1/self-service/cards/{card_id}", _self_service_update_card)

    # Discord Session Wallet & 1-Click Saved Card Checkout
    app.router.add_get("/v1/me", _get_me)
    app.router.add_patch("/v1/me/preferences", _update_me_preferences)
    app.router.add_post("/v1/cards/tokenize-saved", _tokenize_saved_card)

    # Card Payouts (Withdraw to Card) & Merchant Refunds
    app.router.add_post("/v1/cards/payout", _card_payout)
    app.router.add_get("/v1/cards/payouts", _list_card_payouts)
    app.router.add_post("/v1/refunds", _create_refund)
    app.router.add_get("/v1/refunds", _list_refunds)

    # Self-Serve Merchant Onboarding, Bank Applications & Built-In Sandbox Cards
    app.router.add_post("/v1/merchants/signup", _merchant_signup)
    app.router.add_get("/v1/merchants", _list_merchants)
    app.router.add_post("/v1/banks/apply", _apply_bank)
    app.router.add_post("/v1/banks/{bank_code}/approve", _approve_bank)
    app.router.add_post("/v1/banks/{bank_code}/reject", _reject_bank)
    app.router.add_get("/v1/sandbox/cards", _sandbox_cards)

    # Hosted Checkout Pages (Merchant Intent + Blind Pay Code)
    app.router.add_get("/pay/code/{code}", _checkout_page)
    app.router.add_get("/pay/{intent_id}", _checkout_page)

    if WEBSITE.is_dir():
        app.router.add_get("/", _index)
        app.router.add_get("/app", _console_page)
        app.router.add_get("/docs", _docs_page)
        app.router.add_get("/portal", _get_started_page)
        app.router.add_get("/get-started", _get_started_page)
        app.router.add_get("/demo", _sandbox_page)
        app.router.add_get("/sandbox", _sandbox_page)
        app.router.add_get("/privacy", _privacy_page)
        app.router.add_get("/styles.css", _styles)
        app.router.add_get("/embed.js", _embed_js)
        app.router.add_get("/nav-auth.js", _nav_auth_js)
        assets = WEBSITE / "assets"
        if assets.is_dir():
            app.router.add_static("/assets", assets)
        favicon = assets / "favicon.png"
        if favicon.is_file():
            app.router.add_get("/favicon.ico", _favicon)

    if enable_scheduler:
        app.on_startup.append(_start_scheduler)
        app.on_cleanup.append(_stop_scheduler)

    return app


async def _start_scheduler(app: web.Application) -> None:
    interval = max(5, int(os.getenv("RB_SCHEDULER_POLL_SECONDS", "30")))

    async def _loop() -> None:
        while True:
            try:
                await run_due_automations(app[STORE_KEY])
            except Exception:
                pass
            await asyncio.sleep(interval)

    app[SCHEDULER_TASK_KEY] = asyncio.create_task(_loop())


async def _stop_scheduler(app: web.Application) -> None:
    task = app.get(SCHEDULER_TASK_KEY)
    if task is not None:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


async def run_due_automations(store: InterbankStore) -> dict[str, int]:
    """Execute any due automated schedules and recurring payroll batches."""
    sch_count = 0
    for sch in store.get_due_schedules():
        tx_ref = f"{'qash' if sch['destination_rail'] == 'qash' else 'rb'}_auto_{secrets.token_hex(6)}"
        store.record_schedule_run(sch["schedule_id"], status="SETTLED", tx_ref=tx_ref)
        sch_count += 1
    pay_count = 0
    for batch in store.get_due_payrolls():
        _execute_payroll_batch(store, batch)
        pay_count += 1
    return {"schedules_executed": sch_count, "payrolls_executed": pay_count}


def _execute_payroll_batch(store: InterbankStore, batch: dict[str, Any]) -> dict[str, Any]:
    receipts: list[dict[str, Any]] = []
    for item in batch["items"]:
        tx_ref = f"{'qash' if item['destination_rail'] == 'qash' else 'rb'}_payr_{secrets.token_hex(6)}"
        receipts.append(
            {
                "item_id": item["item_id"],
                "employee_name": item["employee_name"],
                "role": item["role"],
                "destination": item["destination_raw"],
                "rail": item["destination_rail"],
                "amount_cents": item["amount_cents"],
                "memo": item["memo"] or f"{batch['memo_prefix']} — {item['employee_name']}",
                "status": "SETTLED",
                "tx_ref": tx_ref,
            }
        )
    return store.record_payroll_run(batch["payroll_id"], receipts)


# ------------------------------------------------------------------
# Static & Health Handlers
# ------------------------------------------------------------------


_HTML_HEADERS = {"Cache-Control": "no-cache, must-revalidate"}


async def _index(_request: web.Request) -> web.FileResponse:
    return web.FileResponse(WEBSITE / "index.html", headers=_HTML_HEADERS)


async def _console_page(_request: web.Request) -> web.FileResponse:
    app_html = WEBSITE / "app.html"
    if app_html.is_file():
        return web.FileResponse(app_html, headers=_HTML_HEADERS)
    return web.FileResponse(WEBSITE / "index.html", headers=_HTML_HEADERS)


async def _privacy_page(_request: web.Request) -> web.FileResponse:
    priv_html = WEBSITE / "privacy.html"
    if priv_html.is_file():
        return web.FileResponse(priv_html, headers=_HTML_HEADERS)
    raise web.HTTPNotFound()


async def _docs_page(_request: web.Request) -> web.FileResponse:
    p = WEBSITE / "docs.html"
    if p.is_file():
        return web.FileResponse(p, headers=_HTML_HEADERS)
    raise web.HTTPNotFound()


async def _get_started_page(_request: web.Request) -> web.FileResponse:
    p = WEBSITE / "get-started.html"
    if p.is_file():
        return web.FileResponse(p, headers=_HTML_HEADERS)
    raise web.HTTPNotFound()


async def _sandbox_page(_request: web.Request) -> web.FileResponse:
    p = WEBSITE / "sandbox.html"
    if p.is_file():
        return web.FileResponse(p, headers=_HTML_HEADERS)
    raise web.HTTPNotFound()


async def _nav_auth_js(_: web.Request) -> web.FileResponse:
    return web.FileResponse(
        WEBSITE / "nav-auth.js",
        headers={"Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "public, max-age=300"},
    )


async def _robots_txt(request: web.Request) -> web.Response:
    base = _public_base_url(request)
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Allow: /app\n"
        "Allow: /privacy\n"
        "Disallow: /pay/\n"
        "Disallow: /v1/\n"
        "Disallow: /hub/\n"
        f"Sitemap: {base}/sitemap.xml\n"
    )
    return web.Response(text=body, content_type="text/plain")


async def _sitemap_xml(request: web.Request) -> web.Response:
    base = _public_base_url(request)
    urls = [f"{base}/", f"{base}/app", f"{base}/portal", f"{base}/demo", f"{base}/docs", f"{base}/privacy"]
    items = "".join(f"<url><loc>{html.escape(u)}</loc></url>" for u in urls)
    body = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>'
    return web.Response(text=body, content_type="application/xml")


async def _checkout_page(_request: web.Request) -> web.FileResponse:
    pay_html = WEBSITE / "pay.html"
    if pay_html.is_file():
        return web.FileResponse(pay_html)
    return web.FileResponse(WEBSITE / "index.html")


async def _styles(_: web.Request) -> web.FileResponse:
    return web.FileResponse(
        WEBSITE / "styles.css",
        headers={"Cache-Control": "public, max-age=300, must-revalidate"},
    )


async def _embed_js(_: web.Request) -> web.FileResponse:
    return web.FileResponse(
        WEBSITE / "embed.js",
        headers={"Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "public, max-age=3600"},
    )


async def _favicon(_: web.Request) -> web.FileResponse:
    return web.FileResponse(WEBSITE / "assets" / "favicon.png")


async def _health(_: web.Request) -> web.Response:
    return web.json_response({"ok": True, "service": "rb-interbank", "spec_version": "0.2"})


async def _network_status(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    return web.json_response(
        {
            "service": "rb-interbank",
            "spec_version": "0.2",
            "modes": ["instant_direct", "qash_bridge"],
            "stats": {
                "handles": len(store.list_handles(limit=500)),
                "enrolled_banks": len(store.list_banks()),
                "active_cards": sum(1 for c in store.list_cards(limit=500) if c["status"] == "ACTIVE"),
                "active_schedules": len(store.list_schedules(status="ACTIVE", limit=500)),
                "payroll_rosters": len(store.list_payrolls(limit=500)),
                "open_pay_codes": sum(1 for p in store.list_pay_codes(limit=500) if p["status"] == "OPEN"),
            },
        }
    )


# ------------------------------------------------------------------
# RICS v0.2 Protocol Endpoints
# ------------------------------------------------------------------


async def _rics_discovery(request: web.Request) -> web.Response:
    base = _public_base_url(request)
    return web.json_response(
        {
            "processor_id": "rb-interbank",
            "name": "RB Interbank",
            "spec_version": "0.2",
            "modes": ["instant_direct", "qash_bridge"],
            "endpoints": {
                "handle_lookup": f"{base}/v1/compat/handles/{{handle}}",
                "transfer": f"{base}/v1/compat/transfers",
                "transfer_status": f"{base}/v1/compat/transfers/{{transfer_id}}",
                "webhook": f"{base}/v1/compat/webhook",
                "reserve_transfer": f"{base}/v1/compat/reserve-transfers",
            },
            "signature_alg": "hmac-sha256",
            "jwks_uri": f"{base}/.well-known/jwks.json",
        }
    )


async def _rics_jwks(_request: web.Request) -> web.Response:
    return web.json_response({"keys": []})


def _check_lookup_rate_limit(request: web.Request) -> bool:
    rpm = int(os.getenv("RB_LOOKUP_RPM", "120"))
    return _check_rate_limit(request, "compat_lookup", rpm)


def _format_party_obj(h: dict[str, Any]) -> dict[str, Any]:
    identifiers: dict[str, Any] = {"handle": h["handle"]}
    if h.get("minecraft_username"):
        identifiers["minecraft_username"] = h["minecraft_username"]
    if h.get("minecraft_uuid"):
        identifiers["minecraft_uuid"] = h["minecraft_uuid"]
    if h.get("discord_id"):
        identifiers["discord_id"] = h["discord_id"]
    return {
        "type": h.get("party_type") or "individual",
        "display_name": h.get("display_name") or h.get("label") or h["display_handle"],
        "avatar_url": h.get("avatar_url") or None,
        "identifiers": identifiers,
    }


async def _rics_lookup_handle(request: web.Request) -> web.Response:
    if not _check_lookup_rate_limit(request):
        return _rics_error(
            "rate_limited",
            "Handle lookup rate limit exceeded.",
            status=429,
            retryable=True,
        )
    store = request.app[STORE_KEY]
    query = request.match_info["handle"]
    blind = (
        request.query.get("blind", "").lower() in {"1", "true", "yes"}
        or request.headers.get("X-RICS-Caller-Role", "").strip().lower() == "origin_bank"
    )

    exact, candidates = store.find_opted_in_handles(query)
    if exact:
        tok = store.issue_routing_token(
            handle=exact["handle"],
            rail=exact["rail"],
            bank_code=exact["bank_code"],
            account_id=exact["account_id"],
            qash_routing_no=exact["qash_routing_no"],
            display_name=exact.get("display_name") or exact["display_handle"],
        )
        payload: dict[str, Any] = {
            "status": "resolved",
            "party": _format_party_obj(exact),
            "preferred_processor": exact.get("preferred_processor") or "rb-interbank",
            "routing_token": tok["token"],
            "routing_token_expires_at": tok["expires_at"],
            "updated_at": exact["updated_at"],
        }
        if not blind:
            dest: dict[str, Any] = {"rail": exact["rail"]}
            if exact["bank_code"]:
                dest["bank_code"] = exact["bank_code"]
            if exact["account_id"]:
                dest["account_id"] = exact["account_id"]
            if exact["qash_routing_no"]:
                dest["qash_routing_no"] = exact["qash_routing_no"]
            payload["destination"] = dest
        return web.json_response(payload)

    if candidates:
        out_candidates = []
        for c in candidates:
            tok = store.issue_routing_token(
                handle=c["handle"],
                rail=c["rail"],
                bank_code=c["bank_code"],
                account_id=c["account_id"],
                qash_routing_no=c["qash_routing_no"],
                display_name=c.get("display_name") or c["display_handle"],
            )
            out_candidates.append(
                {
                    "type": c.get("party_type") or "individual",
                    "display_name": c.get("display_name") or c["display_handle"],
                    "handle": c["handle"],
                    "avatar_url": c.get("avatar_url") or None,
                    "routing_token": tok["token"],
                    "routing_token_expires_at": tok["expires_at"],
                }
            )
        return web.json_response(
            {"status": "ambiguous_identity", "candidates": out_candidates},
            status=300,
        )

    return _rics_error(
        "identity_not_found",
        "No enrolled user or destination matches the supplied handle or identifier.",
        status=404,
    )


async def _rics_create_transfer(request: web.Request) -> web.Response:
    raw = await request.read()
    rics_secret = request.app[RICS_SECRET_KEY]
    sig_hdr = request.headers.get("X-Signature", "")
    if rics_secret or sig_hdr:
        if not rics_secret or not verify_rics(rics_secret, raw, sig_hdr):
            return _rics_error(
                "invalid_signature",
                "Missing, expired, or invalid X-Signature header.",
                status=401,
            )

    idem_key = (request.headers.get("Idempotency-Key") or "").strip()
    if not idem_key:
        return _rics_error(
            "missing_idempotency_key",
            "Idempotency-Key HTTP header is required (do not send in request body).",
            status=400,
        )

    try:
        body = json.loads(raw.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        return _rics_error("invalid_json", "Request body must be valid JSON.", status=400)

    if "idempotency_key" in body:
        return _rics_error(
            "invalid_request",
            "Idempotency key must be supplied via the Idempotency-Key HTTP header, not in the request body.",
            status=400,
        )

    store = request.app[STORE_KEY]
    req_hash = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    existing_idem = store.get_idempotency(idem_key)
    if existing_idem:
        if existing_idem["request_hash"] != req_hash:
            return _rics_error(
                "idempotency_conflict",
                "Idempotency-Key was already used with a different request payload.",
                status=409,
            )
        return web.json_response(
            json.loads(existing_idem["response_json"]),
            status=int(existing_idem["status_code"]),
        )

    # Input validation per RICS v0.2 §5.1
    try:
        amount_cents = int(body.get("amount_cents") or 0)
    except (TypeError, ValueError):
        return _rics_error("invalid_request", "amount_cents must be a positive integer.", status=400)
    if amount_cents <= 0:
        return _rics_error("invalid_request", "amount_cents must be greater than zero.", status=400)

    memo_raw = str(body.get("memo") or "")
    memo = sanitize_memo(memo_raw, 140)
    destination_raw = str(body.get("destination") or "").strip()
    routing_token = str(body.get("routing_token") or "").strip()
    original_transfer_id = str(body.get("original_transfer_id") or "").strip()

    if not destination_raw and not routing_token and not original_transfer_id:
        return _rics_error(
            "invalid_request",
            "Either destination, a valid unexpired routing_token, or original_transfer_id must be provided.",
            status=400,
        )

    # Resolve reversal if original_transfer_id is supplied
    if original_transfer_id:
        orig = store.get_compat_transfer(original_transfer_id)
        if not orig:
            return _rics_error("identity_not_found", "Original transfer not found.", status=404)
        if orig["status"] != "settled":
            return _rics_error(
                "invalid_request",
                f"Cannot reverse transfer in status '{orig['status']}'.",
                status=422,
            )
        resolved_rail = orig["resolved_rail"]
        resolved_bank = orig["origin_bank"]
        resolved_account = orig["origin_bank"]
        destination_raw = destination_raw or f"REVERSAL:{original_transfer_id}"
    elif routing_token:
        tok = store.resolve_routing_token(routing_token)
        if not tok:
            return _rics_error(
                "identity_not_found",
                "Routing token is invalid or expired; perform a fresh live lookup.",
                status=404,
            )
        resolved_rail = tok["rail"]
        resolved_bank = tok["bank_code"] or ("QASH" if tok["rail"] == "qash" else "")
        resolved_account = tok["qash_routing_no"] if tok["rail"] == "qash" else tok["account_id"]
    else:
        # Live authoritative lookup (no processor-level routing cache!)
        if is_qash_routing(destination_raw):
            resolved_rail = "qash"
            resolved_bank = "QASH"
            resolved_account = destination_raw.replace(" ", "").upper()
        else:
            bank, acct = parse_compat_address(destination_raw)
            if bank:
                resolved_rail = "rb_interbank"
                resolved_bank = bank
                resolved_account = acct
            else:
                exact, candidates = store.find_opted_in_handles(destination_raw)
                if exact:
                    resolved_rail = exact["rail"]
                    resolved_bank = exact["bank_code"] or ("QASH" if exact["rail"] == "qash" else "")
                    resolved_account = (
                        exact["qash_routing_no"] if exact["rail"] == "qash" else exact["account_id"]
                    )
                elif candidates:
                    return _rics_error(
                        "ambiguous_identity",
                        "Multiple candidate identities matched; resolve via /v1/compat/handles/{handle} first.",
                        status=409,
                    )
                else:
                    return _rics_error(
                        "identity_not_found",
                        "No enrolled user or destination matches the supplied handle or identifier.",
                        status=404,
                    )

    tr = store.record_compat_transfer(
        origin_processor=str(body.get("origin_processor") or "rb-interbank"),
        origin_bank=str(body.get("origin_bank") or "UNKNOWN"),
        destination_raw=destination_raw,
        resolved_rail=resolved_rail,
        resolved_bank=resolved_bank,
        resolved_account=resolved_account,
        amount_cents=amount_cents,
        currency=str(body.get("currency") or "RMD"),
        memo=memo,
        rail_hint=str(body.get("rail_hint") or ""),
        status="settled",
        original_transfer_id=original_transfer_id,
    )
    resp_obj = {
        "transfer_id": tr["transfer_id"],
        "status": tr["status"],
        "settled_at": tr["settled_at"] or None,
        "failure_reason": tr["failure_reason"] or None,
    }
    store.save_idempotency(idem_key, req_hash, 200, resp_obj)
    return web.json_response(resp_obj, status=200)


async def _rics_get_transfer(request: web.Request) -> web.Response:
    tr = request.app[STORE_KEY].get_compat_transfer(request.match_info["transfer_id"])
    if not tr:
        return _rics_error("identity_not_found", "Transfer not found.", status=404)
    return web.json_response(
        {
            "transfer_id": tr["transfer_id"],
            "status": tr["status"],
            "settled_at": tr["settled_at"] or None,
            "failure_reason": tr["failure_reason"] or None,
        }
    )


async def _rics_list_transfers(request: web.Request) -> web.Response:
    return web.json_response({"transfers": request.app[STORE_KEY].list_compat_transfers(limit=30)})


async def _rics_webhook(request: web.Request) -> web.Response:
    raw = await request.read()
    rics_secret = request.app[RICS_SECRET_KEY]
    sig_hdr = request.headers.get("X-Signature", "")
    if rics_secret or sig_hdr:
        if not rics_secret or not verify_rics(rics_secret, raw, sig_hdr):
            return _rics_error(
                "invalid_signature",
                "Missing, expired, or invalid X-Signature header.",
                status=401,
            )
    try:
        payload = json.loads(raw.decode("utf-8") or "{}")
    except json.JSONDecodeError:
        return _rics_error("invalid_json", "Webhook body must be valid JSON.", status=400)

    event_id = (request.headers.get("X-Event-Id") or "").strip()
    event_type = str(payload.get("event") or "")
    if event_type not in {"transfer.settled", "transfer.failed", "transfer.reversed"}:
        return _rics_error("invalid_request", f"Unsupported webhook event '{event_type}'.", status=400)

    is_new = request.app[STORE_KEY].record_webhook_event(event_id, event_type)
    return web.json_response({"ok": True, "deduplicated": not is_new, "event": event_type})


async def _rics_reserve_transfer(request: web.Request) -> web.Response:
    raw = await request.read()
    rics_secret = request.app[RICS_SECRET_KEY]
    sig_hdr = request.headers.get("X-Signature", "")
    if rics_secret or sig_hdr:
        if not rics_secret or not verify_rics(rics_secret, raw, sig_hdr):
            return _rics_error("invalid_signature", "Invalid X-Signature header.", status=401)
    body = json.loads(raw.decode("utf-8") or "{}")
    try:
        amount_cents = int(body.get("amount_cents") or 0)
    except (TypeError, ValueError):
        return _rics_error("invalid_request", "amount_cents must be positive.", status=400)
    if amount_cents <= 0:
        return _rics_error("invalid_request", "amount_cents must be positive.", status=400)
    has_cert = bool(request.headers.get("X-FRB-Reserve-Cert", "").strip())
    status = "SETTLED" if has_cert else "PENDING_PERIODIC_SETTLEMENT"
    rec = request.app[STORE_KEY].record_reserve_transfer(
        from_partner=str(body.get("from_partner") or ""),
        to_partner=str(body.get("to_partner") or ""),
        amount_cents=amount_cents,
        frb_reference=str(body.get("frb_reference") or ""),
        status=status,
    )
    return web.json_response({"reserve_transfer": rec}, status=200 if has_cert else 202)


# ------------------------------------------------------------------
# Classifier, Handles (PayID), and Hosted Payment Intents
# ------------------------------------------------------------------


async def _classify(request: web.Request) -> web.Response:
    body = await request.json()
    raw = str(body.get("query") or "").strip()
    classified = classify_recipient(raw)
    result: dict[str, Any] = asdict(classified)
    store = request.app[STORE_KEY]

    if classified.rail == "pay_code" and classified.pay_code:
        pc = store.get_pay_code(classified.pay_code)
        if pc:
            result["pay_code_info"] = store.public_pay_code_view(pc)
        return web.json_response(result)

    if classified.rail == "qash" and classified.qash_partner_code:
        partner = await request.app[QASH_KEY].resolve_partner(classified.qash_partner_code)
        if partner:
            result["qash_partner_name"] = (
                partner.get("name") or partner.get("shortName") or classified.qash_partner_code
            )
    else:
        handle = store.get_handle(raw)
        if handle and handle.get("opted_in", 1):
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
    return web.json_response({"handles": request.app[STORE_KEY].list_handles()})


async def _get_handle(request: web.Request) -> web.Response:
    h = request.app[STORE_KEY].get_handle(request.match_info["handle"])
    if not h:
        return web.json_response({"error": "Handle not found"}, status=404)
    return web.json_response({"handle": h})


async def _upsert_handle(request: web.Request) -> web.Response:
    if not _check_rate_limit(request, "handles", int(os.getenv("RB_MUTATION_RPM", "120"))):
        return web.json_response({"error": "Rate limit exceeded"}, status=429)
    body = await request.json()
    handle = normalize_handle(_bound_str(body.get("handle"), 48))
    rail = str(body.get("rail") or "").strip().lower()
    if not handle:
        return web.json_response({"error": "handle is required"}, status=400)
    opted_in = bool(body.get("opted_in", True))
    tos_accepted = bool(body.get("tos_accepted", True))
    if opted_in and not tos_accepted:
        return web.json_response(
            {"error": "Explicit opt-in requires accepting the RB Interbank Terms of Service."},
            status=400,
        )
    try:
        safe_avatar = _validate_safe_https_url(str(body.get("avatar_url") or ""), field_name="avatar_url")
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)

    common_kwargs = {
        "handle": _bound_str(body.get("handle") or handle, 48),
        "discord_id": _bound_str(body.get("discord_id"), 32),
        "label": _bound_str(body.get("label"), 80),
        "party_type": str(body.get("party_type") or "individual"),
        "display_name": _bound_str(body.get("display_name"), 80),
        "avatar_url": safe_avatar,
        "minecraft_username": _bound_str(body.get("minecraft_username"), 32),
        "minecraft_uuid": _bound_str(body.get("minecraft_uuid"), 40),
        "preferred_processor": _bound_str(body.get("preferred_processor"), 40),
        "opted_in": opted_in,
        "tos_accepted": tos_accepted,
    }

    if rail == "qash":
        qno = str(body.get("qash_routing_no") or "").strip().upper()
        if not is_qash_routing(qno):
            return web.json_response(
                {"error": "Invalid 14-char Qash routing number (expected 7 letters + 7 Luhn digits)"},
                status=400,
            )
        saved = request.app[STORE_KEY].upsert_handle(
            rail="qash", qash_routing_no=qno, **common_kwargs
        )
        return web.json_response({"handle": saved})

    bank_code = str(body.get("bank_code") or "").strip().upper()
    account_id = str(body.get("account_id") or "").strip().upper()
    if not bank_code or not account_id:
        return web.json_response(
            {"error": "bank_code and account_id are required for rb_interbank"}, status=400
        )
    saved = request.app[STORE_KEY].upsert_handle(
        rail="rb_interbank", bank_code=bank_code, account_id=account_id, **common_kwargs
    )
    return web.json_response({"handle": saved})


async def _list_intents(request: web.Request) -> web.Response:
    return web.json_response({"intents": request.app[STORE_KEY].list_payment_intents()})


async def _create_intent(request: web.Request) -> web.Response:
    if not _check_rate_limit(request, "intents", int(os.getenv("RB_MUTATION_RPM", "120"))):
        return web.json_response({"error": "Rate limit exceeded"}, status=429)
    body = await request.json()
    dest_raw = _bound_str(body.get("destination"), 80)
    if not dest_raw:
        return web.json_response({"error": "destination is required"}, status=400)
    try:
        amount_cents = int(body.get("amount_cents") or 0)
        safe_wh = _validate_safe_https_url(str(body.get("webhook_url") or ""), field_name="webhook_url")
    except (TypeError, ValueError) as exc:
        return web.json_response({"error": str(exc)}, status=400)
    if amount_cents <= 0:
        return web.json_response({"error": "amount_cents must be positive"}, status=400)

    store = request.app[STORE_KEY]
    dest_rail, dest_addr = _resolve_destination(store, dest_raw)
    try:
        intent = store.create_payment_intent(
            merchant_name=_bound_str(body.get("merchant_name") or "RBSoft Merchant", 80),
            amount_cents=amount_cents,
            destination_rail=dest_rail,
            destination_address=dest_addr,
            memo=str(body.get("memo") or ""),
            webhook_url=safe_wh,
            currency=_bound_str(body.get("currency") or "RMD", 8),
            splits=body.get("splits") or [],
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"intent": intent, "checkout_url": f"/pay/{intent['intent_id']}"})


async def _get_intent(request: web.Request) -> web.Response:
    intent = request.app[STORE_KEY].get_payment_intent(request.match_info["intent_id"])
    if not intent:
        return web.json_response({"error": "Payment intent not found"}, status=404)
    # Blind merchant checkout view omits raw destination_address from payer browser
    safe_intent = dict(intent)
    safe_intent.pop("destination_address", None)
    safe_intent.pop("webhook_url", None)
    return web.json_response({"intent": safe_intent})


async def _fire_signed_webhook(url: str, event: str, data: dict[str, Any], secret: str = "") -> None:
    if not url:
        return
    try:
        safe_url = _validate_safe_https_url(url, field_name="webhook_url")
        raw = json.dumps({"event": event, "data": data}, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Event-Id": f"evt_{secrets.token_hex(8)}",
        }
        if secret:
            headers["X-Signature"] = sign_rics(secret, raw)
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=6)) as session:
            await session.post(safe_url, data=raw, headers=headers)
    except Exception:
        pass


async def _pay_intent(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    intent_id = request.match_info["intent_id"]
    intent = store.get_payment_intent(intent_id)
    if not intent:
        return web.json_response({"error": "Payment intent not found"}, status=404)
    if intent["status"] == "PAID":
        return web.json_response({"intent": intent})

    body = await request.json()
    card_token = str(body.get("card_token") or "").strip()
    if card_token:
        try:
            redeemed = store.consume_card_token(
                card_token,
                merchant_id=intent["merchant_name"],
                amount_cents=int(intent["amount_cents"]),
                intent_id=intent_id,
            )
        except PermissionError as exc:
            return web.json_response({"error": str(exc)}, status=403)
        payer_label = f"RB Card ({redeemed['bank_code']} •••• {redeemed['card_last4']})"
        updated = store.mark_intent_paid(
            intent_id,
            payer_address=payer_label,
            tx_ref=redeemed["tx_ref"],
            payment_method="rb_card",
            card_last4=redeemed["card_last4"],
            card_id=redeemed["card_id"],
        )
        if updated and updated.get("webhook_url"):
            asyncio.create_task(
                _fire_signed_webhook(
                    updated["webhook_url"],
                    "payment_intent.paid",
                    {
                        "intent_id": updated["intent_id"],
                        "status": updated["status"],
                        "amount_cents": updated["amount_cents"],
                        "tx_ref": updated["tx_ref"],
                        "payment_method": "rb_card",
                        "card_last4": redeemed["card_last4"],
                    },
                    request.app[RICS_SECRET_KEY],
                )
            )
        return web.json_response(
            {
                "intent": updated,
                "payer_rail": "rb_card",
                "card_last4": redeemed["card_last4"],
                "single_use_burned": redeemed["single_use_burned"],
            }
        )

    payer = str(body.get("payer") or "").strip()
    if not payer:
        return web.json_response({"error": "payer address/handle or card_token is required"}, status=400)

    classified = classify_recipient(payer)
    tx_ref = f"{'qash' if classified.rail == 'qash' else 'rb'}_{secrets.token_hex(6)}"
    updated = store.mark_intent_paid(
        intent_id, payer_address=payer, tx_ref=tx_ref, payment_method="account"
    )
    if updated and updated.get("webhook_url"):
        asyncio.create_task(
            _fire_signed_webhook(
                updated["webhook_url"],
                "payment_intent.paid",
                updated,
                request.app[RICS_SECRET_KEY],
            )
        )
    return web.json_response({"intent": updated, "payer_rail": classified.rail})


# ------------------------------------------------------------------
# Blind Pay Codes ("pay X-AEGAG")
# ------------------------------------------------------------------


async def _list_pay_codes(request: web.Request) -> web.Response:
    return web.json_response({"pay_codes": request.app[STORE_KEY].list_pay_codes()})


async def _create_pay_code(request: web.Request) -> web.Response:
    if not _check_rate_limit(request, "pay_codes", int(os.getenv("RB_MUTATION_RPM", "120"))):
        return web.json_response({"error": "Rate limit exceeded"}, status=429)
    body = await request.json()
    dest_raw = _bound_str(body.get("destination"), 80)
    if not dest_raw:
        return web.json_response({"error": "destination is required"}, status=400)
    try:
        amount_cents = int(body.get("amount_cents") or 0)
        safe_avatar = _validate_safe_https_url(str(body.get("payee_avatar_url") or ""), field_name="payee_avatar_url")
        safe_wh = _validate_safe_https_url(str(body.get("webhook_url") or ""), field_name="webhook_url")
    except (TypeError, ValueError) as exc:
        return web.json_response({"error": str(exc)}, status=400)
    if amount_cents <= 0:
        return web.json_response({"error": "amount_cents must be positive"}, status=400)

    store = request.app[STORE_KEY]
    dest_rail, dest_addr = _resolve_destination(store, dest_raw)
    try:
        rec = store.create_pay_code(
            payee_name=_bound_str(body.get("payee_name") or "RB Payee", 80),
            payee_type=str(body.get("payee_type") or "individual"),
            payee_avatar_url=safe_avatar,
            destination_rail=dest_rail,
            destination_address=dest_addr,
            amount_cents=amount_cents,
            memo=str(body.get("memo") or ""),
            currency=_bound_str(body.get("currency") or "RMD", 8),
            reusable=bool(body.get("reusable", False)),
            expires_in_minutes=body.get("expires_in_minutes"),
            webhook_url=safe_wh,
            prefix=_bound_str(body.get("prefix") or "X", 1),
            splits=body.get("splits") or [],
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"pay_code": store.public_pay_code_view(rec), "splits_count": len(rec.get("splits") or [])})


async def _get_pay_code(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    raw_code = request.match_info["code"]
    rec = store.get_pay_code(raw_code)
    if not rec:
        return web.json_response({"error": "Pay code not found"}, status=404)
    return web.json_response({"pay_code": store.public_pay_code_view(rec)})


async def _confirm_pay_code(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    raw_code = request.match_info["code"]
    rec = store.get_pay_code(raw_code)
    if not rec:
        return web.json_response({"error": "Pay code not found"}, status=404)
    if rec["status"] != "OPEN":
        return web.json_response({"error": f"Pay code is {rec['status'].lower()}"}, status=409)

    body = await request.json()
    card_token = str(body.get("card_token") or "").strip()
    if card_token:
        try:
            redeemed = store.consume_card_token(
                card_token,
                merchant_id=rec["payee_name"],
                amount_cents=int(rec["amount_cents"]),
                intent_id=rec["code"],
            )
        except PermissionError as exc:
            return web.json_response({"error": str(exc)}, status=403)
        payer_label = f"RB Card ({redeemed['bank_code']} •••• {redeemed['card_last4']})"
        tx_ref = redeemed["tx_ref"]
        method = "rb_card"
        paid_card_id = redeemed["card_id"]
    else:
        payer = str(body.get("payer") or "").strip()
        if not payer:
            return web.json_response({"error": "payer or card_token is required"}, status=400)
        payer_label = payer
        tx_ref = f"rbcode_{secrets.token_hex(6)}"
        method = "account"
        paid_card_id = ""

    updated = store.confirm_pay_code(rec["code"], payer_label=payer_label, tx_ref=tx_ref, card_id=paid_card_id)
    split_receipts = [
        {**sp, "tx_ref": f"{tx_ref}_s{i+1}"}
        for i, sp in enumerate(rec.get("splits") or [])
    ]
    if updated and updated.get("webhook_url"):
        asyncio.create_task(
            _fire_signed_webhook(
                updated["webhook_url"],
                "pay_code.paid",
                {
                    "code": updated["code"],
                    "amount_cents": updated["amount_cents"],
                    "tx_ref": tx_ref,
                    "payment_method": method,
                    "split_receipts": split_receipts,
                },
                request.app[RICS_SECRET_KEY],
            )
        )
    return web.json_response(
        {
            "pay_code": store.public_pay_code_view(updated or rec),
            "tx_ref": tx_ref,
            "payment_method": method,
            "split_receipts": split_receipts,
        }
    )


async def _cancel_pay_code(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    updated = store.cancel_pay_code(request.match_info["code"])
    if not updated:
        return web.json_response({"error": "Pay code not found"}, status=404)
    return web.json_response({"pay_code": store.public_pay_code_view(updated)})


# ------------------------------------------------------------------
# Automated Payments (Standing Orders) & Batch Payroll
# ------------------------------------------------------------------


async def _list_schedules(request: web.Request) -> web.Response:
    status = request.query.get("status") or None
    return web.json_response({"schedules": request.app[STORE_KEY].list_schedules(status=status)})


async def _create_schedule(request: web.Request) -> web.Response:
    body = await request.json()
    dest_raw = str(body.get("destination") or "").strip()
    payer_bank = str(body.get("payer_bank") or "").strip()
    payer_account = str(body.get("payer_account") or "").strip()
    if not dest_raw or not payer_bank or not payer_account:
        return web.json_response(
            {"error": "payer_bank, payer_account, and destination are required"}, status=400
        )
    try:
        amount_cents = int(body.get("amount_cents") or 0)
        store = request.app[STORE_KEY]
        dest_rail, dest_addr = _resolve_destination(store, dest_raw)
        sch = store.create_schedule(
            name=str(body.get("name") or "Automated Transfer"),
            payer_bank=payer_bank,
            payer_account=payer_account,
            destination_raw=dest_raw,
            destination_rail=dest_rail,
            destination_address=dest_addr,
            amount_cents=amount_cents,
            interval=str(body.get("interval") or "weekly"),
            custom_hours=int(body.get("custom_hours") or 0),
            memo=str(body.get("memo") or ""),
            currency=str(body.get("currency") or "RMD"),
            max_runs=int(body.get("max_runs") or 0),
            next_run_at=str(body.get("next_run_at") or ""),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"schedule": sch})


async def _update_schedule(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        updated = request.app[STORE_KEY].update_schedule(
            request.match_info["schedule_id"],
            status=body.get("status"),
            amount_cents=body.get("amount_cents"),
            interval=body.get("interval"),
            memo=body.get("memo"),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    if not updated:
        return web.json_response({"error": "Schedule not found"}, status=404)
    return web.json_response({"schedule": updated})


async def _run_schedule(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    sch = store.get_schedule(request.match_info["schedule_id"])
    if not sch:
        return web.json_response({"error": "Schedule not found"}, status=404)
    if sch["status"] == "CANCELLED":
        return web.json_response({"error": "Cannot execute a cancelled schedule"}, status=409)
    tx_ref = f"{'qash' if sch['destination_rail'] == 'qash' else 'rb'}_auto_{secrets.token_hex(6)}"
    run = store.record_schedule_run(sch["schedule_id"], status="SETTLED", tx_ref=tx_ref)
    return web.json_response({"run": run, "schedule": store.get_schedule(sch["schedule_id"])})


async def _list_schedule_runs(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    sid = request.match_info["schedule_id"]
    if not store.get_schedule(sid):
        return web.json_response({"error": "Schedule not found"}, status=404)
    return web.json_response({"runs": store.list_schedule_runs(sid)})


async def _list_payrolls(request: web.Request) -> web.Response:
    return web.json_response({"payrolls": request.app[STORE_KEY].list_payrolls()})


async def _create_payroll(request: web.Request) -> web.Response:
    body = await request.json()
    payer_bank = str(body.get("payer_bank") or "").strip()
    payer_account = str(body.get("payer_account") or "").strip()
    recipients = body.get("recipients") or []
    if not payer_bank or not payer_account or not isinstance(recipients, list) or not recipients:
        return web.json_response(
            {"error": "payer_bank, payer_account, and non-empty recipients list are required"},
            status=400,
        )
    store = request.app[STORE_KEY]
    resolved_items: list[dict[str, Any]] = []
    for r in recipients:
        dest_raw = str(r.get("destination") or "").strip()
        if not dest_raw:
            return web.json_response({"error": "Every recipient requires a destination"}, status=400)
        dest_rail, dest_addr = _resolve_destination(store, dest_raw)
        resolved_items.append(
            {
                "employee_name": str(r.get("employee_name") or dest_raw),
                "role": str(r.get("role") or ""),
                "destination_raw": dest_raw,
                "destination_rail": dest_rail,
                "destination_address": dest_addr,
                "amount_cents": int(r.get("amount_cents") or 0),
                "memo": str(r.get("memo") or ""),
            }
        )
    try:
        batch = store.create_payroll(
            company_name=str(body.get("company_name") or "RB Employer"),
            payer_bank=payer_bank,
            payer_account=payer_account,
            items=resolved_items,
            interval=str(body.get("interval") or "once"),
            memo_prefix=str(body.get("memo_prefix") or "Payroll"),
            currency=str(body.get("currency") or "RMD"),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"payroll": batch})


async def _get_payroll(request: web.Request) -> web.Response:
    batch = request.app[STORE_KEY].get_payroll(request.match_info["payroll_id"])
    if not batch:
        return web.json_response({"error": "Payroll batch not found"}, status=404)
    return web.json_response({"payroll": batch})


async def _update_payroll(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        updated = request.app[STORE_KEY].update_payroll(
            request.match_info["payroll_id"], status=str(body.get("status") or "")
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    if not updated:
        return web.json_response({"error": "Payroll batch not found"}, status=404)
    return web.json_response({"payroll": updated})


async def _execute_payroll(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    batch = store.get_payroll(request.match_info["payroll_id"])
    if not batch:
        return web.json_response({"error": "Payroll batch not found"}, status=404)
    if batch["status"] == "CANCELLED":
        return web.json_response({"error": "Cannot execute a cancelled payroll"}, status=409)
    run = _execute_payroll_batch(store, batch)
    return web.json_response({"run": run, "payroll": store.get_payroll(batch["payroll_id"])})


# ------------------------------------------------------------------
# BIN Block Holds, Enrolled Banks, Self-Service Cards & Discord DM 2FA
# ------------------------------------------------------------------


async def _list_bins(request: web.Request) -> web.Response:
    store = request.app[STORE_KEY]
    return web.json_response(
        {
            "holds": store.list_bin_holds(active_only=request.query.get("active") == "true"),
            "assigned_banks": [
                {
                    "bank_code": b["bank_code"],
                    "bank_name": b["bank_name"],
                    "bin_prefix": b["bin_prefix"],
                    "status": b["status"],
                }
                for b in store.list_banks()
            ],
        }
    )


async def _hold_bin_block(request: web.Request) -> web.Response:
    if err := _require_admin(request):
        return err
    body = await request.json()
    try:
        hold = request.app[STORE_KEY].hold_bin_block(
            bin_start=str(body.get("bin_start") or ""),
            bin_end=str(body.get("bin_end") or ""),
            holder_name=_bound_str(body.get("holder_name"), 80),
            holder_code=_bound_str(body.get("holder_code"), 16),
            holder_type=str(body.get("holder_type") or "bank"),
            reason=str(body.get("reason") or ""),
            expires_in_days=body.get("expires_in_days"),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"hold": hold})


async def _release_bin_hold(request: web.Request) -> web.Response:
    if err := _require_admin(request):
        return err
    hold = request.app[STORE_KEY].release_bin_hold(request.match_info["hold_id"])
    if not hold:
        return web.json_response({"error": "BIN hold not found"}, status=404)
    return web.json_response({"hold": hold})


async def _list_banks(request: web.Request) -> web.Response:
    return web.json_response({"banks": request.app[STORE_KEY].list_banks()})


async def _enroll_bank(request: web.Request) -> web.Response:
    if err := _require_admin(request):
        return err
    if not _check_rate_limit(request, "enroll_bank", int(os.getenv("RB_MUTATION_RPM", "60"))):
        return web.json_response({"error": "Rate limit exceeded"}, status=429)
    body = await request.json()
    try:
        safe_wh = _validate_safe_https_url(str(body.get("webhook_url") or ""), field_name="webhook_url")
        bank, api_key = request.app[STORE_KEY].enroll_bank(
            bank_code=_bound_str(body.get("bank_code"), 8),
            bank_name=_bound_str(body.get("bank_name"), 80),
            ingame_business_name=_bound_str(body.get("ingame_business_name"), 80),
            applicant_discord_id=_bound_str(body.get("applicant_discord_id"), 32),
            bin_prefix=str(body.get("bin_prefix") or ""),
            webhook_url=safe_wh,
            hold_id=str(body.get("hold_id") or ""),
            allow_self_service_cards=bool(body.get("allow_self_service_cards", True)),
            max_self_service_cards=int(body.get("max_self_service_cards") if body.get("max_self_service_cards") is not None else 5),
            self_service_per_tx_limit_cents=int(body.get("self_service_per_tx_limit_cents") or 100_000),
            self_service_daily_limit_cents=int(body.get("self_service_daily_limit_cents") or 500_000),
            default_twofa_mode=str(body.get("default_twofa_mode") or "above_threshold"),
        )
    except PermissionError as exc:
        return web.json_response({"code": "bin_held", "error": str(exc)}, status=409)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response(
        {
            "bank": bank,
            "api_key": api_key,
            "notice": "Store this bank API key securely now — it is hashed at rest and cannot be displayed again.",
        }
    )


async def _update_bank_policy(request: web.Request) -> web.Response:
    bank_code = request.match_info["bank_code"].strip().upper()
    store = request.app[STORE_KEY]
    bank_key = (request.headers.get("X-RB-Bank-Key") or "").strip()
    if (request.app[REQUIRE_BANK_AUTH_KEY] or bank_key) and not store.verify_bank_key(bank_code, bank_key):
        return web.json_response({"error": "Invalid or missing X-RB-Bank-Key"}, status=401)
    body = await request.json()
    try:
        wh = body.get("webhook_url")
        if wh is not None:
            wh = _validate_safe_https_url(str(wh), field_name="webhook_url")
        updated = store.update_bank_policy(
            bank_code,
            webhook_url=wh,
            allow_self_service_cards=body.get("allow_self_service_cards"),
            max_self_service_cards=body.get("max_self_service_cards"),
            self_service_per_tx_limit_cents=body.get("self_service_per_tx_limit_cents"),
            self_service_daily_limit_cents=body.get("self_service_daily_limit_cents"),
            default_twofa_mode=body.get("default_twofa_mode"),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    if not updated:
        return web.json_response({"error": "Bank not found"}, status=404)
    return web.json_response({"bank": updated})


async def _list_cards(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "cards": request.app[STORE_KEY].list_cards(
                bank_code=request.query.get("bank_code") or None,
                owner_discord_id=request.query.get("owner_discord_id") or None,
                account_id=request.query.get("account_id") or None,
            )
        }
    )


async def _issue_card(request: web.Request) -> web.Response:
    body = await request.json()
    bank_code = _bound_str(body.get("bank_code"), 8).upper()
    bank_key = (request.headers.get("X-RB-Bank-Key") or "").strip()
    store = request.app[STORE_KEY]
    if (request.app[REQUIRE_BANK_AUTH_KEY] or bank_key) and not store.verify_bank_key(bank_code, bank_key):
        return web.json_response({"error": "Invalid or missing X-RB-Bank-Key"}, status=401)
    try:
        card, one_time = store.issue_card(
            bank_code=bank_code,
            account_id=_bound_str(body.get("account_id"), 48),
            cardholder_name=_bound_str(body.get("cardholder_name"), 80),
            owner_discord_id=_bound_str(body.get("owner_discord_id"), 32),
            card_type=str(body.get("card_type") or "debit"),
            credit_limit_cents=int(body.get("credit_limit_cents") or 0),
            apr_bps=int(body.get("apr_bps") or 0),
            billing_cycle_day=int(body.get("billing_cycle_day") or 1),
            card_design_id=_bound_str(body.get("card_design_id"), 32),
            per_tx_limit_cents=int(body.get("per_tx_limit_cents") or 100_000),
            daily_limit_cents=int(body.get("daily_limit_cents") or 500_000),
            require_3ds_above_cents=int(body.get("require_3ds_above_cents") if body.get("require_3ds_above_cents") is not None else 50_000),
            twofa_mode=body.get("twofa_mode"),
            merchant_lock=_bound_str(body.get("merchant_lock"), 80),
            single_use=bool(body.get("single_use", False)),
            expiry_months=int(body.get("expiry_months") or 36),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response(
        {
            "card": card,
            "one_time_credentials": one_time,
            "security_notice": (
                "Card number and CVV are shown ONCE and never stored in plaintext. "
                "Clients must only enter card details on hosted RB Interbank checkout pages."
            ),
        }
    )


def _resolve_self_service_discord_id(request: web.Request, supplied: str) -> tuple[str | None, web.Response | None]:
    """
    When RB_SESSION_SECRET is configured, require a valid `rbsoft_session` cookie
    so callers cannot spoof another user's `owner_discord_id` (IDOR protection).
    """
    if request.app[SESSION_SECRET_KEY]:
        sess = _verify_rbsoft_session(request)
        if not sess or not sess.get("id"):
            return None, web.json_response(
                {"code": "auth_required", "error": "Sign in via RBSoft Discord OAuth to manage self-service cards"},
                status=401,
            )
        return str(sess["id"]), None
    return supplied.strip(), None


async def _self_service_list_cards(request: web.Request) -> web.Response:
    owner_discord_id, err = _resolve_self_service_discord_id(
        request, request.query.get("owner_discord_id") or ""
    )
    if err:
        return err
    account_id = (request.query.get("account_id") or "").strip()
    bank_code = (request.query.get("bank_code") or "").strip()
    if not owner_discord_id and not account_id:
        return web.json_response(
            {"error": "Provide owner_discord_id or account_id to view your cards"}, status=400
        )
    cards = request.app[STORE_KEY].list_cards(
        bank_code=bank_code or None,
        owner_discord_id=owner_discord_id or None,
        account_id=account_id or None,
    )
    return web.json_response({"cards": cards})


async def _self_service_issue_card(request: web.Request) -> web.Response:
    if not _check_rate_limit(request, "self_service_issue", int(os.getenv("RB_MUTATION_RPM", "60"))):
        return web.json_response({"error": "Rate limit exceeded"}, status=429)
    body = await request.json()
    owner_discord_id, err = _resolve_self_service_discord_id(
        request, str(body.get("owner_discord_id") or "")
    )
    if err:
        return err
    try:
        card, one_time = request.app[STORE_KEY].issue_self_service_card(
            bank_code=_bound_str(body.get("bank_code"), 8),
            account_id=_bound_str(body.get("account_id"), 48),
            cardholder_name=_bound_str(body.get("cardholder_name"), 80),
            owner_discord_id=_bound_str(owner_discord_id, 32),
            per_tx_limit_cents=body.get("per_tx_limit_cents"),
            daily_limit_cents=body.get("daily_limit_cents"),
            require_3ds_above_cents=body.get("require_3ds_above_cents"),
            twofa_mode=body.get("twofa_mode"),
            merchant_lock=_bound_str(body.get("merchant_lock"), 80),
            single_use=bool(body.get("single_use", False)),
        )
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response(
        {
            "card": card,
            "one_time_credentials": one_time,
            "security_notice": (
                "Self-service card issued! Save these credentials now — they are shown ONCE and never stored in plaintext."
            ),
        }
    )


async def _self_service_update_card(request: web.Request) -> web.Response:
    body = await request.json()
    owner_discord_id, err = _resolve_self_service_discord_id(
        request, str(body.get("owner_discord_id") or "")
    )
    if err:
        return err
    if not owner_discord_id:
        return web.json_response({"error": "owner_discord_id is required for self-service card management"}, status=400)
    store = request.app[STORE_KEY]
    existing = store.get_card(request.match_info["card_id"])
    if not existing:
        return web.json_response({"error": "Card not found"}, status=404)
    bank = store.get_bank(existing["bank_code"])
    ptx = body.get("per_tx_limit_cents")
    daily = body.get("daily_limit_cents")
    if bank:
        if ptx is not None:
            ptx = min(int(ptx), int(bank["self_service_per_tx_limit_cents"]))
        if daily is not None:
            daily = min(int(daily), int(bank["self_service_daily_limit_cents"]))
    try:
        card, rotated_cvv = store.update_card(
            request.match_info["card_id"],
            status=body.get("status"),
            per_tx_limit_cents=ptx,
            daily_limit_cents=daily,
            require_3ds_above_cents=body.get("require_3ds_above_cents"),
            twofa_mode=body.get("twofa_mode"),
            quick_pay_mode=body.get("quick_pay_mode"),
            merchant_lock=_bound_str(body.get("merchant_lock"), 80) if body.get("merchant_lock") is not None else None,
            rotate_cvv=bool(body.get("rotate_cvv", False)),
            verify_owner_discord_id=owner_discord_id,
        )
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    resp: dict[str, Any] = {"card": card}
    if rotated_cvv is not None:
        resp["new_cvv"] = rotated_cvv
    return web.json_response(resp)


async def _update_card(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        card, rotated_cvv = request.app[STORE_KEY].update_card(
            request.match_info["card_id"],
            status=body.get("status"),
            per_tx_limit_cents=body.get("per_tx_limit_cents"),
            daily_limit_cents=body.get("daily_limit_cents"),
            require_3ds_above_cents=body.get("require_3ds_above_cents"),
            twofa_mode=body.get("twofa_mode"),
            quick_pay_mode=body.get("quick_pay_mode"),
            merchant_lock=body.get("merchant_lock"),
            rotate_cvv=bool(body.get("rotate_cvv", False)),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    if not card:
        return web.json_response({"error": "Card not found"}, status=404)
    resp: dict[str, Any] = {"card": card}
    if rotated_cvv is not None:
        resp["new_cvv"] = rotated_cvv
    return web.json_response(resp)


async def _tokenize_card(request: web.Request) -> web.Response:
    """
    Hosted-checkout-only card tokenization endpoint.
    Rejects cross-origin browser requests so merchant sites cannot build skimming forms.
    """
    if not _check_rate_limit(request, "card_tokenize", int(os.getenv("RB_TOKENIZE_RPM", "60"))):
        return web.json_response({"error": "Too many card attempts; please wait a moment"}, status=429)
    if not _is_same_origin_or_server(request):
        return web.json_response(
            {
                "code": "cross_origin_card_submission_blocked",
                "error": (
                    "Direct third-party card submission is prohibited. "
                    "Redirect customers to RB Interbank hosted checkout so merchants never touch card data."
                ),
            },
            status=403,
        )

    body = await request.json()
    store = request.app[STORE_KEY]
    intent_id = str(body.get("intent_id") or "").strip()
    pay_code_raw = str(body.get("pay_code") or "").strip()

    merchant_id = ""
    merchant_name = ""
    amount_cents = 0
    bound_id = ""

    if intent_id:
        intent = store.get_payment_intent(intent_id)
        if not intent or intent["status"] != "OPEN":
            return web.json_response({"error": "Open payment intent not found"}, status=404)
        merchant_id = intent["merchant_name"]
        merchant_name = intent["merchant_name"]
        amount_cents = int(intent["amount_cents"])
        bound_id = intent_id
    elif pay_code_raw:
        pc = store.get_pay_code(pay_code_raw)
        if not pc or pc["status"] != "OPEN":
            return web.json_response({"error": "Open pay code not found"}, status=404)
        merchant_id = pc["payee_name"]
        merchant_name = pc["payee_name"]
        amount_cents = int(pc["amount_cents"])
        bound_id = pc["code"]
    else:
        return web.json_response(
            {"error": "intent_id or pay_code is required to mint a merchant-locked token"},
            status=400,
        )

    exp_str = str(body.get("expiry") or "").strip()
    exp_m = body.get("expiry_month")
    exp_y = body.get("expiry_year")
    if exp_str and "/" in exp_str:
        parts = exp_str.split("/", 1)
        exp_m, exp_y = parts[0].strip(), parts[1].strip()
    try:
        exp_m_int = int(exp_m)
        exp_y_int = int(exp_y)
    except (TypeError, ValueError):
        return web.json_response({"error": "Valid expiry (MM/YY) is required"}, status=400)

    try:
        res = store.authorize_card_and_tokenize(
            card_number=str(body.get("card_number") or ""),
            expiry_month=exp_m_int,
            expiry_year=exp_y_int,
            cvv=str(body.get("cvv") or ""),
            merchant_id=merchant_id,
            merchant_name=merchant_name,
            amount_cents=amount_cents,
            intent_id=bound_id,
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=403)

    # Dispatch signed Discord DM 2FA webhook to the issuing bank if configured
    if res.get("status") == "challenge_required":
        bank_wh = res.pop("bank_webhook_url", "")
        base = _public_base_url(request)
        if bank_wh:
            asyncio.create_task(
                _fire_signed_webhook(
                    bank_wh,
                    "card.2fa_requested",
                    {
                        "challenge_id": res["challenge_id"],
                        "card_id": res["card_id"],
                        "bank_code": res["bank_code"],
                        "card_last4": res["card_last4"],
                        "cardholder_name": res["cardholder_name"],
                        "owner_discord_id": res["owner_discord_id"],
                        "merchant_name": res["merchant_name"],
                        "amount_cents": res["amount_cents"],
                        "expires_at": res["expires_at"],
                        "decide_url": f"{base}/v1/cards/challenges/{res['challenge_id']}/decide",
                    },
                    request.app[RICS_SECRET_KEY],
                )
            )
            res["bank_dm_dispatched"] = True
        else:
            res["bank_dm_dispatched"] = False
    return web.json_response(res)


async def _get_card_challenge(request: web.Request) -> web.Response:
    chl = request.app[STORE_KEY].get_card_challenge(request.match_info["challenge_id"])
    if not chl:
        return web.json_response({"error": "Challenge not found"}, status=404)
    return web.json_response({"challenge": chl})


async def _decide_card_challenge(request: web.Request) -> web.Response:
    """
    Issuing bank callback endpoint for Discord DM 2FA Accept / Deny buttons.
    Banks authenticate via `X-RB-Bank-Key` (if supplied) or same-origin sandbox button.
    """
    store = request.app[STORE_KEY]
    cid = request.match_info["challenge_id"]
    chl = store.get_card_challenge(cid)
    if not chl:
        return web.json_response({"error": "Challenge not found"}, status=404)

    bank_key = (request.headers.get("X-RB-Bank-Key") or "").strip()
    if bank_key and not store.verify_bank_key(chl["bank_code"], bank_key):
        return web.json_response({"error": "Invalid bank API key"}, status=401)
    if not bank_key and not _is_same_origin_or_server(request):
        return web.json_response({"error": "Bank API key required for external 2FA decisions"}, status=401)

    body = await request.json()
    try:
        res = store.decide_card_challenge(
            cid,
            decision=str(body.get("decision") or ""),
            freeze_card=bool(body.get("freeze_card", False)),
            reason=str(body.get("reason") or ""),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    return web.json_response(res)


async def _verify_card_challenge(request: web.Request) -> web.Response:
    if not _check_rate_limit(request, "card_tokenize", int(os.getenv("RB_TOKENIZE_RPM", "60"))):
        return web.json_response({"error": "Too many card attempts; please wait a moment"}, status=429)
    if not _is_same_origin_or_server(request):
        return web.json_response({"error": "Cross-origin challenge submission blocked"}, status=403)
    body = await request.json()
    try:
        res = request.app[STORE_KEY].verify_card_challenge(
            request.match_info["challenge_id"], str(body.get("otp_code") or "")
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=404)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    return web.json_response(res)


async def _list_card_auths(request: web.Request) -> web.Response:
    return web.json_response(
        {"authorizations": request.app[STORE_KEY].list_card_authorizations(request.match_info["card_id"])}
    )


# ------------------------------------------------------------------
# Hub Core Routes
# ------------------------------------------------------------------


async def _hub_lookup(request: web.Request) -> web.Response:
    body = await request.json()
    query = str(body.get("query") or "")
    bank = body.get("bank")
    payees: list[Payee] = []

    store = request.app[STORE_KEY]
    code = normalize_pay_code(query)
    if code:
        pc = store.get_pay_code(code)
        if pc and pc["status"] == "OPEN":
            return web.json_response(
                {"payees": [], "pay_code": store.public_pay_code_view(pc)}
            )

    handle = store.get_handle(query)
    if handle and handle.get("opted_in", 1):
        if handle["rail"] == "qash":
            payees.append(
                Payee(
                    bank="QASH",
                    account=handle["qash_routing_no"],
                    name=handle["display_name"] or handle["label"] or f"@{handle['display_handle']} (Qash)",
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
                    name=handle["display_name"] or handle["label"] or f"@{handle['display_handle']}",
                    match_reason="alias",
                    verified=True,
                )
            )

    hub_payees = await request.app[HUB_KEY].lookup(query, bank)
    seen = {(p.bank, p.account.upper()) for p in payees}
    for p in hub_payees:
        if (p.bank, p.account.upper()) not in seen:
            payees.append(p)
            seen.add((p.bank, p.account.upper()))
    return web.json_response({"payees": [p.to_dict() for p in payees]})


async def _hub_register(request: web.Request) -> web.Response:
    body = await request.json()
    transfer = await request.app[HUB_KEY].register_transfer(Transfer.from_dict(body))
    return web.json_response({"transfer": transfer.to_dict()})


async def _hub_cash_sent(request: web.Request) -> web.Response:
    body = await request.json()
    transfer = await request.app[HUB_KEY].mark_cash_sent(
        request.match_info["transfer_id"], str(body.get("dc_txn_id") or "")
    )
    return web.json_response({"transfer": transfer.to_dict()})


async def _hub_complete(request: web.Request) -> web.Response:
    transfer = await request.app[HUB_KEY].mark_completed(request.match_info["transfer_id"])
    return web.json_response({"transfer": transfer.to_dict()})


# ------------------------------------------------------------------
# Credit Card Repayments, Custom Card Designs, TOTP 2FA, Mandates,
# Escrow, In-Game "RB" Firm Bridge & Statement Exports
# ------------------------------------------------------------------

MAX_CARD_DESIGN_BYTES = 1_572_864  # 1.5 MB


def _sanitize_card_design_image(raw_bytes: bytes, dest_dir: Path) -> str:
    """Validate magic bytes (PNG/JPEG/WebP), size cap, resize to 856x540 PNG, and save with random filename."""
    if not raw_bytes or len(raw_bytes) > MAX_CARD_DESIGN_BYTES:
        raise ValueError("Card design image must be between 1 byte and 1.5 MB")
    is_png = raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    is_jpg = raw_bytes.startswith(b"\xff\xd8\xff")
    is_webp = raw_bytes.startswith(b"RIFF") and raw_bytes[8:12] == b"WEBP"
    if not (is_png or is_jpg or is_webp):
        raise ValueError("Unsupported image format: only PNG, JPEG, or WebP images are allowed")
    from PIL import Image

    with Image.open(io.BytesIO(raw_bytes)) as im:
        im = im.convert("RGB")
        # Center-crop to ISO ID-1 856:540 aspect ratio and resize cleanly
        target_w, target_h = 856, 540
        src_ratio = im.width / max(1, im.height)
        tgt_ratio = target_w / target_h
        if src_ratio > tgt_ratio:
            new_w = int(round(im.height * tgt_ratio))
            left = (im.width - new_w) // 2
            im = im.crop((left, 0, left + new_w, im.height))
        elif src_ratio < tgt_ratio:
            new_h = int(round(im.width / tgt_ratio))
            top = (im.height - new_h) // 2
            im = im.crop((0, top, im.width, top + new_h))
        im = im.resize((target_w, target_h), Image.Resampling.LANCZOS)
        filename = f"design_{secrets.token_hex(8)}.png"
        im.save(dest_dir / filename, format="PNG", optimize=True)
    return filename


async def _repay_credit_card(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        res = request.app[STORE_KEY].repay_credit_card(
            request.match_info["card_id"],
            amount_cents=int(body.get("amount_cents") or 0),
            source_account=_bound_str(body.get("source_account"), 64),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response(
        {"repayment": res, "card": request.app[STORE_KEY].get_card(request.match_info["card_id"])}
    )


async def _card_statement(request: web.Request) -> web.Response:
    stmt = request.app[STORE_KEY].get_card_statement(request.match_info["card_id"])
    if not stmt:
        return web.json_response({"error": "Card not found"}, status=404)
    return web.json_response({"statement": stmt})


async def _list_card_designs(request: web.Request) -> web.Response:
    bank_code = request.query.get("bank_code") or None
    return web.json_response({"designs": request.app[STORE_KEY].list_card_designs(bank_code=bank_code)})


async def _upload_card_design(request: web.Request) -> web.Response:
    bank_code = request.match_info["bank_code"].strip().upper()
    store = request.app[STORE_KEY]
    bank_key = (request.headers.get("X-RB-Bank-Key") or "").strip()
    if (request.app[REQUIRE_BANK_AUTH_KEY] or bank_key) and not store.verify_bank_key(bank_code, bank_key):
        return web.json_response({"error": "Invalid or missing X-RB-Bank-Key"}, status=401)

    ctype = (request.content_type or "").lower()
    image_bytes = b""
    fields: dict[str, Any] = {}
    if "multipart/form-data" in ctype:
        reader = await request.multipart()
        while True:
            part = await reader.next()
            if part is None:
                break
            if part.name == "image":
                buf = bytearray()
                while True:
                    chunk = await part.read_chunk(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(buf) > MAX_CARD_DESIGN_BYTES:
                        return web.json_response({"error": "Image exceeds 1.5 MB limit"}, status=400)
                image_bytes = bytes(buf)
            else:
                fields[part.name or ""] = (await part.text()).strip()
    else:
        fields = await request.json()
        b64 = str(fields.get("image_base64") or "").strip()
        if b64:
            if "," in b64 and b64.startswith("data:"):
                b64 = b64.split(",", 1)[1]
            try:
                image_bytes = base64.b64decode(b64, validate=True)
            except Exception:
                return web.json_response({"error": "Invalid base64 image data"}, status=400)

    try:
        logo_url = _validate_safe_https_url(str(fields.get("bank_logo_url") or ""), field_name="bank_logo_url")
        filename = _sanitize_card_design_image(image_bytes, store.card_designs_dir) if image_bytes else ""
        design = store.save_card_design(
            bank_code=bank_code,
            design_name=_bound_str(fields.get("design_name") or f"{bank_code} Card", 64),
            image_filename=filename,
            bank_logo_url=logo_url,
            chip_style=str(fields.get("chip_style") or "silver"),
            text_theme=str(fields.get("text_theme") or "light"),
            bg_color=_bound_str(fields.get("bg_color") or "#16325C", 24),
            accent_color=_bound_str(fields.get("accent_color") or "#0E1E38", 24),
            border_color=_bound_str(fields.get("border_color") or "", 24),
            set_as_default=str(fields.get("set_as_default", "true")).lower() not in {"0", "false", "no"},
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"design": design})


async def _serve_card_design_image(request: web.Request) -> web.StreamResponse:
    fn = request.match_info["filename"].strip()
    if "/" in fn or "\\" in fn or ".." in fn or not fn.endswith(".png"):
        return web.json_response({"error": "Invalid design filename"}, status=400)
    target = request.app[STORE_KEY].card_designs_dir / fn
    if not target.is_file():
        return web.json_response({"error": "Card design image not found"}, status=404)
    return web.FileResponse(
        target,
        headers={
            "Content-Type": "image/png",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "public, max-age=86400",
        },
    )


async def _totp_enroll(request: web.Request) -> web.Response:
    body = await request.json()
    owner_id, err = _resolve_self_service_discord_id(request, str(body.get("owner_discord_id") or ""))
    if err:
        return err
    try:
        res = request.app[STORE_KEY].enroll_totp(
            owner_discord_id=_bound_str(owner_id, 32),
            account_label=_bound_str(body.get("account_label") or owner_id, 64),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({**res, "totp": res})


async def _totp_confirm(request: web.Request) -> web.Response:
    body = await request.json()
    owner_id, err = _resolve_self_service_discord_id(request, str(body.get("owner_discord_id") or ""))
    if err:
        return err
    try:
        res = request.app[STORE_KEY].confirm_totp(
            owner_discord_id=_bound_str(owner_id, 32),
            code=str(body.get("code") or ""),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=404)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    return web.json_response({**res, "totp": res})


async def _totp_status(request: web.Request) -> web.Response:
    owner_id, err = _resolve_self_service_discord_id(request, request.query.get("owner_discord_id") or "")
    if err:
        return err
    return web.json_response({"totp": request.app[STORE_KEY].get_totp_status(owner_id or "")})


async def _totp_disable(request: web.Request) -> web.Response:
    owner_id, err = _resolve_self_service_discord_id(request, request.query.get("owner_discord_id") or "")
    if err:
        return err
    removed = request.app[STORE_KEY].disable_totp(owner_id or "")
    return web.json_response({"disabled": removed})


async def _list_mandates(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "mandates": request.app[STORE_KEY].list_mandates(
                payer_discord_id=request.query.get("payer_discord_id") or None,
                payer_account=request.query.get("payer_account") or None,
                status=request.query.get("status") or None,
            )
        }
    )


async def _create_mandate(request: web.Request) -> web.Response:
    body = await request.json()
    dest_raw = _bound_str(body.get("destination"), 80)
    payer_bank = _bound_str(body.get("payer_bank"), 8)
    payer_acct = _bound_str(body.get("payer_account"), 48)
    if not dest_raw or not payer_bank or not payer_acct:
        return web.json_response({"error": "destination, payer_bank, and payer_account are required"}, status=400)
    try:
        safe_wh = _validate_safe_https_url(str(body.get("webhook_url") or ""), field_name="webhook_url")
        store = request.app[STORE_KEY]
        dest_rail, dest_addr = _resolve_destination(store, dest_raw)
        m = store.create_mandate(
            merchant_name=_bound_str(body.get("merchant_name") or "RB Merchant", 80),
            destination_rail=dest_rail,
            destination_address=dest_addr,
            payer_bank=payer_bank,
            payer_account=payer_acct,
            payer_discord_id=_bound_str(body.get("payer_discord_id"), 32),
            max_amount_cents=int(body.get("max_amount_cents") or 0),
            interval=str(body.get("interval") or body.get("period") or "monthly"),
            description=str(body.get("description") or ""),
            webhook_url=safe_wh,
            currency=_bound_str(body.get("currency") or "RMD", 8),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"mandate": m})


async def _get_mandate(request: web.Request) -> web.Response:
    m = request.app[STORE_KEY].get_mandate(request.match_info["mandate_id"])
    if not m:
        return web.json_response({"error": "Mandate not found"}, status=404)
    return web.json_response({"mandate": m})


async def _approve_mandate(request: web.Request) -> web.Response:
    try:
        m = request.app[STORE_KEY].approve_mandate(request.match_info["mandate_id"])
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    if not m:
        return web.json_response({"error": "Mandate not found"}, status=404)
    return web.json_response({"mandate": m})


async def _charge_mandate(request: web.Request) -> web.Response:
    body = await request.json()
    idem = (request.headers.get("Idempotency-Key") or "").strip()
    try:
        charge = request.app[STORE_KEY].charge_mandate(
            request.match_info["mandate_id"],
            amount_cents=int(body.get("amount_cents") or 0),
            memo=str(body.get("memo") or ""),
            idempotency_key=idem,
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=403)
    return web.json_response({"charge": charge})


async def _revoke_mandate(request: web.Request) -> web.Response:
    m = request.app[STORE_KEY].revoke_mandate(request.match_info["mandate_id"])
    if not m:
        return web.json_response({"error": "Mandate not found"}, status=404)
    return web.json_response({"mandate": m})


async def _list_escrows(request: web.Request) -> web.Response:
    return web.json_response(
        {"escrows": request.app[STORE_KEY].list_escrows(status=request.query.get("status") or None)}
    )


async def _create_escrow(request: web.Request) -> web.Response:
    body = await request.json()
    dest_raw = _bound_str(body.get("seller_destination") or body.get("seller") or body.get("destination"), 80)
    if not dest_raw:
        return web.json_response({"error": "seller_destination is required"}, status=400)
    store = request.app[STORE_KEY]
    rail, addr = _resolve_destination(store, dest_raw)
    try:
        esc = store.create_escrow(
            title=_bound_str(body.get("title") or body.get("description") or "Escrow Trade", 80),
            seller_name=_bound_str(body.get("seller_name") or dest_raw, 80),
            seller_rail=rail,
            seller_address=addr,
            amount_cents=int(body.get("amount_cents") or 0),
            buyer_account=_bound_str(body.get("buyer_account") or body.get("buyer"), 64),
            arbitrator=_bound_str(body.get("arbitrator") or body.get("arbiter"), 64),
            memo=str(body.get("memo") or body.get("description") or ""),
            currency=_bound_str(body.get("currency") or "RMD", 8),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"escrow": esc})


async def _get_escrow(request: web.Request) -> web.Response:
    esc = request.app[STORE_KEY].get_escrow(request.match_info["id_or_code"])
    if not esc:
        return web.json_response({"error": "Escrow not found"}, status=404)
    return web.json_response({"escrow": esc})


async def _fund_escrow(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        esc = request.app[STORE_KEY].fund_escrow(
            request.match_info["id_or_code"],
            buyer_account=_bound_str(body.get("buyer_account") or body.get("payer"), 64),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=404)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    return web.json_response({"escrow": esc})


async def _release_escrow(request: web.Request) -> web.Response:
    try:
        esc = request.app[STORE_KEY].release_escrow(request.match_info["id_or_code"])
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=404)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    return web.json_response({"escrow": esc})


async def _dispute_escrow(request: web.Request) -> web.Response:
    body = await request.json()
    try:
        esc = request.app[STORE_KEY].dispute_escrow(
            request.match_info["id_or_code"], reason=str(body.get("reason") or "")
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=404)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    return web.json_response({"escrow": esc})


async def _refund_escrow(request: web.Request) -> web.Response:
    try:
        esc = request.app[STORE_KEY].refund_escrow(request.match_info["id_or_code"])
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=404)
    except PermissionError as exc:
        return web.json_response({"error": str(exc)}, status=409)
    return web.json_response({"escrow": esc})


async def _ingame_deposit(request: web.Request) -> web.Response:
    """
    In-game deposit resolver for the registered DemocracyCraft firm 'RB' (and participating banks).
    When a player sends `/pay RB <amount>` with memo `X-AEGAG` (or `@handle`), this endpoint
    resolves the blind Pay Code (with any split-settlements) or opted-in Universal Handle
    and returns exact firm-to-firm routing instructions (idempotent on `dc_txn_id`).
    """
    body = await request.json()
    dc_txn_id = _bound_str(body.get("dc_txn_id"), 64)
    sender = _bound_str(body.get("sender"), 48)
    received_firm = _bound_str(body.get("received_firm") or "RB", 16).upper()
    memo = str(body.get("memo") or "").strip()
    try:
        amount_cents = int(body.get("amount_cents") or 0)
    except (TypeError, ValueError):
        return web.json_response({"error": "amount_cents must be an integer"}, status=400)
    if not dc_txn_id or not sender or amount_cents <= 0:
        return web.json_response({"error": "dc_txn_id, sender, and positive amount_cents are required"}, status=400)

    store = request.app[STORE_KEY]
    existing = store.get_ingame_deposit(dc_txn_id)
    if existing:
        return web.json_response({"deposit": existing, "idempotent_replay": True})

    # 1. Check if memo contains a blind Pay Code (e.g. "X-AEGAG" or "pay X-AEGAG")
    code = normalize_pay_code(memo)
    if code:
        pc = store.get_pay_code(code)
        if not pc or pc["status"] != "OPEN":
            return web.json_response({"error": f"Open pay code '{code}' not found"}, status=404)
        if amount_cents < int(pc["amount_cents"]):
            return web.json_response(
                {"error": f"Underpayment: pay code {code} requires {pc['amount_cents']} cents, received {amount_cents}"},
                status=422,
            )
        tx_ref = f"rbin_{secrets.token_hex(6)}"
        updated = store.confirm_pay_code(code, payer_label=f"DC:{sender}", tx_ref=tx_ref)
        splits = pc.get("splits") or []
        if splits:
            routed = []
            for i, sp in enumerate(splits):
                sp_rail, sp_addr = _resolve_destination(store, sp["destination"])
                routed.append(
                    {
                        "label": sp.get("label") or sp["destination"],
                        "rail": sp_rail,
                        "destination": sp_addr,
                        "amount_cents": sp["amount_cents"],
                        "tx_ref": f"{tx_ref}_s{i+1}",
                    }
                )
        else:
            routed = [
                {
                    "label": pc["payee_name"],
                    "rail": pc["destination_rail"],
                    "destination": pc["destination_address"],
                    "amount_cents": amount_cents,
                    "tx_ref": tx_ref,
                }
            ]
        dep = store.record_ingame_deposit(
            dc_txn_id=dc_txn_id,
            received_firm=received_firm,
            sender=sender,
            amount_cents=amount_cents,
            memo=memo,
            settled_type="pay_code",
            settled_ref=code,
            routed_transfers=routed,
        )
        if updated and updated.get("webhook_url"):
            asyncio.create_task(
                _fire_signed_webhook(
                    updated["webhook_url"],
                    "pay_code.paid",
                    {
                        "code": code,
                        "amount_cents": amount_cents,
                        "tx_ref": tx_ref,
                        "payment_method": "ingame_rb_firm",
                        "sender": sender,
                        "split_receipts": routed,
                    },
                    request.app[RICS_SECRET_KEY],
                )
            )
        return web.json_response({"deposit": dep, "idempotent_replay": False})

    # 2. Otherwise try resolving memo (or sender's own handle if memo empty) as an opted-in Universal Handle
    lookup_target = memo or sender
    exact, _ = store.find_opted_in_handles(lookup_target)
    if exact:
        dest = exact["qash_routing_no"] if exact["rail"] == "qash" else f"{exact['bank_code']}:{exact['account_id']}"
        routed = [
            {
                "label": exact["display_name"] or exact["display_handle"],
                "rail": exact["rail"],
                "destination": dest,
                "amount_cents": amount_cents,
                "tx_ref": f"rbin_{secrets.token_hex(6)}",
            }
        ]
        dep = store.record_ingame_deposit(
            dc_txn_id=dc_txn_id,
            received_firm=received_firm,
            sender=sender,
            amount_cents=amount_cents,
            memo=memo,
            settled_type="handle",
            settled_ref=exact["handle"],
            routed_transfers=routed,
        )
        return web.json_response({"deposit": dep, "idempotent_replay": False})

    return web.json_response(
        {"error": f"Could not match memo '{memo}' to an open Pay Code or opted-in Universal Handle"},
        status=404,
    )


async def _get_me(request: web.Request) -> web.Response:
    from urllib.parse import quote

    user = _verify_rbsoft_session(request)
    store = request.app[STORE_KEY]
    return_to = (request.query.get("next") or "").strip()
    login_base = os.getenv("RB_DISCORD_LOGIN_URL", "https://api.rbsoft.dev/auth/discord/login").strip()
    login_url = f"{login_base}?next={quote(return_to, safe='')}" if return_to else login_base
    if not user:
        return web.json_response(
            {
                "authenticated": False,
                "user": None,
                "login_url": login_url,
                "checkout_security_mode": "cvv",
                "cards": [],
            }
        )
    uid = str(user.get("id") or "").strip()
    pref = store.get_user_checkout_pref(uid)
    cards = store.list_saved_cards_for_user(uid, active_only=True)
    totp_status = store.get_totp_status(uid)
    return web.json_response(
        {
            "authenticated": True,
            "user": {
                "id": uid,
                "username": str(user.get("username") or uid),
                "avatar": str(user.get("avatar") or ""),
            },
            "login_url": login_url,
            "checkout_security_mode": pref["checkout_security_mode"],
            "totp_enabled": bool(totp_status.get("enabled")),
            "cards": cards,
        }
    )


async def _update_me_preferences(request: web.Request) -> web.Response:
    body = await request.json()
    uid, err = _resolve_self_service_discord_id(request, str(body.get("owner_discord_id") or ""))
    if err:
        return err
    if not uid:
        return web.json_response({"error": "Discord sign-in or owner_discord_id required"}, status=401)
    try:
        pref = request.app[STORE_KEY].set_user_checkout_pref(
            uid,
            str(body.get("checkout_security_mode") or "cvv"),
            apply_to_all_cards=bool(body.get("apply_to_all_cards", False)),
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"preferences": pref})


async def _tokenize_saved_card(request: web.Request) -> web.Response:
    if not _is_same_origin_or_server(request):
        return web.json_response(
            {
                "code": "cross_origin_card_submission_blocked",
                "error": "Saved card checkout is restricted to RB Interbank hosted checkout pages.",
            },
            status=403,
        )
    if not _check_rate_limit(request, "card_tokenize", 30):
        return web.json_response({"code": "rate_limited", "error": "Too many card checkout attempts."}, status=429)

    body = await request.json()
    uid, err = _resolve_self_service_discord_id(request, str(body.get("owner_discord_id") or ""))
    if err:
        return err
    if not uid:
        return web.json_response({"code": "auth_required", "error": "Sign in with Discord to use saved cards."}, status=401)

    card_id = _bound_str(body.get("card_id"), 48)
    if not card_id:
        return web.json_response({"error": "card_id is required"}, status=400)

    store = request.app[STORE_KEY]
    intent_id = _bound_str(body.get("intent_id"), 64)
    pay_code = _bound_str(body.get("pay_code"), 32)
    merchant_id = _bound_str(body.get("merchant_id"), 64)
    merchant_name = _bound_str(body.get("merchant_name"), 80)
    amount_cents = int(body.get("amount_cents") or 0)

    if intent_id:
        intent = store.get_payment_intent(intent_id)
        if not intent:
            return web.json_response({"error": "Payment intent not found"}, status=404)
        if intent["status"] != "OPEN":
            return web.json_response({"error": f"Intent is {intent['status']}"}, status=409)
        merchant_id = intent["merchant_name"]
        merchant_name = intent["merchant_name"]
        amount_cents = int(intent["amount_cents"])
    elif pay_code:
        pc = store.get_pay_code(pay_code, blind=True)
        if not pc:
            return web.json_response({"error": "Pay code not found"}, status=404)
        if pc["status"] != "OPEN":
            return web.json_response({"error": f"Pay code is {pc['status']}"}, status=409)
        merchant_id = pc["payee_name"]
        merchant_name = pc["payee_name"]
        amount_cents = int(pc["amount_cents"])
        intent_id = pc["code"]

    if not merchant_id or not merchant_name or amount_cents <= 0:
        return web.json_response({"error": "Provide intent_id, pay_code, or merchant_id + amount_cents"}, status=400)

    try:
        result = store.authorize_saved_card_and_tokenize(
            owner_discord_id=uid,
            card_id=card_id,
            merchant_id=merchant_id,
            merchant_name=merchant_name,
            amount_cents=amount_cents,
            intent_id=intent_id,
            cvv=_bound_str(body.get("cvv"), 8),
        )
    except PermissionError as exc:
        return web.json_response({"code": "card_declined", "error": str(exc)}, status=403)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)

    if result.get("status") == "challenge_required":
        bank_wh = result.pop("bank_webhook_url", "")
        if bank_wh:
            base = _public_base_url(request)
            asyncio.create_task(
                _deliver_bank_2fa_webhook(
                    bank_wh,
                    {
                        "event": "card.2fa_requested",
                        "challenge_id": result["challenge_id"],
                        "card_id": result["card_id"],
                        "bank_code": result["bank_code"],
                        "card_last4": result["card_last4"],
                        "owner_discord_id": result["owner_discord_id"],
                        "merchant_name": result["merchant_name"],
                        "amount_cents": result["amount_cents"],
                        "currency": "RMD",
                        "expires_at": result["expires_at"],
                        "decide_url": f"{base}/v1/cards/challenges/{result['challenge_id']}/decide",
                    },
                    request.app[RICS_SECRET_KEY],
                )
            )
    return web.json_response(result)


async def _card_payout(request: web.Request) -> web.Response:
    """Withdraw / push funds from a service into an RB Debit Card (or optional Credit Card paydown)."""
    body = await request.json()
    idem = (request.headers.get("Idempotency-Key") or "").strip()
    store = request.app[STORE_KEY]
    try:
        payout, replay = store.payout_to_card(
            card_id=_bound_str(body.get("card_id"), 48),
            card_number=_bound_str(body.get("card_number"), 24),
            amount_cents=int(body.get("amount_cents") or 0),
            source_name=_bound_str(body.get("source_name") or "Service Payout", 80),
            memo=str(body.get("memo") or ""),
            currency=_bound_str(body.get("currency") or "RMD", 8),
            allow_credit_paydown=bool(body.get("allow_credit_paydown", False)),
            idempotency_key=idem,
        )
    except PermissionError as exc:
        return web.json_response({"code": "payout_not_allowed", "error": str(exc)}, status=403)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)

    if not replay:
        bank = store.get_bank(payout["bank_code"])
        if bank and bank.get("webhook_url"):
            asyncio.create_task(
                _fire_signed_webhook(
                    bank["webhook_url"],
                    "card.payout_settled",
                    payout,
                    request.app[RICS_SECRET_KEY],
                )
            )
    return web.json_response({"payout": payout, "idempotent_replay": replay})


async def _list_card_payouts(request: web.Request) -> web.Response:
    card_id = request.query.get("card_id") or None
    return web.json_response({"payouts": request.app[STORE_KEY].list_card_payouts(card_id=card_id)})


async def _create_refund(request: web.Request) -> web.Response:
    """Issue a full or partial merchant refund for a Payment Intent or Pay Code."""
    body = await request.json()
    idem = (request.headers.get("Idempotency-Key") or "").strip()
    amt = body.get("amount_cents")
    try:
        refund, replay = request.app[STORE_KEY].create_refund(
            intent_id=_bound_str(body.get("intent_id"), 64),
            pay_code=_bound_str(body.get("pay_code"), 32),
            amount_cents=int(amt) if amt is not None else None,
            reason=str(body.get("reason") or ""),
            idempotency_key=idem,
        )
    except PermissionError as exc:
        return web.json_response({"code": "refund_not_allowed", "error": str(exc)}, status=403)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    return web.json_response({"refund": refund, "idempotent_replay": replay})


async def _list_refunds(request: web.Request) -> web.Response:
    return web.json_response({"refunds": request.app[STORE_KEY].list_refunds()})


async def _merchant_signup(request: web.Request) -> web.Response:
    body = await request.json()
    store = request.app[STORE_KEY]
    dest_raw = _bound_str(body.get("destination"), 80)
    if not dest_raw:
        return web.json_response({"error": "destination (e.g. DRB:SHOP or @Handle) is required"}, status=400)
    try:
        safe_wh = _validate_safe_https_url(str(body.get("webhook_url") or ""), field_name="webhook_url")
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    rail, addr = _resolve_destination(store, dest_raw)
    user = _verify_rbsoft_session(request)
    owner_id = str(user["id"]) if user else _bound_str(body.get("owner_discord_id"), 32)
    try:
        merchant, api_key = store.register_merchant(
            merchant_name=_bound_str(body.get("merchant_name"), 80),
            destination_rail=rail,
            destination_address=addr,
            webhook_url=safe_wh,
            owner_discord_id=owner_id,
        )
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    base = _public_base_url(request)
    return web.json_response(
        {
            "merchant": merchant,
            "api_key": api_key,
            "embed_snippet": f'<script src="{base}/embed.js" data-intent="pi_YOUR_INTENT_ID" data-label="Pay {merchant["merchant_name"]}"></script>',
            "notice": "Store your merchant API key securely now — it is hashed at rest and shown only once.",
        }
    )


async def _list_merchants(request: web.Request) -> web.Response:
    return web.json_response({"merchants": request.app[STORE_KEY].list_merchants()})


async def _notify_admin_bank_application(bank: dict[str, Any], base_url: str) -> None:
    """Ping the RB Interbank admin via Discord webhook when a new bank applies for manual review."""
    wh_url = os.getenv("RB_ADMIN_DISCORD_WEBHOOK_URL", "").strip()
    if not wh_url:
        return
    ping_uid = os.getenv("RB_ADMIN_DISCORD_USER_ID", "").strip()
    content = f"<@{ping_uid}> New RB Interbank institution application awaiting manual review:" if ping_uid else "New RB Interbank institution application awaiting manual review:"
    payload = {
        "content": content,
        "embeds": [
            {
                "title": f"Bank Application: {bank['bank_name']} ({bank['bank_code']})",
                "color": 0xF26419,
                "fields": [
                    {"name": "In-Game Business Name", "value": bank.get("ingame_business_name") or "N/A", "inline": True},
                    {"name": "Requested BIN", "value": bank.get("bin_prefix") or "Auto", "inline": True},
                    {"name": "Applicant Discord", "value": f"<@{bank['applicant_discord_id']}>" if bank.get("applicant_discord_id") else "Not signed in", "inline": True},
                    {"name": "Review Console", "value": f"{base_url}/app#banks", "inline": False},
                ],
            }
        ],
    }
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as sess:
            await sess.post(wh_url, json=payload)
    except Exception:
        pass


async def _apply_bank(request: web.Request) -> web.Response:
    """Self-serve bank/institution application — requires in-game business name & manual review before activation."""
    if not _check_rate_limit(request, "bank_apply", 10):
        return web.json_response({"error": "Too many applications; please wait"}, status=429)
    body = await request.json()
    ingame_biz = _bound_str(body.get("ingame_business_name"), 80)
    if not ingame_biz:
        return web.json_response(
            {"error": "In-game business name (registered DC firm name) is required"}, status=400
        )
    try:
        safe_wh = _validate_safe_https_url(str(body.get("webhook_url") or ""), field_name="webhook_url")
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    user = _verify_rbsoft_session(request)
    applicant_id = str(user["id"]) if user else _bound_str(body.get("applicant_discord_id"), 32)
    try:
        bank, _ = request.app[STORE_KEY].enroll_bank(
            bank_code=_bound_str(body.get("bank_code"), 8),
            bank_name=_bound_str(body.get("bank_name"), 80),
            ingame_business_name=ingame_biz,
            applicant_discord_id=applicant_id,
            bin_prefix=_bound_str(body.get("bin_prefix"), 4),
            webhook_url=safe_wh,
            allow_self_service_cards=bool(body.get("allow_self_service_cards", True)),
            default_twofa_mode=str(body.get("default_twofa_mode") or "above_threshold"),
            initial_status="PENDING_REVIEW",
        )
    except PermissionError as exc:
        return web.json_response({"code": "bin_held", "error": str(exc)}, status=409)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=400)
    asyncio.create_task(_notify_admin_bank_application(bank, _public_base_url(request)))
    return web.json_response(
        {
            "bank": bank,
            "notice": "Application submitted for manual review. An administrator has been notified and your bank will activate once verified.",
        }
    )


async def _approve_bank(request: web.Request) -> web.Response:
    err = _require_admin(request)
    if err:
        return err
    bank, api_key = request.app[STORE_KEY].approve_bank(request.match_info["bank_code"])
    if not bank:
        return web.json_response({"error": "Bank not found"}, status=404)
    return web.json_response({"bank": bank, "api_key": api_key})


async def _reject_bank(request: web.Request) -> web.Response:
    err = _require_admin(request)
    if err:
        return err
    bank = request.app[STORE_KEY].reject_bank(request.match_info["bank_code"])
    if not bank:
        return web.json_response({"error": "Bank not found"}, status=404)
    return web.json_response({"bank": bank})


async def _sandbox_cards(request: web.Request) -> web.Response:
    cards = request.app[STORE_KEY].ensure_sandbox_test_cards()
    return web.json_response({"cards": cards})


async def _export_statement(request: web.Request) -> web.Response:
    fmt = (request.query.get("format") or "csv").strip().lower()
    category = (request.query.get("category") or "all").strip().lower()
    rows = request.app[STORE_KEY].export_statement_rows(category=category, limit=500)
    if fmt == "json":
        return web.json_response({"category": category, "count": len(rows), "rows": rows})

    buf = io.StringIO()
    fieldnames = ["timestamp", "category", "reference", "counterparty", "amount_rmd", "currency", "status", "memo"]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return web.Response(
        text=buf.getvalue(),
        headers={
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": f'attachment; filename="rb-interbank-statement-{category}.csv"',
        },
    )


def main() -> None:
    host = os.getenv("RB_BIND", "127.0.0.1")
    port = int(os.getenv("RB_PORT", "8787"))
    web.run_app(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
