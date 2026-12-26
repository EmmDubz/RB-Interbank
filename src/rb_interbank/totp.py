"""RFC 6238 TOTP (Authenticator App 2FA) for RB Interbank cards.

Compatible with Google Authenticator, NordPass, Authy, 1Password, and Bitwarden.
Includes anti-replay `last_used_step` enforcement and constant-time comparison.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
import struct
import time
from urllib.parse import quote


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a 160-bit CSPRNG Base32 secret (unpadded)."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _decode_base32(secret: str) -> bytes:
    cleaned = "".join((secret or "").strip().upper().split())
    pad = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad), casefold=True)


def totp_code(
    secret: str,
    *,
    for_time: int | None = None,
    step_seconds: int = 30,
    digits: int = 6,
) -> str:
    """Compute the RFC 6238 TOTP code for *for_time* (default: now)."""
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step_seconds
    return _hotp(secret, counter, digits=digits)


def _hotp(secret: str, counter: int, *, digits: int = 6) -> str:
    key = _decode_base32(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return f"{code_int:0{digits}d}"


def verify_totp(
    secret: str,
    code: str,
    *,
    last_used_step: int = -1,
    window: int = 1,
    step_seconds: int = 30,
    digits: int = 6,
    now: int | None = None,
) -> int | None:
    """
    Verify a 6-digit TOTP code with ±window clock-skew tolerance and strict anti-replay.
    Returns the matched time-step integer on success, or None on failure/replay.
    """
    cleaned = "".join(ch for ch in (code or "").strip() if ch.isdigit())
    if len(cleaned) != digits:
        return None
    ts = int(time.time()) if now is None else int(now)
    current_step = ts // step_seconds
    for offset in range(-window, window + 1):
        step = current_step + offset
        if step < 0 or step <= last_used_step:
            continue
        expected = _hotp(secret, step, digits=digits)
        if hmac.compare_digest(expected, cleaned):
            return step
    return None


def build_otpauth_uri(
    secret: str,
    account_label: str,
    *,
    issuer: str = "RB Interbank",
    digits: int = 6,
    period: int = 30,
) -> str:
    label = quote(f"{issuer}:{account_label.strip() or 'Cardholder'}")
    iss = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&algorithm=SHA1&digits={digits}&period={period}"


def render_qr_svg(data: str) -> str | None:
    """Render an inline SVG QR code if `segno` is installed; otherwise return None."""
    try:
        import segno  # type: ignore

        qr = segno.make(data, error="m")
        buf = io.BytesIO()
        qr.save(buf, kind="svg", xmldecl=False, scale=4, border=2, dark="#231B16", light="#FFFDF9")
        return buf.getvalue().decode("utf-8")
    except Exception:
        return None
