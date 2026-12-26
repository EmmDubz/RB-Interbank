from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any


def sign(secret: str, body: bytes, timestamp: str | None = None) -> str:
    ts = timestamp or str(int(time.time()))
    mac = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256)
    return f"t={ts},v1={mac.hexdigest()}"


def verify(secret: str, body: bytes, header: str, max_age_seconds: int = 300) -> bool:
    parts = dict(piece.split("=", 1) for piece in header.split(",") if "=" in piece)
    ts = parts.get("t")
    digest = parts.get("v1")
    if not ts or not digest:
        return False
    try:
        age = abs(time.time() - int(ts))
    except ValueError:
        return False
    if age > max_age_seconds:
        return False
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256)
    return hmac.compare_digest(expected.hexdigest(), digest)


def sign_rics(secret: str, raw_body: bytes, timestamp_ms: int | None = None) -> str:
    """RICS v0.2 §6 signature header: `t=<unix_ms>,s=<hex_hmac_sha256>`."""
    ts = str(timestamp_ms if timestamp_ms is not None else int(time.time() * 1000))
    mac = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + raw_body, hashlib.sha256)
    return f"t={ts},s={mac.hexdigest()}"


def verify_rics(
    secret: str,
    raw_body: bytes,
    header: str,
    max_age_ms: int = 300_000,
) -> bool:
    """Verify RICS v0.2 `X-Signature: t=<unix_ms>,s=<signature>` with ±5 min replay window."""
    if not header or not secret:
        return False
    parts: dict[str, str] = {}
    for piece in header.split(","):
        if "=" in piece:
            k, v = piece.strip().split("=", 1)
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


def dumps(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
