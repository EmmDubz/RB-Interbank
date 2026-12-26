from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Literal

_SPACE = re.compile(r"[\s_]+")
_BANK_ACCOUNT = re.compile(
    r"^(?:(?P<bank>[A-Za-z]{2,8})[:/])?(?P<account>[A-Za-z0-9-]{1,24})$"
)
_COMPAT_SPLIT = re.compile(r"^(?P<bank>[A-Za-z]{2,8})[:/\-](?P<account>.+)$")
_QASH_ROUTING = re.compile(r"^(?P<partner>[A-Z]{7})(?P<account>[0-9]{7})$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

PAY_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_PAY_CODE_RE = re.compile(r"^(?:PAY\s+)?(?P<prefix>[A-Z])-(?P<body>[A-Z0-9]{4,8})$")
_PAY_CODE_COMPACT_RE = re.compile(r"^(?:PAY\s+)?(?P<prefix>[A-Z])(?P<body>[A-Z0-9]{5})$")


def normalize_bank(code: str) -> str:
    return (code or "").strip().upper()


def normalize_query(raw: str) -> str:
    return _SPACE.sub("", (raw or "").strip())


def sanitize_memo(raw: str, max_len: int = 140) -> str:
    """RICS v0.2 §5.1: plain text, control characters stripped, max 140 chars."""
    cleaned = _CONTROL_CHARS.sub("", (raw or "")).strip()
    return cleaned[:max_len]


def parse_address(raw: str) -> tuple[str | None, str]:
    """
    Split 'DRB:MDBZ', 'DRB/MDBZ', 'DRB-MDBZ', or 'MDBZ'.

    The bank is only inferred from a colon/slash, never from a hyphen —
    DRB-MDBZ is a ticker, not bank DRB + account MDBZ, until the caller
    says the selected bank is DRB.
    """
    text = normalize_query(raw)
    if not text:
        return None, ""
    match = _BANK_ACCOUNT.match(text)
    if not match:
        return None, text
    bank = match.group("bank")
    account = match.group("account")
    return (normalize_bank(bank) if bank else None), account.upper()


def parse_compat_address(raw: str) -> tuple[str | None, str]:
    """
    RICS v0.2 §2 Bank + Account parser.

    Splits on the *first* delimiter (':', '/', or '-') only so account IDs
    containing hyphens or other delimiters (e.g. 'DRB-OPS-01') are preserved.
    """
    text = (raw or "").strip()
    if not text or text.startswith("@"):
        return None, text.lstrip("@").strip()
    m = _COMPAT_SPLIT.match(text)
    if not m:
        return None, text
    return normalize_bank(m.group("bank")), m.group("account").strip().upper()


def ticker_candidates(bank: str, account: str, prefix: str | None = None) -> list[str]:
    """
    DRB + MDBZ + prefix 'DRB-' → ['DRB-MDBZ', 'MDBZ']
    DRB + DRB-MDBZ             → ['DRB-MDBZ', 'MDBZ']
    VDRB + JDSV                → ['JDSV']
    """
    bank = normalize_bank(bank)
    account = normalize_query(account).upper()
    if not account:
        return []

    prefix = prefix if prefix is not None else f"{bank}-"
    out: list[str] = []

    def add(value: str) -> None:
        if value and value.upper() not in {item.upper() for item in out}:
            out.append(value)

    add(account)
    if prefix:
        if account.upper().startswith(prefix.upper()):
            add(account[len(prefix) :])
        else:
            add(f"{prefix}{account}")
    return out


def display_account(bank: str, canonical: str, prefix: str | None = None) -> str:
    bank = normalize_bank(bank)
    prefix = prefix if prefix is not None else f"{bank}-"
    if prefix and canonical.upper().startswith(prefix.upper()):
        return canonical[len(prefix) :]
    return canonical


def luhn_check_digit(prefix_digits: str) -> str:
    """Compute the Luhn check digit for a numeric string prefix."""
    total = 0
    for idx, ch in enumerate(reversed(prefix_digits)):
        n = int(ch)
        if idx % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return str((10 - (total % 10)) % 10)


def luhn_checksum_valid(digits: str) -> bool:
    """Return True if *digits* is non-empty numeric and passes the Luhn check."""
    if not digits or not digits.isdigit() or len(digits) < 2:
        return False
    return luhn_check_digit(digits[:-1]) == digits[-1]


def is_qash_routing(raw: str) -> bool:
    """Return True if *raw* matches Qash's 14-char routing format with valid Luhn digit."""
    cleaned = _SPACE.sub("", (raw or "").strip()).upper()
    m = _QASH_ROUTING.match(cleaned)
    if not m:
        return False
    return luhn_checksum_valid(m.group("account"))


def generate_pay_code(prefix: str = "X", length: int = 5) -> str:
    """Generate a human-friendly blind payment code such as 'X-AEGAG'."""
    p = (prefix or "X").strip().upper()[:1]
    if not p.isalpha():
        p = "X"
    body = "".join(secrets.choice(PAY_CODE_ALPHABET) for _ in range(max(4, min(8, length))))
    return f"{p}-{body}"


def normalize_pay_code(raw: str) -> str | None:
    """
    Normalize inputs like 'pay X-AEGAG', 'PAY x-aegag', or 'X-AEGAG' into 'X-AEGAG'.
    Returns None if the input does not match a pay-code pattern.
    """
    text = re.sub(r"\s+", " ", (raw or "").strip()).upper()
    if not text:
        return None
    m = _PAY_CODE_RE.match(text)
    if m:
        return f"{m.group('prefix')}-{m.group('body')}"
    if text.startswith("PAY "):
        m2 = _PAY_CODE_COMPACT_RE.match(text)
        if m2:
            return f"{m2.group('prefix')}-{m2.group('body')}"
    return None


def is_pay_code(raw: str) -> bool:
    return normalize_pay_code(raw) is not None


def generate_rb_card_number(bin_prefix: str) -> str:
    """
    Generate a 12-digit Luhn-valid RB Interbank card number.

    Structure: 4-digit Bank BIN + 7 cryptographic random digits + 1 Luhn check digit.
    """
    prefix = re.sub(r"\D", "", bin_prefix or "")
    if len(prefix) != 4:
        raise ValueError("bin_prefix must be exactly 4 digits")
    body = "".join(str(secrets.randbelow(10)) for _ in range(7))
    check = luhn_check_digit(prefix + body)
    return f"{prefix}{body}{check}"


def normalize_card_number(raw: str) -> str:
    return re.sub(r"[\s\-]+", "", (raw or "").strip())


def format_card_number(pan: str) -> str:
    digits = normalize_card_number(pan)
    if len(digits) == 12:
        return f"{digits[:4]} {digits[4:8]} {digits[8:12]}"
    return digits


def is_valid_rb_card_number(raw: str) -> bool:
    digits = normalize_card_number(raw)
    return len(digits) == 12 and digits.isdigit() and luhn_checksum_valid(digits)


def generate_cvv() -> str:
    return f"{secrets.randbelow(1000):03d}"


@dataclass(frozen=True, slots=True)
class RecipientClassification:
    """Result of deciphering a user-supplied payment destination."""

    rail: Literal["qash", "rb_interbank", "pay_code"]
    raw: str
    qash_routing_no: str | None = None
    qash_partner_code: str | None = None
    qash_account_number: str | None = None
    bank: str | None = None
    account: str | None = None
    pay_code: str | None = None


def classify_recipient(raw: str) -> RecipientClassification:
    """
    Decipher whether *raw* is a blind Pay Code ('pay X-AEGAG' / 'X-AEGAG'),
    a 14-char Qash routing number, or an RB Interbank address/handle
    (e.g. 'DRB:MDBZ', 'DRB-MDBZ', or 'EmmDubz').
    """
    text = (raw or "").strip()
    code = normalize_pay_code(text)
    if code:
        return RecipientClassification(
            rail="pay_code",
            raw=text,
            pay_code=code,
        )
    compact = _SPACE.sub("", text).upper()
    m = _QASH_ROUTING.match(compact)
    if m and luhn_checksum_valid(m.group("account")):
        return RecipientClassification(
            rail="qash",
            raw=text,
            qash_routing_no=compact,
            qash_partner_code=m.group("partner"),
            qash_account_number=m.group("account"),
        )
    bank, account = parse_address(text)
    return RecipientClassification(
        rail="rb_interbank",
        raw=text,
        bank=bank,
        account=account or text,
    )
