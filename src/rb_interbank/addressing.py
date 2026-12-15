from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

_SPACE = re.compile(r"[\s_]+")
_BANK_ACCOUNT = re.compile(
    r"^(?:(?P<bank>[A-Za-z]{2,8})[:/])?(?P<account>[A-Za-z0-9-]{1,24})$"
)
_QASH_ROUTING = re.compile(r"^(?P<partner>[A-Z]{7})(?P<account>[0-9]{7})$")


def normalize_bank(code: str) -> str:
    return (code or "").strip().upper()


def normalize_query(raw: str) -> str:
    return _SPACE.sub("", (raw or "").strip())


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


@dataclass(frozen=True, slots=True)
class RecipientClassification:
    """Result of deciphering a user-supplied payment destination."""

    rail: Literal["qash", "rb_interbank"]
    raw: str
    qash_routing_no: str | None = None
    qash_partner_code: str | None = None
    qash_account_number: str | None = None
    bank: str | None = None
    account: str | None = None


def classify_recipient(raw: str) -> RecipientClassification:
    """
    Decipher whether *raw* is a 14-char Qash routing number or an RB Interbank
    address/handle (e.g. 'DRB:MDBZ', 'DRB-MDBZ', or 'EmmDubz').
    """
    text = (raw or "").strip()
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
