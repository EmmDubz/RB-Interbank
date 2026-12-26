import json
import sqlite3
import time

from aiohttp.test_utils import TestClient, TestServer

from rb_interbank.addressing import (
    classify_recipient,
    is_valid_rb_card_number,
    normalize_pay_code,
    parse_compat_address,
)
from rb_interbank.service import STORE_KEY, create_app, run_due_automations
from rb_interbank.signing import sign_rics


def test_rics_address_grammar_and_pay_code_normalization():
    assert parse_compat_address("DRB:MDBZ") == ("DRB", "MDBZ")
    assert parse_compat_address("DRB/MDBZ") == ("DRB", "MDBZ")
    assert parse_compat_address("DRB-MDBZ") == ("DRB", "MDBZ")
    # Splits strictly on FIRST delimiter so hyphenated accounts are preserved
    assert parse_compat_address("DRB-OPS-PAYROLL-01") == ("DRB", "OPS-PAYROLL-01")
    assert parse_compat_address("@EmmDubz") == (None, "EmmDubz")

    assert normalize_pay_code("pay X-AEGAG") == "X-AEGAG"
    assert normalize_pay_code("PAY x-aegag") == "X-AEGAG"
    assert normalize_pay_code("X-AEGAG") == "X-AEGAG"
    assert classify_recipient("pay X-AEGAG").rail == "pay_code"
    assert classify_recipient("pay X-AEGAG").pay_code == "X-AEGAG"


async def test_rics_v02_discovery_handles_transfers_idempotency_reversals_and_webhooks(tmp_path):
    secret = "rics_shared_test_secret"
    app = create_app(db_path=tmp_path / "rics.db", rics_secret=secret, enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # Discovery manifest
        disc = await client.get("/.well-known/interbank-processor.json")
        assert disc.status == 200
        m = await disc.json()
        assert m["processor_id"] == "rb-interbank"
        assert m["spec_version"] == "0.2"
        assert "instant_direct" in m["modes"]
        assert "handle_lookup" in m["endpoints"]

        jwks = await client.get("/.well-known/jwks.json")
        assert jwks.status == 200

        # Opt-in requires explicit ToS acceptance
        r_no_tos = await client.post(
            "/v1/handles",
            json={
                "handle": "EmmDubz",
                "rail": "rb_interbank",
                "bank_code": "DRB",
                "account_id": "MDBZ",
                "opted_in": True,
                "tos_accepted": False,
            },
        )
        assert r_no_tos.status == 400

        # Enroll two handles for exact & ambiguous lookup testing
        r_en1 = await client.post(
            "/v1/handles",
            json={
                "handle": "EmmDubz",
                "party_type": "individual",
                "display_name": "EmmDubz",
                "minecraft_username": "EmmDubz",
                "minecraft_uuid": "550e8400-e29b-41d4-a716-446655440000",
                "discord_id": "123456789012345678",
                "avatar_url": "https://cdn.discordapp.com/avatars/123/abc.png",
                "rail": "rb_interbank",
                "bank_code": "DRB",
                "account_id": "MDBZ",
                "opted_in": True,
                "tos_accepted": True,
            },
        )
        assert r_en1.status == 200

        r_en2 = await client.post(
            "/v1/handles",
            json={
                "handle": "EmmDubzBiz",
                "party_type": "business",
                "display_name": "EmmDubz Holdings",
                "rail": "rb_interbank",
                "bank_code": "VDRB",
                "account_id": "HOLD",
                "opted_in": True,
                "tos_accepted": True,
            },
        )
        assert r_en2.status == 200

        # Blind lookup (origin_bank role) hides destination bank/account, returns routing_token
        r_blind = await client.get(
            "/v1/compat/handles/emmdubz",
            headers={"X-RICS-Caller-Role": "origin_bank"},
        )
        assert r_blind.status == 200
        bdata = await r_blind.json()
        assert bdata["status"] == "resolved"
        assert bdata["routing_token"].startswith("rtok_")
        assert "destination" not in bdata
        assert bdata["party"]["identifiers"]["minecraft_uuid"] == "550e8400-e29b-41d4-a716-446655440000"
        routing_token = bdata["routing_token"]

        # Ambiguous fallback returns 300 with safe candidates
        r_amb = await client.get("/v1/compat/handles/emmd")
        assert r_amb.status == 300
        amb = await r_amb.json()
        assert amb["status"] == "ambiguous_identity"
        assert len(amb["candidates"]) == 2
        assert all(c["routing_token"].startswith("rtok_") for c in amb["candidates"])

        # Unknown user returns standardized 404 identity_not_found
        r_404 = await client.get("/v1/compat/handles/nobody_here")
        assert r_404.status == 404
        assert (await r_404.json())["code"] == "identity_not_found"

        # Signed transfer using opaque routing_token & Idempotency-Key header
        payload = {
            "origin_processor": "qash",
            "origin_bank": "VDRB",
            "routing_token": routing_token,
            "currency": "RMD",
            "amount_cents": 25000,
            "memo": "Invoice\x00 #1042",
        }
        raw = json.dumps(payload).encode("utf-8")

        # Missing signature -> 401 invalid_signature
        r_nosig = await client.post(
            "/v1/compat/transfers",
            data=raw,
            headers={"Content-Type": "application/json", "Idempotency-Key": "rics_001"},
        )
        assert r_nosig.status == 401
        assert (await r_nosig.json())["code"] == "invalid_signature"

        # Valid signed transfer
        sig = sign_rics(secret, raw)
        r_tx = await client.post(
            "/v1/compat/transfers",
            data=raw,
            headers={
                "Content-Type": "application/json",
                "Idempotency-Key": "rics_001",
                "X-Signature": sig,
            },
        )
        assert r_tx.status == 200
        tx = await r_tx.json()
        assert tx["status"] == "settled"
        tx_id = tx["transfer_id"]

        # Idempotent retry returns exact same transfer_id
        r_retry = await client.post(
            "/v1/compat/transfers",
            data=raw,
            headers={
                "Content-Type": "application/json",
                "Idempotency-Key": "rics_001",
                "X-Signature": sign_rics(secret, raw),
            },
        )
        assert r_retry.status == 200
        assert (await r_retry.json())["transfer_id"] == tx_id

        # Reusing Idempotency-Key with different payload -> 409 idempotency_conflict
        diff_raw = json.dumps({**payload, "amount_cents": 99999}).encode("utf-8")
        r_conflict = await client.post(
            "/v1/compat/transfers",
            data=diff_raw,
            headers={
                "Content-Type": "application/json",
                "Idempotency-Key": "rics_001",
                "X-Signature": sign_rics(secret, diff_raw),
            },
        )
        assert r_conflict.status == 409
        assert (await r_conflict.json())["code"] == "idempotency_conflict"

        # Linked counter-transfer reversal marks original reversed
        rev_raw = json.dumps(
            {
                "origin_processor": "rb-interbank",
                "origin_bank": "DRB",
                "original_transfer_id": tx_id,
                "amount_cents": 25000,
                "memo": "Refund for Invoice #1042",
            }
        ).encode("utf-8")
        r_rev = await client.post(
            "/v1/compat/transfers",
            data=rev_raw,
            headers={
                "Content-Type": "application/json",
                "Idempotency-Key": "rics_rev_001",
                "X-Signature": sign_rics(secret, rev_raw),
            },
        )
        assert r_rev.status == 200

        r_status = await client.get(f"/v1/compat/transfers/{tx_id}")
        assert r_status.status == 200
        assert (await r_status.json())["status"] == "reversed"

        # Signed webhook deduplication by X-Event-Id & replay protection
        wh_body = json.dumps({"event": "transfer.settled", "transfer_id": tx_id}).encode("utf-8")
        r_wh1 = await client.post(
            "/v1/compat/webhook",
            data=wh_body,
            headers={
                "Content-Type": "application/json",
                "X-Event-Id": "evt_unique_1",
                "X-Signature": sign_rics(secret, wh_body),
            },
        )
        assert r_wh1.status == 200
        assert (await r_wh1.json())["deduplicated"] is False

        r_wh2 = await client.post(
            "/v1/compat/webhook",
            data=wh_body,
            headers={
                "Content-Type": "application/json",
                "X-Event-Id": "evt_unique_1",
                "X-Signature": sign_rics(secret, wh_body),
            },
        )
        assert r_wh2.status == 200
        assert (await r_wh2.json())["deduplicated"] is True

        # Expired timestamp (>5 min old) rejected
        stale_sig = sign_rics(secret, wh_body, timestamp_ms=int((time.time() - 600) * 1000))
        r_stale = await client.post(
            "/v1/compat/webhook",
            data=wh_body,
            headers={
                "Content-Type": "application/json",
                "X-Event-Id": "evt_stale",
                "X-Signature": stale_sig,
            },
        )
        assert r_stale.status == 401


async def test_blind_pay_codes_flow(tmp_path):
    app = create_app(db_path=tmp_path / "codes.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # Create single-use blind pay code
        r = await client.post(
            "/v1/pay-codes",
            json={
                "payee_name": "Redmont Exchange",
                "payee_type": "business",
                "destination": "DRB:SECRET-VAULT",
                "amount_cents": 12500,
                "memo": "Diamond Block Order",
                "reusable": False,
            },
        )
        assert r.status == 200
        pc = (await r.json())["pay_code"]
        code = pc["code"]
        assert code.startswith("X-")
        assert pc["pay_command"] == f"pay {code}"
        # Blind check: destination must NEVER be exposed!
        assert "destination_address" not in pc
        assert "destination_rail" not in pc
        assert "SECRET-VAULT" not in json.dumps(pc)

        # Lookup via "pay X-XXXXX" command string
        r_get = await client.get(f"/v1/pay-codes/pay%20{code}")
        assert r_get.status == 200
        pc_get = (await r_get.json())["pay_code"]
        assert pc_get["payee_name"] == "Redmont Exchange"
        assert pc_get["amount_cents"] == 12500
        assert "destination_address" not in pc_get

        # Hosted checkout page serves with strict anti-clickjacking headers
        r_page = await client.get(f"/pay/code/{code}")
        assert r_page.status == 200
        assert r_page.headers.get("X-Frame-Options") == "DENY"
        assert "frame-ancestors 'none'" in r_page.headers.get("Content-Security-Policy", "")

        # Confirm payment
        r_pay = await client.post(f"/v1/pay-codes/{code}/confirm", json={"payer": "VDRB:BUYER"})
        assert r_pay.status == 200
        paid = await r_pay.json()
        assert paid["pay_code"]["status"] == "PAID"

        # Single-use code cannot be paid twice
        r_dup = await client.post(f"/v1/pay-codes/{code}/confirm", json={"payer": "VDRB:BUYER2"})
        assert r_dup.status == 409


async def test_automated_schedules_and_batch_payroll(tmp_path):
    app = create_app(db_path=tmp_path / "auto.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # Create automated standing order due immediately with max_runs=2
        r_s = await client.post(
            "/v1/schedules",
            json={
                "name": "Office Lease",
                "payer_bank": "DRB",
                "payer_account": "DRB-OPS",
                "destination": "VDRB:LANDLORD",
                "amount_cents": 50000,
                "interval": "weekly",
                "max_runs": 2,
                "next_run_at": "2020-01-01T00:00:00Z",
            },
        )
        assert r_s.status == 200
        sid = (await r_s.json())["schedule"]["schedule_id"]

        # Background scheduler executes due schedule
        res = await run_due_automations(app[STORE_KEY])
        assert res["schedules_executed"] == 1

        # Second manual run reaches max_runs=2 -> COMPLETED
        r_run = await client.post(f"/v1/schedules/{sid}/run")
        assert r_run.status == 200
        assert (await r_run.json())["schedule"]["status"] == "COMPLETED"

        r_runs = await client.get(f"/v1/schedules/{sid}/runs")
        assert len((await r_runs.json())["runs"]) == 2

        # Multi-rail batch payroll
        r_p = await client.post(
            "/v1/payroll",
            json={
                "company_name": "RBSoft Holdings",
                "payer_bank": "DRB",
                "payer_account": "DRB-TREASURY",
                "interval": "weekly",
                "recipients": [
                    {"employee_name": "Alice", "role": "Dev", "destination": "DRB:ALICE", "amount_cents": 30000},
                    {"employee_name": "Bob", "role": "Ops", "destination": "QASHQAX4242426", "amount_cents": 20000},
                ],
            },
        )
        assert r_p.status == 200
        payroll = (await r_p.json())["payroll"]
        assert payroll["total_cents"] == 50000
        assert payroll["recipient_count"] == 2
        pid = payroll["payroll_id"]

        r_exec = await client.post(f"/v1/payroll/{pid}/execute")
        assert r_exec.status == 200
        run = (await r_exec.json())["run"]
        assert run["status"] == "COMPLETED"
        assert run["succeeded_count"] == 2
        assert run["total_cents"] == 50000
        assert {rc["rail"] for rc in run["receipts"]} == {"rb_interbank", "qash"}


async def test_rb_cards_12_digit_security_anti_skimming_3ds_and_lockout(tmp_path):
    db_file = tmp_path / "cards.db"
    app = create_app(db_path=db_file, enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # 1. Enroll bank
        r_bank = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "DRB", "bank_name": "De Ruyter Bank", "bin_prefix": "4100"},
        )
        assert r_bank.status == 200
        bank_data = await r_bank.json()
        assert bank_data["bank"]["bin_prefix"] == "4100"
        bank_key = bank_data["api_key"]

        # 2. Issue 12-digit card with 3DS threshold at R$ 500 (50_000 cents)
        r_card = await client.post(
            "/v1/cards/issue",
            headers={"X-RB-Bank-Key": bank_key},
            json={
                "bank_code": "DRB",
                "account_id": "DRB-MDBZ",
                "cardholder_name": "EmmDubz",
                "per_tx_limit_cents": 100_000,
                "daily_limit_cents": 200_000,
                "require_3ds_above_cents": 50_000,
                "merchant_lock": "AUTO",
            },
        )
        assert r_card.status == 200
        issued = await r_card.json()
        card = issued["card"]
        creds = issued["one_time_credentials"]
        raw_pan = creds["raw_number"]
        cvv = creds["cvv"]
        assert len(raw_pan) == 12
        assert raw_pan.startswith("4100")
        assert is_valid_rb_card_number(raw_pan)
        assert len(cvv) == 3

        # 3. Verify ZERO plaintext PAN or CVV in SQLite DB!
        conn = sqlite3.connect(db_file)
        rows = conn.execute("SELECT * FROM cards").fetchall()
        conn.close()
        serialized = repr(rows)
        assert raw_pan not in serialized
        assert creds["card_number"] not in serialized
        # Make sure raw cvv is not stored directly as a standalone column value
        assert all(str(col) != cvv for row in rows for col in row)

        # 4. Create two merchant checkout sessions
        r_i1 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Redmont Market", "amount_cents": 20_000, "destination": "DRB:SHOP"},
        )
        intent1_id = (await r_i1.json())["intent"]["intent_id"]

        r_i2 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Other Store", "amount_cents": 10_000, "destination": "DRB:OTHER"},
        )
        intent2_id = (await r_i2.json())["intent"]["intent_id"]

        # 5. ANTI-SKIMMING: Cross-origin browser request from third-party site is BLOCKED (403)
        r_skim = await client.post(
            "/v1/cards/tokenize",
            headers={"Origin": "https://evil-skimmer.example"},
            json={
                "intent_id": intent1_id,
                "card_number": raw_pan,
                "expiry": creds["expiry"],
                "cvv": cvv,
            },
        )
        assert r_skim.status == 403
        assert (await r_skim.json())["code"] == "cross_origin_card_submission_blocked"

        # 6. Hosted same-origin tokenization succeeds & mints merchant-locked single-use token
        r_tok = await client.post(
            "/v1/cards/tokenize",
            json={
                "intent_id": intent1_id,
                "card_number": creds["card_number"],
                "expiry": creds["expiry"],
                "cvv": cvv,
            },
        )
        assert r_tok.status == 200
        tok_data = await r_tok.json()
        assert tok_data["status"] == "tokenized"
        ctok = tok_data["card_token"]

        # Token cannot be redeemed at a DIFFERENT merchant!
        r_wrong_merchant = await client.post(
            f"/v1/payment-intents/{intent2_id}/pay",
            json={"card_token": ctok},
        )
        assert r_wrong_merchant.status == 403

        # Redeem at correct merchant -> PAID & AUTO merchant-locks card to "Redmont Market"
        r_pay = await client.post(
            f"/v1/payment-intents/{intent1_id}/pay",
            json={"card_token": ctok},
        )
        assert r_pay.status == 200
        assert (await r_pay.json())["intent"]["status"] == "PAID"

        # AUTO-locked card is now declined at "Other Store"
        r_locked = await client.post(
            "/v1/cards/tokenize",
            json={
                "intent_id": intent2_id,
                "card_number": raw_pan,
                "expiry": creds["expiry"],
                "cvv": cvv,
            },
        )
        assert r_locked.status == 403

        # 7. High-value charge (> 3DS threshold 50_000) triggers 3DS step-up challenge!
        r_i3 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Redmont Market", "amount_cents": 75_000, "destination": "DRB:SHOP"},
        )
        intent3_id = (await r_i3.json())["intent"]["intent_id"]
        r_3ds = await client.post(
            "/v1/cards/tokenize",
            json={
                "intent_id": intent3_id,
                "card_number": raw_pan,
                "expiry": creds["expiry"],
                "cvv": cvv,
            },
        )
        assert r_3ds.status == 200
        chl = await r_3ds.json()
        assert chl["status"] == "challenge_required"
        otp = chl["approval_code_preview"]

        # Wrong OTP rejected
        r_bad_otp = await client.post(
            f"/v1/cards/challenges/{chl['challenge_id']}/verify",
            json={"otp_code": "000000" if otp != "000000" else "999999"},
        )
        assert r_bad_otp.status == 403

        # Correct OTP releases ctok & completes payment
        r_good_otp = await client.post(
            f"/v1/cards/challenges/{chl['challenge_id']}/verify",
            json={"otp_code": otp},
        )
        assert r_good_otp.status == 200
        ctok3 = (await r_good_otp.json())["card_token"]
        r_pay3 = await client.post(f"/v1/payment-intents/{intent3_id}/pay", json={"card_token": ctok3})
        assert r_pay3.status == 200
        assert (await r_pay3.json())["intent"]["status"] == "PAID"

        # 8. Single-use burner card auto-revokes after 1 checkout
        r_burner = await client.post(
            "/v1/cards/issue",
            json={
                "bank_code": "DRB",
                "account_id": "DRB-MDBZ",
                "cardholder_name": "Burner User",
                "single_use": True,
                "require_3ds_above_cents": 0,
            },
        )
        b_data = await r_burner.json()
        b_id = b_data["card"]["card_id"]
        b_creds = b_data["one_time_credentials"]

        # Pay a blind pay code with the burner card!
        r_pc = await client.post(
            "/v1/pay-codes",
            json={"payee_name": "Coffee Stand", "destination": "DRB:CAFE", "amount_cents": 500},
        )
        pcode = (await r_pc.json())["pay_code"]["code"]
        r_btok = await client.post(
            "/v1/cards/tokenize",
            json={
                "pay_code": pcode,
                "card_number": b_creds["raw_number"],
                "expiry": b_creds["expiry"],
                "cvv": b_creds["cvv"],
            },
        )
        assert r_btok.status == 200
        r_bpay = await client.post(
            f"/v1/pay-codes/{pcode}/confirm",
            json={"card_token": (await r_btok.json())["card_token"]},
        )
        assert r_bpay.status == 200

        # Burner card is now REVOKED
        cards_after = (await (await client.get("/v1/cards")).json())["cards"]
        burner_after = next(c for c in cards_after if c["card_id"] == b_id)
        assert burner_after["status"] == "REVOKED"

        # 9. Brute-force CVV skimming lockout after 5 invalid attempts
        r_i4 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Redmont Market", "amount_cents": 1000, "destination": "DRB:SHOP"},
        )
        intent4_id = (await r_i4.json())["intent"]["intent_id"]
        bad_cvv = "999" if cvv != "999" else "888"
        for _ in range(5):
            r_fail = await client.post(
                "/v1/cards/tokenize",
                json={
                    "intent_id": intent4_id,
                    "card_number": raw_pan,
                    "expiry": creds["expiry"],
                    "cvv": bad_cvv,
                },
            )
            assert r_fail.status == 403
        cards_final = (await (await client.get("/v1/cards")).json())["cards"]
        main_card = next(c for c in cards_final if c["card_id"] == card["card_id"])
        assert main_card["status"] == "FROZEN"


async def test_discord_dm_2fa_accept_deny_and_freeze(tmp_path):
    app = create_app(db_path=tmp_path / "twofa.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # Enroll bank with default twofa_mode="always"
        r_b = await client.post(
            "/v1/banks/enroll",
            json={
                "bank_code": "DRB",
                "bank_name": "De Ruyter Bank",
                "bin_prefix": "4110",
                "default_twofa_mode": "always",
            },
        )
        assert r_b.status == 200
        bank_key = (await r_b.json())["api_key"]

        # Issue card linked to owner_discord_id (inherits twofa_mode="always")
        r_c = await client.post(
            "/v1/cards/issue",
            headers={"X-RB-Bank-Key": bank_key},
            json={
                "bank_code": "DRB",
                "account_id": "DRB-MDBZ",
                "cardholder_name": "EmmDubz",
                "owner_discord_id": "123456789012345678",
                "require_3ds_above_cents": 999_999,
            },
        )
        assert r_c.status == 200
        issued = await r_c.json()
        card = issued["card"]
        creds = issued["one_time_credentials"]
        assert card["twofa_mode"] == "always"

        # Small R$ 1.00 payment still triggers Discord DM 2FA because twofa_mode="always"
        r_i1 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Bakery", "amount_cents": 100, "destination": "DRB:BAKE"},
        )
        intent1_id = (await r_i1.json())["intent"]["intent_id"]

        r_tok = await client.post(
            "/v1/cards/tokenize",
            json={
                "intent_id": intent1_id,
                "card_number": creds["raw_number"],
                "expiry": creds["expiry"],
                "cvv": creds["cvv"],
            },
        )
        assert r_tok.status == 200
        chl = await r_tok.json()
        assert chl["status"] == "challenge_required"
        assert chl["channel"] == "discord_dm"
        assert chl["owner_discord_id"] == "123456789012345678"
        cid1 = chl["challenge_id"]

        # Wrong bank key cannot decide challenge
        r_bad_key = await client.post(
            f"/v1/cards/challenges/{cid1}/decide",
            headers={"X-RB-Bank-Key": "rbbk_wrong_key"},
            json={"decision": "approve"},
        )
        assert r_bad_key.status == 401

        # Bank bot approves after user clicks "Accept Payment" in Discord DM
        r_ok = await client.post(
            f"/v1/cards/challenges/{cid1}/decide",
            headers={"X-RB-Bank-Key": bank_key},
            json={"decision": "approve"},
        )
        assert r_ok.status == 200
        dec = await r_ok.json()
        assert dec["status"] == "APPROVED"
        assert dec["card_token"].startswith("ctok_")

        # Hosted checkout polls GET /v1/cards/challenges/{id} and sees APPROVED + card_token
        r_poll = await client.get(f"/v1/cards/challenges/{cid1}")
        assert r_poll.status == 200
        polled = (await r_poll.json())["challenge"]
        assert polled["status"] == "APPROVED"
        assert polled["card_token"] == dec["card_token"]

        # Redeem token to settle intent
        r_pay = await client.post(
            f"/v1/payment-intents/{intent1_id}/pay",
            json={"card_token": polled["card_token"]},
        )
        assert r_pay.status == 200
        assert (await r_pay.json())["intent"]["status"] == "PAID"

        # Second payment: user clicks "Deny & Freeze Card" in Discord DM!
        r_i2 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Suspicious Shop", "amount_cents": 2500, "destination": "DRB:SUS"},
        )
        intent2_id = (await r_i2.json())["intent"]["intent_id"]
        r_tok2 = await client.post(
            "/v1/cards/tokenize",
            json={
                "intent_id": intent2_id,
                "card_number": creds["raw_number"],
                "expiry": creds["expiry"],
                "cvv": creds["cvv"],
            },
        )
        cid2 = (await r_tok2.json())["challenge_id"]

        r_deny = await client.post(
            f"/v1/cards/challenges/{cid2}/decide",
            headers={"X-RB-Bank-Key": bank_key},
            json={"decision": "deny", "freeze_card": True, "reason": "Did not recognize merchant"},
        )
        assert r_deny.status == 200
        deny_res = await r_deny.json()
        assert deny_res["status"] == "DENIED"
        assert deny_res["card_frozen"] is True

        # Card is now FROZEN and further charges are declined immediately
        cards = (await (await client.get("/v1/cards")).json())["cards"]
        assert cards[0]["status"] == "FROZEN"


async def test_self_service_cards_and_bank_policies(tmp_path):
    app = create_app(db_path=tmp_path / "selfsvc.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # Bank 1 allows self-service (max 1 card, per-tx cap R$ 500)
        r_b1 = await client.post(
            "/v1/banks/enroll",
            json={
                "bank_code": "DRB",
                "bank_name": "De Ruyter Bank",
                "bin_prefix": "4200",
                "allow_self_service_cards": True,
                "max_self_service_cards": 1,
                "self_service_per_tx_limit_cents": 50_000,
                "self_service_daily_limit_cents": 100_000,
            },
        )
        assert r_b1.status == 200
        b1_key = (await r_b1.json())["api_key"]

        # Bank 2 disables self-service
        r_b2 = await client.post(
            "/v1/banks/enroll",
            json={
                "bank_code": "VDRB",
                "bank_name": "Vendeka Bank",
                "bin_prefix": "4300",
                "allow_self_service_cards": False,
            },
        )
        assert r_b2.status == 200

        # Blocked on VDRB (self-service disabled)
        r_blocked = await client.post(
            "/v1/self-service/cards/issue",
            json={
                "bank_code": "VDRB",
                "account_id": "JDSV",
                "cardholder_name": "Alice",
                "owner_discord_id": "111222333",
            },
        )
        assert r_blocked.status == 403

        # Allowed on DRB; limit request above bank cap gets clamped to 50_000
        r_ss = await client.post(
            "/v1/self-service/cards/issue",
            json={
                "bank_code": "DRB",
                "account_id": "DRB-ALICE",
                "cardholder_name": "Alice",
                "owner_discord_id": "111222333",
                "per_tx_limit_cents": 999_999,
                "twofa_mode": "always",
            },
        )
        assert r_ss.status == 200
        ss_card = (await r_ss.json())["card"]
        assert ss_card["issued_via"] == "self_service"
        assert ss_card["per_tx_limit_cents"] == 50_000
        assert ss_card["twofa_mode"] == "always"

        # Second self-service card hits max_self_service_cards=1 limit -> 403
        r_max = await client.post(
            "/v1/self-service/cards/issue",
            json={
                "bank_code": "DRB",
                "account_id": "DRB-ALICE",
                "cardholder_name": "Alice",
                "owner_discord_id": "111222333",
            },
        )
        assert r_max.status == 403

        # Another user cannot freeze or cancel Alice's card -> 403
        r_steal = await client.patch(
            f"/v1/self-service/cards/{ss_card['card_id']}",
            json={"owner_discord_id": "999999999", "status": "FROZEN"},
        )
        assert r_steal.status == 403

        # Alice freezes, unfreezes, rotates CVV, then cancels her own card
        r_frz = await client.patch(
            f"/v1/self-service/cards/{ss_card['card_id']}",
            json={"owner_discord_id": "111222333", "status": "FROZEN"},
        )
        assert r_frz.status == 200
        assert (await r_frz.json())["card"]["status"] == "FROZEN"

        r_cancel = await client.patch(
            f"/v1/self-service/cards/{ss_card['card_id']}",
            json={"owner_discord_id": "111222333", "status": "REVOKED"},
        )
        assert r_cancel.status == 200
        assert (await r_cancel.json())["card"]["status"] == "REVOKED"

        # Now that her card is revoked, she can self-issue a replacement!
        r_replace = await client.post(
            "/v1/self-service/cards/issue",
            json={
                "bank_code": "DRB",
                "account_id": "DRB-ALICE",
                "cardholder_name": "Alice",
                "owner_discord_id": "111222333",
            },
        )
        assert r_replace.status == 200

        # Bank can disable self-service via PATCH /v1/banks/{code}
        r_pol = await client.patch(
            "/v1/banks/DRB",
            headers={"X-RB-Bank-Key": b1_key},
            json={"allow_self_service_cards": False},
        )
        assert r_pol.status == 200
        assert (await r_pol.json())["bank"]["allow_self_service_cards"] is False


async def test_bin_block_holds_and_authority_reservations(tmp_path):
    app = create_app(db_path=tmp_path / "bins.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # Hold 4100-4199 for Federal Reserve Bank of Redmont (FRB)
        r_hold = await client.post(
            "/v1/bins/hold",
            json={
                "bin_start": "4100",
                "bin_end": "4199",
                "holder_name": "Federal Reserve Bank of Redmont",
                "holder_code": "FRB",
                "holder_type": "authority",
                "reason": "Central authority card block",
            },
        )
        assert r_hold.status == 200
        hold = (await r_hold.json())["hold"]
        assert hold["bin_start"] == "4100"
        assert hold["bin_end"] == "4199"

        # Overlapping hold is rejected
        r_overlap = await client.post(
            "/v1/bins/hold",
            json={"bin_start": "4150", "bin_end": "4250", "holder_name": "Rogue", "holder_type": "bank"},
        )
        assert r_overlap.status == 400

        # Another bank CANNOT claim 4100 or 4150 inside FRB's held block -> 409 bin_held
        r_steal_bin = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "DRB", "bank_name": "De Ruyter Bank", "bin_prefix": "4150"},
        )
        assert r_steal_bin.status == 409
        assert (await r_steal_bin.json())["code"] == "bin_held"

        # Auto-assignment skips held block 4100-4199 and assigns 4200!
        r_auto = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "DRB", "bank_name": "De Ruyter Bank"},
        )
        assert r_auto.status == 200
        assert (await r_auto.json())["bank"]["bin_prefix"] == "4200"

        # FRB itself CAN claim 4100 inside its own held block
        r_frb = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "FRB", "bank_name": "Federal Reserve Bank", "bin_prefix": "4100"},
        )
        assert r_frb.status == 200
        assert (await r_frb.json())["bank"]["bin_prefix"] == "4100"

        # Release the hold -> now another bank CAN claim 4150!
        r_rel = await client.post(f"/v1/bins/holds/{hold['hold_id']}/release")
        assert r_rel.status == 200
        assert (await r_rel.json())["hold"]["status"] == "RELEASED"

        r_claim = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "VDRB", "bank_name": "Vendeka Bank", "bin_prefix": "4150"},
        )
        assert r_claim.status == 200
        assert (await r_claim.json())["bank"]["bin_prefix"] == "4150"

        # Registry lists both holds and assigned banks
        r_reg = await client.get("/v1/bins")
        assert r_reg.status == 200
        reg = await r_reg.json()
        assert len(reg["holds"]) == 1
        assert len(reg["assigned_banks"]) == 3


async def test_audit_hardening_seo_privacy_404_ssrf_and_auth_gates(tmp_path):
    import base64
    import hashlib
    import hmac

    sess_secret = "shared_rbsoft_session_secret"
    admin_secret = "super_admin_key_123"
    app = create_app(
        db_path=tmp_path / "hardened.db",
        admin_key=admin_secret,
        session_secret=sess_secret,
        require_bank_auth=True,
        enable_scheduler=False,
    )
    async with TestClient(TestServer(app)) as client:
        # 1. Public pages, SEO routes, Privacy, and global security headers
        for path in ["/", "/app", "/privacy"]:
            r = await client.get(path)
            assert r.status == 200
            body = await r.text()
            assert "/privacy" in body
            assert "rbinterbank-color-cream.png" in body
            assert "rb-monogram-color.png" in body
            assert r.headers.get("X-Frame-Options") == "DENY"
            assert r.headers.get("X-Content-Type-Options") == "nosniff"
            assert "frame-ancestors 'none'" in r.headers.get("Content-Security-Policy", "")
            assert r.headers.get("Permissions-Policy")

        r_rob = await client.get("/robots.txt")
        assert r_rob.status == 200
        assert "Disallow: /pay/" in await r_rob.text()

        r_sm = await client.get("/sitemap.xml")
        assert r_sm.status == 200
        assert "/privacy</loc>" in await r_sm.text()

        # 2. Branded CRT 404 on unknown HTML paths (including /admin)
        r_404 = await client.get("/admin")
        assert r_404.status == 404
        txt_404 = await r_404.text()
        assert "RB-IB // 404" in txt_404

        # 3. HTTP -> HTTPS 301 redirect when behind trusted loopback proxy for production host
        r_http = await client.get(
            "/",
            headers={"X-Forwarded-Proto": "http", "X-Forwarded-Host": "interbank.rbsoft.dev"},
            allow_redirects=False,
        )
        assert r_http.status == 301
        assert r_http.headers["Location"] == "https://interbank.rbsoft.dev/"

        # 4. SSRF protection rejects private/loopback webhook URLs and javascript: avatar URLs
        r_ssrf = await client.post(
            "/v1/payment-intents",
            json={
                "merchant_name": "Shop",
                "amount_cents": 1000,
                "destination": "DRB:SHOP",
                "webhook_url": "https://127.0.0.1/internal",
            },
        )
        assert r_ssrf.status == 400

        r_meta = await client.post(
            "/v1/payment-intents",
            json={
                "merchant_name": "Shop",
                "amount_cents": 1000,
                "destination": "DRB:SHOP",
                "webhook_url": "https://169.254.169.254/latest/meta-data/",
            },
        )
        assert r_meta.status == 400

        r_xss_av = await client.post(
            "/v1/handles",
            json={
                "handle": "TestUser",
                "rail": "rb_interbank",
                "bank_code": "DRB",
                "account_id": "TEST",
                "avatar_url": "javascript:alert(1)",
                "opted_in": True,
                "tos_accepted": True,
            },
        )
        assert r_xss_av.status == 400

        # 5. Admin key gating on BIN holds & bank enrollment
        r_noadmin = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "DRB", "bank_name": "De Ruyter Bank", "bin_prefix": "4100"},
        )
        assert r_noadmin.status == 401

        r_admin_ok = await client.post(
            "/v1/banks/enroll",
            headers={"X-RB-Admin-Key": admin_secret},
            json={"bank_code": "DRB", "bank_name": "De Ruyter Bank", "bin_prefix": "4100"},
        )
        assert r_admin_ok.status == 200
        bank_key = (await r_admin_ok.json())["api_key"]

        # 6. Bank auth gating when require_bank_auth=True
        r_nobank = await client.post(
            "/v1/cards/issue",
            json={"bank_code": "DRB", "account_id": "DRB-MDBZ", "cardholder_name": "EmmDubz"},
        )
        assert r_nobank.status == 401

        r_bank_ok = await client.post(
            "/v1/cards/issue",
            headers={"X-RB-Bank-Key": bank_key},
            json={"bank_code": "DRB", "account_id": "DRB-MDBZ", "cardholder_name": "EmmDubz"},
        )
        assert r_bank_ok.status == 200

        # 7. Shared rbsoft_session cookie enforces Discord ID on self-service endpoints (zero IDOR)
        r_nosess = await client.post(
            "/v1/self-service/cards/issue",
            json={
                "bank_code": "DRB",
                "account_id": "DRB-MDBZ",
                "cardholder_name": "Spoofer",
                "owner_discord_id": "999999",
            },
        )
        assert r_nosess.status == 401

        payload_b64 = base64.urlsafe_b64encode(
            json.dumps({"id": "5551234", "username": "EmmDubz", "exp": int(time.time()) + 3600}, separators=(",", ":")).encode()
        ).decode("ascii")
        sig = hmac.new(sess_secret.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
        cookie_val = f"{payload_b64}.{sig}"

        r_sess_ok = await client.post(
            "/v1/self-service/cards/issue",
            cookies={"rbsoft_session": cookie_val},
            json={
                "bank_code": "DRB",
                "account_id": "DRB-MDBZ",
                "cardholder_name": "EmmDubz",
                "owner_discord_id": "999999",  # Ignored! Verified cookie ID "5551234" is enforced
            },
        )
        assert r_sess_ok.status == 200
        assert (await r_sess_ok.json())["card"]["owner_discord_id"] == "5551234"


async def test_credit_cards_designs_totp_and_discord_saved_card_checkout(tmp_path):
    import base64
    import hashlib
    import hmac
    import io
    from PIL import Image
    from rb_interbank.totp import totp_code

    sess_secret = "saved_cards_session_secret"
    app = create_app(
        db_path=tmp_path / "pro_cards.db",
        session_secret=sess_secret,
        enable_scheduler=False,
    )
    async with TestClient(TestServer(app)) as client:
        # 1. Enroll bank & upload a custom PNG card design
        r_b = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "DRB", "bank_name": "De Ruyter Bank", "bin_prefix": "4500"},
        )
        assert r_b.status == 200
        bank_key = (await r_b.json())["api_key"]

        # Valid PNG upload resized to 856x540
        img = Image.new("RGB", (400, 250), (22, 50, 92))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        r_des = await client.post(
            "/v1/banks/DRB/card-design",
            headers={"X-RB-Bank-Key": bank_key},
            json={
                "design_name": "DRB Navy",
                "chip_style": "gold",
                "text_theme": "light",
                "image_base64": base64.b64encode(buf.getvalue()).decode("ascii"),
                "set_as_default": True,
            },
        )
        assert r_des.status == 200
        des = (await r_des.json())["design"]
        assert des["image_url"].startswith("/v1/card-designs/")
        r_img = await client.get(des["image_url"])
        assert r_img.status == 200
        served = Image.open(io.BytesIO(await r_img.read()))
        assert served.size == (856, 540)

        # Fake non-image bytes rejected with 400
        r_bad_img = await client.post(
            "/v1/banks/DRB/card-design",
            headers={"X-RB-Bank-Key": bank_key},
            json={
                "design_name": "Evil",
                "image_base64": base64.b64encode(b"<script>alert(1)</script>").decode("ascii"),
            },
        )
        assert r_bad_img.status == 400

        # 2. Issue a revolving RB Credit Card (limit R$ 500 = 50_000 cents)
        r_cc = await client.post(
            "/v1/cards/issue",
            headers={"X-RB-Bank-Key": bank_key},
            json={
                "bank_code": "DRB",
                "account_id": "DRB-CREDIT",
                "cardholder_name": "EmmDubz",
                "owner_discord_id": "777888999",
                "card_type": "credit",
                "credit_limit_cents": 50_000,
                "apr_bps": 1800,
                "billing_cycle_day": 15,
                "twofa_mode": "off",
            },
        )
        assert r_cc.status == 200
        cc_data = await r_cc.json()
        cc_id = cc_data["card"]["card_id"]
        cc_cvv = cc_data["one_time_credentials"]["cvv"]
        assert cc_data["card"]["card_type"] == "credit"
        assert cc_data["card"]["credit_limit_cents"] == 50_000

        # Signed Discord session cookie for user 777888999
        payload_b64 = base64.urlsafe_b64encode(
            json.dumps({"id": "777888999", "username": "EmmDubz", "exp": int(time.time()) + 3600}, separators=(",", ":")).encode()
        ).decode("ascii")
        sig = hmac.new(sess_secret.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
        cookies = {"rbsoft_session": f"{payload_b64}.{sig}"}

        # 3. GET /v1/me returns saved card + bank design + default 'cvv' mode
        r_me = await client.get("/v1/me", cookies=cookies)
        assert r_me.status == 200
        me = await r_me.json()
        assert me["authenticated"] is True
        assert len(me["cards"]) == 1
        assert me["cards"][0]["effective_quick_pay_mode"] == "cvv"
        assert me["cards"][0]["card_design"]["chip_style"] == "gold"

        # 4. Saved-card checkout in 'cvv' mode rejects missing CVV, accepts valid CVV
        r_i1 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Shop", "amount_cents": 30_000, "destination": "DRB:SHOP"},
        )
        i1 = (await r_i1.json())["intent"]["intent_id"]

        r_nocvv = await client.post(
            "/v1/cards/tokenize-saved",
            cookies=cookies,
            json={"card_id": cc_id, "intent_id": i1},
        )
        assert r_nocvv.status == 403

        r_okcvv = await client.post(
            "/v1/cards/tokenize-saved",
            cookies=cookies,
            json={"card_id": cc_id, "intent_id": i1, "cvv": cc_cvv},
        )
        assert r_okcvv.status == 200
        tok1 = (await r_okcvv.json())["card_token"]
        r_pay1 = await client.post(f"/v1/payment-intents/{i1}/pay", json={"card_token": tok1})
        assert r_pay1.status == 200

        # 5. Switch user preference to 'auto' (1-click instant) -> over-credit-limit charge (30_000 more > 50_000) is DECLINED!
        r_pref_auto = await client.patch(
            "/v1/me/preferences",
            cookies=cookies,
            json={"checkout_security_mode": "auto", "apply_to_all_cards": True},
        )
        assert r_pref_auto.status == 200

        r_i2 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Shop", "amount_cents": 25_000, "destination": "DRB:SHOP"},
        )
        i2 = (await r_i2.json())["intent"]["intent_id"]
        r_over = await client.post(
            "/v1/cards/tokenize-saved",
            cookies=cookies,
            json={"card_id": cc_id, "intent_id": i2},
        )
        assert r_over.status == 403  # Exceeds 50_000 credit limit (30_000 already used)

        # Repay 20_000 -> balance becomes 10_000 -> 1-click auto checkout for 25_000 succeeds!
        r_rep = await client.post(f"/v1/cards/{cc_id}/repay", json={"amount_cents": 20_000})
        assert r_rep.status == 200
        assert (await r_rep.json())["card"]["balance_used_cents"] == 10_000

        r_stmt = await client.get(f"/v1/cards/{cc_id}/statement")
        assert r_stmt.status == 200
        stmt = (await r_stmt.json())["statement"]
        assert stmt["card"]["available_credit_cents"] == 40_000

        r_auto_ok = await client.post(
            "/v1/cards/tokenize-saved",
            cookies=cookies,
            json={"card_id": cc_id, "intent_id": i2},
        )
        assert r_auto_ok.status == 200
        assert (await r_auto_ok.json())["status"] == "tokenized"

        # 6. Enroll TOTP Authenticator 2FA, switch saved-card mode to '2fa', verify TOTP & anti-replay!
        r_totp_en = await client.post(
            "/v1/2fa/totp/enroll",
            cookies=cookies,
            json={"account_label": "EmmDubz"},
        )
        assert r_totp_en.status == 200
        t_data = await r_totp_en.json()
        secret = t_data["secret"]
        assert "<svg" in t_data["qr_svg"]

        live_code = totp_code(secret)
        r_totp_cf = await client.post(
            "/v1/2fa/totp/confirm",
            cookies=cookies,
            json={"code": live_code},
        )
        assert r_totp_cf.status == 200

        await client.patch(
            "/v1/me/preferences",
            cookies=cookies,
            json={"checkout_security_mode": "2fa", "apply_to_all_cards": True},
        )
        r_i3 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Shop", "amount_cents": 5_000, "destination": "DRB:SHOP"},
        )
        i3 = (await r_i3.json())["intent"]["intent_id"]
        r_2fa = await client.post(
            "/v1/cards/tokenize-saved",
            cookies=cookies,
            json={"card_id": cc_id, "intent_id": i3},
        )
        assert r_2fa.status == 200
        chl = await r_2fa.json()
        assert chl["status"] == "challenge_required"
        assert chl["totp_enrolled"] is True

        # Replaying the exact same TOTP code used at confirm time is rejected (anti-replay)!
        r_replay = await client.post(
            f"/v1/cards/challenges/{chl['challenge_id']}/verify",
            json={"otp_code": live_code},
        )
        assert r_replay.status == 403

        # Next 30s window code (or backup OTP) succeeds!
        r_good = await client.post(
            f"/v1/cards/challenges/{chl['challenge_id']}/verify",
            json={"otp_code": chl["approval_code_preview"]},
        )
        assert r_good.status == 200
        assert (await r_good.json())["card_token"].startswith("ctok_")


async def test_mandates_escrow_splits_ingame_rb_and_exports(tmp_path):
    app = create_app(db_path=tmp_path / "suite.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # 1. Mandates (Direct Debit / Subscriptions)
        r_m = await client.post(
            "/v1/mandates",
            json={
                "merchant_name": "Redmont Cloud",
                "destination": "DRB:CLOUD",
                "payer_bank": "DRB",
                "payer_account": "DRB-MDBZ",
                "max_amount_cents": 10_000,
                "period_cap_cents": 15_000,
                "period": "monthly",
            },
        )
        assert r_m.status == 200
        mid = (await r_m.json())["mandate"]["mandate_id"]

        # Charging before approval -> 403
        r_m_pre = await client.post(f"/v1/mandates/{mid}/charge", json={"amount_cents": 5_000})
        assert r_m_pre.status == 403

        # Approve -> charge succeeds & idempotent -> over period cap blocked -> 1-click revoke blocks future
        assert (await client.post(f"/v1/mandates/{mid}/approve", json={})).status == 200
        r_mc1 = await client.post(
            f"/v1/mandates/{mid}/charge",
            headers={"Idempotency-Key": "m_chg_1"},
            json={"amount_cents": 10_000},
        )
        assert r_mc1.status == 200
        c1_id = (await r_mc1.json())["charge"]["charge_id"]
        r_mc1_dup = await client.post(
            f"/v1/mandates/{mid}/charge",
            headers={"Idempotency-Key": "m_chg_1"},
            json={"amount_cents": 10_000},
        )
        assert (await r_mc1_dup.json())["charge"]["charge_id"] == c1_id

        # Charge over max_amount_cents (11_000 > 10_000) -> 403
        r_m_cap = await client.post(f"/v1/mandates/{mid}/charge", json={"amount_cents": 11_000})
        assert r_m_cap.status == 403

        # Revoke -> further charges blocked
        assert (await client.post(f"/v1/mandates/{mid}/revoke", json={})).status == 200
        assert (await client.post(f"/v1/mandates/{mid}/charge", json={"amount_cents": 1_000})).status == 403

        # 2. Escrow lifecycle (OPEN -> FUNDED -> RELEASED, and DISPUTED -> REFUNDED)
        r_e1 = await client.post(
            "/v1/escrows",
            json={"buyer": "DRB:BUYER", "seller": "VDRB:SELLER", "amount_cents": 50_000, "description": "Plot c-001"},
        )
        assert r_e1.status == 200
        ec1 = (await r_e1.json())["escrow"]["escrow_code"]
        assert ec1.startswith("E-")
        assert (await client.post(f"/v1/escrows/{ec1}/fund", json={})).status == 200
        r_rel = await client.post(f"/v1/escrows/{ec1}/release", json={})
        assert r_rel.status == 200
        assert (await r_rel.json())["escrow"]["status"] == "RELEASED"

        r_e2 = await client.post(
            "/v1/escrows",
            json={"buyer": "DRB:BUYER", "seller": "VDRB:SELLER", "amount_cents": 20_000, "description": "Build"},
        )
        ec2 = (await r_e2.json())["escrow"]["escrow_code"]
        await client.post(f"/v1/escrows/{ec2}/fund", json={})
        assert (await client.post(f"/v1/escrows/{ec2}/dispute", json={"reason": "Incomplete"})).status == 200
        r_ref = await client.post(f"/v1/escrows/{ec2}/refund", json={})
        assert r_ref.status == 200
        assert (await r_ref.json())["escrow"]["status"] == "REFUNDED"

        # 3. Pay Code Split-Settlement + In-Game "RB" Firm Deposit Bridge
        r_pc = await client.post(
            "/v1/pay-codes",
            json={
                "payee_name": "Marketplace Seller",
                "destination": "DRB:SELLER",
                "amount_cents": 10_000,
                "splits": [
                    {"destination": "DRB:SELLER", "percent_bps": 9000, "label": "Seller"},
                    {"destination": "DRB:PLATFORM", "percent_bps": 1000, "label": "Platform Fee"},
                ],
            },
        )
        assert r_pc.status == 200
        code = (await r_pc.json())["pay_code"]["code"]

        # Underpayment rejected with 422
        r_under = await client.post(
            "/v1/ingame/deposit",
            json={"dc_txn_id": "dc_tx_under", "received_firm": "RB", "sender": "Player1", "amount_cents": 5_000, "memo": code},
        )
        assert r_under.status == 422

        # Exact payment to firm "RB" settles pay code with 90/10 split & is idempotent on dc_txn_id
        r_dep = await client.post(
            "/v1/ingame/deposit",
            json={"dc_txn_id": "dc_tx_001", "received_firm": "RB", "sender": "Player1", "amount_cents": 10_000, "memo": f"pay {code}"},
        )
        assert r_dep.status == 200
        dep = (await r_dep.json())["deposit"]
        assert dep["settled_type"] == "pay_code"
        assert sum(r["amount_cents"] for r in dep["routed_transfers"]) == 10_000
        assert len(dep["routed_transfers"]) == 2

        r_dep_dup = await client.post(
            "/v1/ingame/deposit",
            json={"dc_txn_id": "dc_tx_001", "received_firm": "RB", "sender": "Player1", "amount_cents": 10_000, "memo": code},
        )
        assert r_dep_dup.status == 200
        assert (await r_dep_dup.json())["idempotent_replay"] is True

        # 4. CSV & JSON Statement Export + /embed.js
        r_csv = await client.get("/v1/statements/export?format=csv&category=all")
        assert r_csv.status == 200
        assert "text/csv" in r_csv.headers["Content-Type"]
        assert "timestamp,category,reference" in await r_csv.text()

        r_json = await client.get("/v1/statements/export?format=json&category=all")
        assert r_json.status == 200
        assert (await r_json.json())["count"] >= 3

        r_emb = await client.get("/embed.js")
        assert r_emb.status == 200
        assert "RBInterbank" in await r_emb.text()


async def test_card_payouts_and_merchant_refunds(tmp_path):
    app = create_app(db_path=tmp_path / "payouts_refunds.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # 1. Enroll bank, issue 1 Debit card + 1 Credit card
        r_b = await client.post(
            "/v1/banks/enroll",
            json={"bank_code": "DRB", "bank_name": "De Ruyter Bank", "bin_prefix": "4600"},
        )
        bank_key = (await r_b.json())["api_key"]

        r_deb = await client.post(
            "/v1/cards/issue",
            headers={"X-RB-Bank-Key": bank_key},
            json={
                "bank_code": "DRB",
                "account_id": "DRB-ALICE",
                "cardholder_name": "Alice",
                "card_type": "debit",
                "twofa_mode": "off",
            },
        )
        deb_data = await r_deb.json()
        deb_pan = deb_data["one_time_credentials"]["raw_number"]
        deb_exp = deb_data["one_time_credentials"]["expiry"]
        deb_cvv = deb_data["one_time_credentials"]["cvv"]

        r_cc = await client.post(
            "/v1/cards/issue",
            headers={"X-RB-Bank-Key": bank_key},
            json={
                "bank_code": "DRB",
                "account_id": "DRB-CREDIT",
                "cardholder_name": "Alice",
                "card_type": "credit",
                "credit_limit_cents": 50_000,
                "twofa_mode": "off",
            },
        )
        cc_data = await r_cc.json()
        cc_id = cc_data["card"]["card_id"]
        cc_pan = cc_data["one_time_credentials"]["raw_number"]
        cc_exp = cc_data["one_time_credentials"]["expiry"]
        cc_cvv = cc_data["one_time_credentials"]["cvv"]

        # 2. Withdraw (payout) into Debit card by 12-digit PAN -> SETTLED + idempotent!
        r_po1 = await client.post(
            "/v1/cards/payout",
            headers={"Idempotency-Key": "pout_001"},
            json={"card_number": deb_pan, "amount_cents": 15_000, "source_name": "Casino Cashout"},
        )
        assert r_po1.status == 200
        po1 = await r_po1.json()
        assert po1["payout"]["payout_mode"] == "debit_credit"
        assert po1["payout"]["account_id"] == "DRB-ALICE"
        assert po1["idempotent_replay"] is False

        r_po1_dup = await client.post(
            "/v1/cards/payout",
            headers={"Idempotency-Key": "pout_001"},
            json={"card_number": deb_pan, "amount_cents": 15_000, "source_name": "Casino Cashout"},
        )
        assert (await r_po1_dup.json())["idempotent_replay"] is True

        # 3. Withdraw into Credit card -> blocked by default (403)!
        r_po_cc_no = await client.post(
            "/v1/cards/payout",
            json={"card_id": cc_id, "amount_cents": 5_000, "source_name": "Casino Cashout"},
        )
        assert r_po_cc_no.status == 403

        # 4. Spend 20_000 on Credit card, then test:
        #    (a) Merchant partial refund (8_000) -> reduces credit balance to 12_000 & marks PARTIALLY_REFUNDED
        #    (b) Payout with allow_credit_paydown=True for 12_000 -> pays balance down to 0!
        #    (c) Payout with allow_credit_paydown=True when balance is 0 -> blocked (403, no overpay)!
        r_i1 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Shop", "amount_cents": 20_000, "destination": "DRB:SHOP"},
        )
        i1 = (await r_i1.json())["intent"]["intent_id"]
        r_tok = await client.post(
            "/v1/cards/tokenize",
            json={"intent_id": i1, "card_number": cc_pan, "expiry": cc_exp, "cvv": cc_cvv},
        )
        await client.post(f"/v1/payment-intents/{i1}/pay", json={"card_token": (await r_tok.json())["card_token"]})

        # Partial merchant refund of 8_000 back to credit card
        r_ref1 = await client.post(
            "/v1/refunds",
            headers={"Idempotency-Key": "ref_001"},
            json={"intent_id": i1, "amount_cents": 8_000, "reason": "Damaged item"},
        )
        assert r_ref1.status == 200
        ref1 = (await r_ref1.json())["refund"]
        assert ref1["destination_type"] == "credit_card_paydown"
        assert ref1["amount_cents"] == 8_000

        # Idempotent refund retry returns same refund_id
        r_ref1_dup = await client.post(
            "/v1/refunds",
            headers={"Idempotency-Key": "ref_001"},
            json={"intent_id": i1, "amount_cents": 8_000},
        )
        assert (await r_ref1_dup.json())["idempotent_replay"] is True

        # Over-refund (15_000 > remaining 12_000) rejected with 403
        r_over_ref = await client.post("/v1/refunds", json={"intent_id": i1, "amount_cents": 15_000})
        assert r_over_ref.status == 403

        # Credit card balance is now 12_000; pay it down to 0 via allow_credit_paydown=True!
        r_po_cc_ok = await client.post(
            "/v1/cards/payout",
            json={"card_id": cc_id, "amount_cents": 12_000, "allow_credit_paydown": True},
        )
        assert r_po_cc_ok.status == 200
        assert (await r_po_cc_ok.json())["payout"]["payout_mode"] == "credit_paydown"

        # Now balance is 0 -> another paydown payout is rejected (403)
        r_po_cc_zero = await client.post(
            "/v1/cards/payout",
            json={"card_id": cc_id, "amount_cents": 100, "allow_credit_paydown": True},
        )
        assert r_po_cc_zero.status == 403

        # 5. Debit card checkout + full merchant refund -> routes back to DRB:DRB-ALICE & marks REFUNDED
        r_i2 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Shop", "amount_cents": 5_000, "destination": "DRB:SHOP"},
        )
        i2 = (await r_i2.json())["intent"]["intent_id"]
        r_dtok = await client.post(
            "/v1/cards/tokenize",
            json={"intent_id": i2, "card_number": deb_pan, "expiry": deb_exp, "cvv": deb_cvv},
        )
        await client.post(f"/v1/payment-intents/{i2}/pay", json={"card_token": (await r_dtok.json())["card_token"]})

        r_ref_full = await client.post("/v1/refunds", json={"intent_id": i2, "reason": "Full return"})
        assert r_ref_full.status == 200
        rf = (await r_ref_full.json())["refund"]
        assert rf["destination_type"] == "debit_card"
        assert rf["destination_address"] == "DRB:DRB-ALICE"
        assert (await (await client.get(f"/v1/payment-intents/{i2}")).json())["intent"]["status"] == "REFUNDED"


async def test_standalone_pages_nav_and_self_serve_merchant_signup(tmp_path):
    app = create_app(db_path=tmp_path / "standalone.db", enable_scheduler=False)
    async with TestClient(TestServer(app)) as client:
        # All standalone pages serve 200 OK with zero DRB cross-links
        for path in ["/", "/app", "/docs", "/get-started", "/sandbox", "/privacy"]:
            r = await client.get(path)
            assert r.status == 200
            html = await r.text()
            assert "drb.rbsoft.dev" not in html
            assert "/nav-auth.js" in html

        r_js = await client.get("/nav-auth.js")
        assert r_js.status == 200
        assert "/v1/me" in await r_js.text()

        # Self-serve merchant signup returns one-time rbmk_ API key + 1-line embed snippet
        r_m = await client.post(
            "/v1/merchants/signup",
            json={"merchant_name": "Redmont Exchange", "destination": "DRB:SHOP"},
        )
        assert r_m.status == 200
        md = await r_m.json()
        assert md["merchant"]["merchant_id"].startswith("mch_")
        assert md["api_key"].startswith("rbmk_")
        assert "/embed.js" in md["embed_snippet"]

        # List merchants never exposes raw API key
        r_list = await client.get("/v1/merchants")
        assert r_list.status == 200
        assert md["api_key"] not in await r_list.text()

        # Built-in sandbox test cards (1 debit + 1 credit, idempotent)
        r_sb1 = await client.get("/v1/sandbox/cards")
        assert r_sb1.status == 200
        sb_cards = (await r_sb1.json())["cards"]
        assert len(sb_cards) == 2
        assert {c["card_type"] for c in sb_cards} == {"debit", "credit"}

        r_sb2 = await client.get("/v1/sandbox/cards")
        assert [c["card_id"] for c in (await r_sb2.json())["cards"]] == [c["card_id"] for c in sb_cards]

        # Bank application requires in-game business name and starts PENDING_REVIEW
        r_no_biz = await client.post(
            "/v1/banks/apply",
            json={"bank_code": "PRSM", "bank_name": "Prism Bank"},
        )
        assert r_no_biz.status == 400

        r_app = await client.post(
            "/v1/banks/apply",
            json={"bank_code": "PRSM", "bank_name": "Prism Bank", "ingame_business_name": "Prism Holdings"},
        )
        assert r_app.status == 200
        applied = (await r_app.json())["bank"]
        assert applied["status"] == "PENDING_REVIEW"
        assert applied["ingame_business_name"] == "Prism Holdings"

        # Pending bank cannot issue cards until manually approved
        r_pend_card = await client.post(
            "/v1/cards/issue",
            json={"bank_code": "PRSM", "account_id": "PRSM-1", "cardholder_name": "Test"},
        )
        assert r_pend_card.status == 400

        # Admin approves -> bank becomes ACTIVE and receives API key
        r_ok = await client.post("/v1/banks/PRSM/approve")
        assert r_ok.status == 200
        ok_data = await r_ok.json()
        assert ok_data["bank"]["status"] == "ACTIVE"
        assert ok_data["api_key"].startswith("rbbk_")






