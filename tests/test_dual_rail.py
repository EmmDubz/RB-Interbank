import hashlib
import hmac
import time

from aiohttp.test_utils import TestClient, TestServer

from rb_interbank.addressing import classify_recipient, is_qash_routing, luhn_check_digit
from rb_interbank.qash import verify_qash_signature
from rb_interbank.service import create_app


def test_qash_luhn_and_classifier():
    assert luhn_check_digit("424242") == "6"
    assert is_qash_routing("QASHQAX4242426")
    assert not is_qash_routing("QASHQAX4242425")
    assert not is_qash_routing("DRB-MDBZ")

    c_qash = classify_recipient("qashqax 4242426")
    assert c_qash.rail == "qash"
    assert c_qash.qash_routing_no == "QASHQAX4242426"
    assert c_qash.qash_partner_code == "QASHQAX"
    assert c_qash.qash_account_number == "4242426"

    c_rb = classify_recipient("DRB:MDBZ")
    assert c_rb.rail == "rb_interbank"
    assert c_rb.bank == "DRB"
    assert c_rb.account == "MDBZ"

    c_handle = classify_recipient("EmmDubz")
    assert c_handle.rail == "rb_interbank"
    assert c_handle.bank is None
    assert c_handle.account == "EMMDUBZ"


def test_qash_signature_verification():
    secret = "whsec_test_123"
    body = b'{"event":"NETWORK_TRANSACTION_REQUEST"}'
    t_ms = str(int(time.time() * 1000))
    sig = hmac.new(secret.encode(), f"{t_ms}.".encode() + body, hashlib.sha256).hexdigest()
    hdr = f"t={t_ms},s={sig}"

    assert verify_qash_signature(hdr, body, secret)
    assert not verify_qash_signature(hdr, b'{"tampered":true}', secret)
    assert not verify_qash_signature(f"t=1000,s={sig}", body, secret, max_age_ms=60_000)


async def test_handles_classify_and_payment_intents(tmp_path):
    app = create_app(db_path=tmp_path / "test_interbank.db")
    async with TestClient(TestServer(app)) as client:
        # Bind a Qash-backed handle
        r = await client.post(
            "/v1/handles",
            json={"handle": "EmmDubz", "rail": "qash", "qash_routing_no": "QASHQAX4242426", "label": "EmmDubz Qash"},
        )
        assert r.status == 200
        d = await r.json()
        assert d["handle"]["rail"] == "qash"

        # Classify resolves the handle to Qash
        r2 = await client.post("/v1/classify", json={"query": "@EmmDubz"})
        assert r2.status == 200
        c = await r2.json()
        assert c["rail"] == "qash"
        assert c["qash_routing_no"] == "QASHQAX4242426"

        # Hub lookup also returns the handle
        r3 = await client.post("/hub/v1/lookup", json={"query": "EmmDubz"})
        assert r3.status == 200
        l = await r3.json()
        assert l["payees"][0]["bank"] == "QASH"
        assert l["payees"][0]["account"] == "QASHQAX4242426"

        # Create and pay a Payment Intent
        r4 = await client.post(
            "/v1/payment-intents",
            json={"merchant_name": "Redmont Shop", "amount_cents": 25000, "destination": "EmmDubz", "memo": "Order 1"},
        )
        assert r4.status == 200
        intent_id = (await r4.json())["intent"]["intent_id"]

        r5 = await client.post(f"/v1/payment-intents/{intent_id}/pay", json={"payer": "QASHQAX4242426"})
        assert r5.status == 200
        paid = await r5.json()
        assert paid["intent"]["status"] == "PAID"
        assert paid["payer_rail"] == "qash"
