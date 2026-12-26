"""Backend unit tests for freemium billing, Asia/Kathmandu resets, and Nepal payment verification."""

from __future__ import annotations

import base64
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from pydantic import SecretStr

from app.core.config import Settings
from app.db.models import Subscription
from app.services.billing_service import (
    FREE_MONTHLY_SCAN_LIMIT,
    NEPAL_TZ,
    PLANS,
    _esewa_signature,
    current_nepal_period,
    get_active_subscription,
    initiate_nepal_checkout,
    verify_nepal_payment,
)


def _settings_unconfigured() -> Settings:
    return Settings(
        esewa_merchant_code="",
        esewa_secret_key=SecretStr(""),
        khalti_secret_key=SecretStr(""),
    )


def _settings_esewa() -> Settings:
    return Settings(
        esewa_merchant_code="EPAYTEST",
        esewa_secret_key=SecretStr("8gBm/:&EnhH.1/q"),
        khalti_secret_key=SecretStr(""),
        frontend_base_url="http://localhost:5173",
    )


def test_nepal_billing_period_and_rollover():
    dec_utc = datetime(2026, 12, 31, 18, 10, 0, tzinfo=timezone.utc)  # 2026-12-31 23:55 NPT
    period, next_reset = current_nepal_period(dec_utc)
    assert period == "2026-12"
    assert next_reset.startswith("2027-01-01T00:00:00+05:45")

    jan_utc = datetime(2026, 12, 31, 18, 20, 0, tzinfo=timezone.utc)  # 2027-01-01 00:05 NPT
    period2, next_reset2 = current_nepal_period(jan_utc)
    assert period2 == "2027-01"
    assert next_reset2.startswith("2027-02-01T00:00:00+05:45")


def test_plan_catalog_pricing_and_limits():
    assert FREE_MONTHLY_SCAN_LIMIT == 3
    assert PLANS["free"]["amount_npr"] == 0
    assert PLANS["premium_monthly"]["amount_npr"] == 199
    assert PLANS["premium_yearly"]["amount_npr"] == 1199
    assert PLANS["premium_yearly"]["annual_savings_npr"] == 1189


def test_unconfigured_gateway_refuses_checkout():
    db = MagicMock()
    try:
        initiate_nepal_checkout(
            db,
            settings=_settings_unconfigured(),
            username="aayush",
            plan_type="premium_yearly",
            provider="esewa",
        )
        raise AssertionError("Expected RuntimeError when eSewa is unconfigured")
    except RuntimeError as exc:
        assert "not configured" in str(exc).lower()


def test_expired_subscription_reverts_and_marks_expired():
    expired_sub = Subscription(
        id=uuid.uuid4(),
        username="aayush",
        plan_type="premium_monthly",
        status="active",
        starts_at=datetime.now(timezone.utc) - timedelta(days=40),
        expires_at=datetime.now(timezone.utc) - timedelta(days=10),
        amount_npr=199,
        currency="NPR",
    )
    db = MagicMock()
    db.scalars.return_value.all.return_value = [expired_sub]
    active = get_active_subscription(db, "aayush")
    assert active is None
    assert expired_sub.status == "expired"
    db.commit.assert_called_once()


def test_esewa_verification_rejects_bad_signature_and_accepts_valid_idempotently():
    settings = _settings_esewa()
    sub = Subscription(
        id=uuid.uuid4(),
        username="aayush",
        plan_type="premium_yearly",
        status="pending",
        payment_provider="esewa",
        payment_reference="CC-TEST1234",
        amount_npr=1199,
        currency="NPR",
        provider_payload={},
    )
    db = MagicMock()
    db.scalar.side_effect = [sub, None, None]  # sub, then get_billing_status queries

    # Invalid signature must fail and NOT activate
    bad_payload = {
        "transaction_code": "ESW999",
        "status": "COMPLETE",
        "total_amount": "1199",
        "transaction_uuid": "CC-TEST1234",
        "product_code": "EPAYTEST",
        "signed_field_names": "total_amount,transaction_uuid,product_code",
        "signature": "invalid-sig",
    }
    bad_b64 = base64.b64encode(json.dumps(bad_payload).encode()).decode()
    try:
        verify_nepal_payment(db, settings=settings, username="aayush", provider="esewa", payment_reference="CC-TEST1234", encoded_data=bad_b64)
        raise AssertionError("Expected ValueError for bad signature")
    except ValueError as exc:
        assert "signature" in str(exc).lower()
    assert sub.status == "failed"

    # Valid signature activates once
    sub.status = "pending"
    db.scalar.side_effect = [sub, None]
    db.scalars.return_value.all.return_value = [sub]
    msg = "total_amount=1199,transaction_uuid=CC-TEST1234,product_code=EPAYTEST"
    good_sig = _esewa_signature(msg, settings.esewa_secret_key.get_secret_value())
    good_payload = {
        "transaction_code": "ESW999",
        "status": "COMPLETE",
        "total_amount": "1199",
        "transaction_uuid": "CC-TEST1234",
        "product_code": "EPAYTEST",
        "signed_field_names": "total_amount,transaction_uuid,product_code",
        "signature": good_sig,
    }
    good_b64 = base64.b64encode(json.dumps(good_payload).encode()).decode()
    res = verify_nepal_payment(db, settings=settings, username="aayush", provider="esewa", payment_reference="CC-TEST1234", encoded_data=good_b64)
    assert res["verified"] is True
    assert sub.status == "active"
    assert res["already_processed"] is False

    # Duplicate callback is idempotent
    db.scalar.side_effect = [sub, None]
    res2 = verify_nepal_payment(db, settings=settings, username="aayush", provider="esewa", payment_reference="CC-TEST1234", encoded_data=good_b64)
    assert res2["verified"] is True
    assert res2["already_processed"] is True


if __name__ == "__main__":
    tests = [
        test_nepal_billing_period_and_rollover,
        test_plan_catalog_pricing_and_limits,
        test_unconfigured_gateway_refuses_checkout,
        test_expired_subscription_reverts_and_marks_expired,
        test_esewa_verification_rejects_bad_signature_and_accepts_valid_idempotently,
    ]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print(f"All {len(tests)} billing tests passed.")
