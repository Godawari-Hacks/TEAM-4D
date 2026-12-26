"""Authenticated subscription, scan quota, and Nepal payment endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.demo import require_demo_user
from app.core.config import Settings, get_settings
from app.db.models import Subscription
from app.db.session import get_db
from app.services.billing_service import (
    PLANS,
    get_billing_status,
    initiate_nepal_checkout,
    provider_availability,
    verify_nepal_payment,
)

router = APIRouter(prefix="/api/billing", tags=["billing"])


@router.get("/plans")
def list_plans(settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, Any]:
    """Public pricing catalogue and honest payment-gateway availability."""
    return {
        "currency": "NPR",
        "timezone": "Asia/Kathmandu",
        "plans": list(PLANS.values()),
        "providers": provider_availability(settings),
    }


@router.get("/status")
def billing_status(
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return authoritative subscription plan and monthly scan usage for the signed-in user."""
    return get_billing_status(db, username)


@router.get("/transactions")
def billing_transactions(
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Return only the authenticated user's own subscription payment records."""
    rows = db.scalars(
        select(Subscription)
        .where(Subscription.username == username)
        .order_by(Subscription.created_at.desc())
        .limit(25)
    ).all()
    return {
        "transactions": [
            {
                "id": str(r.id),
                "plan_type": r.plan_type,
                "status": r.status,
                "amount_npr": r.amount_npr,
                "currency": r.currency,
                "payment_provider": r.payment_provider,
                "payment_reference": r.payment_reference,
                "starts_at": r.starts_at.isoformat() if r.starts_at else None,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
                "created_at": r.created_at.isoformat() if r.created_at else "",
            }
            for r in rows
        ]
    }


class CheckoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_type: str = Field(pattern="^(premium_monthly|premium_yearly)$")
    provider: str = Field(pattern="^(esewa|khalti)$")
    idempotency_key: str | None = Field(default=None, max_length=128)


@router.post("/checkout")
def start_checkout(
    body: CheckoutRequest,
    username: Annotated[str, Depends(require_demo_user)],
    settings: Annotated[Settings, Depends(get_settings)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Initiate a Nepal payment checkout (eSewa or Khalti). Never activates Premium directly."""
    try:
        return initiate_nepal_checkout(
            db,
            settings=settings,
            username=username,
            plan_type=body.plan_type,
            provider=body.provider,
            idempotency_key=body.idempotency_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))


class VerifyPaymentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: str = Field(pattern="^(esewa|khalti)$")
    payment_reference: str = Field(min_length=4, max_length=120)
    encoded_data: str | None = None
    pidx: str | None = None


@router.post("/verify")
def verify_payment(
    body: VerifyPaymentRequest,
    username: Annotated[str, Depends(require_demo_user)],
    settings: Annotated[Settings, Depends(get_settings)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Verify payment server-side and activate subscription only after confirmed proof."""
    try:
        return verify_nepal_payment(
            db,
            settings=settings,
            username=username,
            provider=body.provider,
            payment_reference=body.payment_reference,
            encoded_data=body.encoded_data,
            pidx=body.pidx,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
