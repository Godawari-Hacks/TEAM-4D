"""Idempotent seeder for 2 clearly labelled fictional SYNTHETIC SAMPLE incidents."""

from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.models import ScamDnaDemoIncident
from app.services.scam_dna_extractor import extract_scam_dna

# Only 2 fictional sample incidents are kept for demonstration and matching verification.
# All identifiers are strictly synthetic (.example domains, placeholder +9779800000xxx numbers).
DEMO_INCIDENT_FIXTURES: list[dict[str, str]] = [
    {
        "demo_key": "SAMPLE-01",
        "title": "Fake Courier Redelivery Fee SMS",
        "scam_type": "Phishing",
        "platform": "SMS",
        "district": "Kathmandu (fictional)",
        "incident_date": "2026-12-01",
        "description": (
            "Urgent SMS from +9779800000101 claims a parcel is held at customs and asks for a "
            "small clearance fee via https://nepal-parcel-check.example/pay or support@parcel-help.example "
            "within 2 hours or the package is returned."
        ),
    },
    {
        "demo_key": "SAMPLE-02",
        "title": "Fake Wallet KYC Suspension Call",
        "scam_type": "Impersonation",
        "platform": "Phone call",
        "district": "Kaski (fictional)",
        "incident_date": "2026-12-04",
        "description": (
            "Caller pretending to be an official digital wallet security team warns the wallet will be "
            "suspended today unless a verification fee is sent to wallet: demo-wallet-01 or an OTP code "
            "is shared immediately via +9779800000101."
        ),
    },
]

_ACTIVE_KEYS = {item["demo_key"] for item in DEMO_INCIDENT_FIXTURES}


def seed_demo_incidents(db: Session) -> dict[str, int]:
    """Keep exactly the 2 active SYNTHETIC SAMPLE rows; never touches genuine scam_reports."""
    # Remove any older synthetic demo rows outside the 2 active keys.
    del_result = db.execute(
        delete(ScamDnaDemoIncident).where(
            ScamDnaDemoIncident.is_demo.is_(True),
            ScamDnaDemoIncident.demo_key.notin_(_ACTIVE_KEYS),
        )
    )
    removed = int(del_result.rowcount or 0)

    existing_keys = set(db.scalars(select(ScamDnaDemoIncident.demo_key)).all())
    inserted = 0
    skipped = 0

    for item in DEMO_INCIDENT_FIXTURES:
        if item["demo_key"] in existing_keys:
            skipped += 1
            continue
        dna = extract_scam_dna(
            title=item["title"],
            scam_type=item["scam_type"],
            platform=item["platform"],
            description=item["description"],
        )
        db.add(
            ScamDnaDemoIncident(
                demo_key=item["demo_key"],
                is_demo=True,
                title=item["title"],
                scam_type=item["scam_type"],
                category=dna["category"],
                platform=item["platform"],
                district=item["district"],
                summary=item["description"],
                language=dna["language"],
                target_audience=dna["target_audience"],
                impersonation_type=dna["impersonation_type"],
                manipulation_tactics=dna["manipulation_tactics"],
                extracted_indicators=dna["extracted_indicators"],
                extraction_version=dna["extraction_version"],
                incident_date=item["incident_date"],
            )
        )
        inserted += 1

    if inserted or removed:
        db.commit()
    return {
        "inserted": inserted,
        "skipped": skipped,
        "removed": removed,
        "total": len(existing_keys - set() if not removed else _ACTIVE_KEYS & (existing_keys | _ACTIVE_KEYS)),
    }
