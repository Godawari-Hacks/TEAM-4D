"""Authenticated account sessions and database-backed community reports."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import time
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import AnalysisRecord, ScamDNA, ScamReport
from app.db.session import get_db
from app.services.image_security import resolve_private_evidence, save_private_evidence, validate_and_read_image
from app.services.scam_dna_extractor import extract_scam_dna

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["community"])
SESSION_COOKIE = "cyberchino_demo_session"


def _profiles(settings: Settings) -> dict[str, dict[str, str]]:
    return {
        settings.demo_aayush_username: {"username": settings.demo_aayush_username, "display_name": "Aayush"},
        settings.demo_sakshyam_username: {"username": settings.demo_sakshyam_username, "display_name": "Sakshyam"},
        settings.demo_sujal_username: {"username": settings.demo_sujal_username, "display_name": "Sujal"},
    }


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _sign_session(username: str, settings: Settings) -> str:
    payload = json.dumps({"sub": username, "exp": int(time.time()) + settings.demo_session_ttl_seconds}, separators=(",", ":")).encode()
    encoded = _b64(payload)
    signature = hmac.new(settings.demo_session_secret.get_secret_value().encode(), encoded.encode(), hashlib.sha256).digest()
    return f"{encoded}.{_b64(signature)}"


def _read_session(token: str | None, settings: Settings) -> str | None:
    if not settings.demo_mode or not token or len(token) > 2048:
        return None
    try:
        encoded, provided_signature = token.split(".", 1)
        expected = hmac.new(settings.demo_session_secret.get_secret_value().encode(), encoded.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64(provided_signature)):
            return None
        payload = json.loads(_unb64(encoded))
        username = payload["sub"]
        if not isinstance(username, str) or payload["exp"] <= int(time.time()):
            return None
        if username not in _profiles(settings):
            return None
        return username
    except (ValueError, TypeError, KeyError, UnicodeDecodeError, binascii.Error, json.JSONDecodeError):
        return None


def require_demo_user(request: Request, settings: Annotated[Settings, Depends(get_settings)]) -> str:
    username = _read_session(request.cookies.get(SESSION_COOKIE), settings)
    if username is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sign in to continue.")
    return username


def _serialize_report(report: ScamReport, *, include_evidence: bool = True) -> dict[str, Any]:
    """Serialize only non-sensitive report fields; never expose internal reporter attribution."""
    attachments = []
    if include_evidence and isinstance(report.evidence_metadata, dict):
        raw_files = report.evidence_metadata.get("files", [])
        if isinstance(raw_files, list):
            attachments = [
                {
                    "filename": f.get("stored_name"),
                    "display_name": f.get("display_name"),
                    "content_type": f.get("content_type"),
                    "size_bytes": f.get("size_bytes"),
                }
                for f in raw_files
                if isinstance(f, dict) and f.get("stored_name")
            ]
    return {
        "id": str(report.id),
        "title": report.title,
        "scam_type": report.scam_type,
        "platform": report.platform or "",
        "district": report.district or "",
        "incident_date": report.incident_date or "",
        "description": report.description,
        "status": report.status,
        "evidence_count": len(attachments),
        "attachments": attachments,
        "created_at": report.created_at.isoformat() if report.created_at else "",
    }


def _clean_text(value: object) -> object:
    if not isinstance(value, str):
        return value
    cleaned = value.replace("\x00", "").strip()
    return cleaned


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=1, max_length=200)


class CommunityReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=5, max_length=160)
    scam_type: str = Field(min_length=2, max_length=80)
    platform: str = Field(min_length=2, max_length=80)
    district: str = Field(min_length=2, max_length=100)
    description: str = Field(min_length=20, max_length=3000)

    @field_validator("title", "scam_type", "platform", "district", "description", mode="before")
    @classmethod
    def sanitize_text(cls, value: object) -> object:
        return _clean_text(value)


@router.post("/demo/login")
def demo_login(body: LoginRequest, response: Response, settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, Any]:
    if not settings.demo_mode:
        raise HTTPException(status_code=503, detail="Account sign-in is currently disabled.")
    credential_map = {
        settings.demo_aayush_username: settings.demo_aayush_password.get_secret_value(),
        settings.demo_sakshyam_username: settings.demo_sakshyam_password.get_secret_value(),
        settings.demo_sujal_username: settings.demo_sujal_password.get_secret_value(),
    }
    expected_password = credential_map.get(body.username)
    if expected_password is None or not hmac.compare_digest(body.password, expected_password):
        raise HTTPException(status_code=401, detail="Username or password is incorrect.")
    response.set_cookie(
        SESSION_COOKIE, _sign_session(body.username, settings), max_age=settings.demo_session_ttl_seconds,
        httponly=True, secure=settings.app_environment.lower() == "production", samesite="lax", path="/",
    )
    return {"user": _profiles(settings)[body.username], "demo_mode": True}


@router.get("/demo/session")
def demo_session(request: Request, settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, Any]:
    username = _read_session(request.cookies.get(SESSION_COOKIE), settings)
    return {"user": _profiles(settings).get(username) if username else None, "demo_mode": settings.demo_mode}


@router.post("/demo/logout")
def demo_logout(response: Response, settings: Annotated[Settings, Depends(get_settings)]) -> dict[str, bool]:
    response.delete_cookie(
        SESSION_COOKIE, httponly=True, secure=settings.app_environment.lower() == "production",
        samesite="lax", path="/",
    )
    return {"logged_out": True}


@router.get("/demo/dashboard")
def demo_dashboard(
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        rows = db.scalars(
            select(ScamReport)
            .where(ScamReport.reporter_username == username)
            .order_by(ScamReport.created_at.desc())
        ).all()
        analysis_rows = db.scalars(
            select(AnalysisRecord)
            .where(AnalysisRecord.owner_username == username)
            .order_by(AnalysisRecord.created_at.desc())
            .limit(50)
        ).all()
    except SQLAlchemyError:
        logger.exception("Failed to load dashboard data for user=%s", username)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database storage is temporarily unavailable.",
        )

    reports = [_serialize_report(row) for row in rows]
    analyses = [
        {
            "id": str(a.id),
            "type": a.analysis_type,
            "label": a.input_summary,
            "status": f"{a.status} · {a.risk_level}",
            "created_at": a.created_at.strftime("%Y-%m-%d") if a.created_at else "",
        }
        for a in analysis_rows
    ]
    return {
        "demo_mode": False,
        "data_notice": "Reports and resource analyses are stored in Supabase PostgreSQL and isolated to your account.",
        "profile": {"username": username},
        "overview": {
            "analysis_count": len(analyses),
            "submitted_report_count": len(reports),
            "saved_count": 0,
        },
        "analyses": analyses,
        "reports": reports,
        "saved": [],
        "activity": [
            *[f"Submitted report: {r['title']} ({r['status']})" for r in reports[:3]],
            *[f"Ran {a['type']} analysis: {a['label']}" for a in analyses[:3]],
        ],
    }


@router.get("/community/reports/public")
def public_reviewed_reports(
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Return ONLY approved/reviewed genuine reports with sensitive details redacted."""
    try:
        total = db.scalar(
            select(func.count()).select_from(ScamReport).where(ScamReport.status == "reviewed")
        ) or 0
        rows = db.scalars(
            select(ScamReport)
            .where(ScamReport.status == "reviewed")
            .order_by(ScamReport.created_at.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    except SQLAlchemyError:
        logger.exception("Failed to query public reviewed reports")
        raise HTTPException(status_code=503, detail="Community reports are temporarily unavailable.")

    return {
        "reports": [_serialize_report(row, include_evidence=False) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(rows) < total,
        "notice": (
            "Showing approved genuine community reports only. Pending and rejected reports remain private."
            if total
            else "No approved genuine community reports are published yet."
        ),
    }


@router.get("/community/reports/{report_id}/evidence/{stored_name}")
def download_private_evidence(
    report_id: str,
    stored_name: str,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> FileResponse:
    """Serve private uploaded evidence ONLY to the report owner."""
    try:
        rid = __import__("uuid").UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")

    report = db.scalar(
        select(ScamReport).where(ScamReport.id == rid, ScamReport.reporter_username == username)
    )
    if report is None:
        raise HTTPException(status_code=404, detail="Evidence not found.")

    files = (report.evidence_metadata or {}).get("files", [])
    match = next((f for f in files if isinstance(f, dict) and f.get("stored_name") == stored_name), None)
    if match is None:
        raise HTTPException(status_code=404, detail="Evidence not found.")

    path = resolve_private_evidence(stored_name)
    if path is None:
        raise HTTPException(status_code=404, detail="Evidence file unavailable.")

    return FileResponse(path, media_type=match.get("content_type", "application/octet-stream"), filename=match.get("display_name", "evidence"))


@router.post("/community/reports/with-evidence", status_code=status.HTTP_201_CREATED)
async def submit_community_report_with_evidence(
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
    title: Annotated[str, Form(min_length=5, max_length=160)],
    scam_type: Annotated[str, Form(min_length=2, max_length=80)],
    platform: Annotated[str, Form(min_length=2, max_length=80)],
    district: Annotated[str, Form(min_length=2, max_length=100)],
    description: Annotated[str, Form(min_length=20, max_length=3000)],
    incident_date: Annotated[str, Form()] = "",
    suspicious_url: Annotated[str, Form()] = "",
    suspicious_phone: Annotated[str, Form()] = "",
    suspicious_email: Annotated[str, Form()] = "",
    suspicious_payment_id: Annotated[str, Form()] = "",
    files: Annotated[list[UploadFile], File()] = [],
) -> dict[str, Any]:
    """Authenticated multipart submission with validated image attachments stored privately."""
    saved_files: list[dict[str, Any]] = []
    if len(files) > 4:
        raise HTTPException(status_code=400, detail="Maximum 4 image attachments allowed per report.")

    for upload in files:
        if not upload.filename:
            continue
        try:
            data, ext, content_type = await validate_and_read_image(upload)
            saved_files.append(save_private_evidence(data, ext, content_type, upload.filename))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    identifiers = {
        "domains": [suspicious_url.strip()] if suspicious_url.strip() else [],
        "phones": [suspicious_phone.strip()] if suspicious_phone.strip() else [],
        "emails": [suspicious_email.strip()] if suspicious_email.strip() else [],
        "payment_ids": [suspicious_payment_id.strip()] if suspicious_payment_id.strip() else [],
    }

    report = ScamReport(
        reporter_username=username,
        title=title.replace("\x00", "").strip(),
        scam_type=scam_type.replace("\x00", "").strip(),
        platform=platform.replace("\x00", "").strip(),
        district=district.replace("\x00", "").strip(),
        incident_date=incident_date.strip()[:32] or None,
        description=description.replace("\x00", "").strip(),
        suspicious_identifiers=identifiers,
        evidence_metadata={"files": saved_files} if saved_files else {},
        status="pending",
    )
    try:
        db.add(report)
        db.flush()
        extracted = extract_scam_dna(
            title=report.title,
            scam_type=report.scam_type,
            platform=report.platform,
            description=report.description,
            suspicious_identifiers=identifiers,
        )
        db.add(
            ScamDNA(
                report_id=report.id,
                category=extracted["category"],
                target_audience=extracted["target_audience"],
                impersonation_type=extracted["impersonation_type"],
                manipulation_tactics=extracted["manipulation_tactics"],
                extracted_indicators=extracted["extracted_indicators"],
                language=extracted["language"],
                extraction_version=extracted["extraction_version"],
            )
        )
        db.commit()
        db.refresh(report)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to save report with evidence for user=%s", username)
        raise HTTPException(status_code=503, detail="Could not save your report right now.")

    return {
        "report": _serialize_report(report),
        "message": "Report and evidence received. It is pending review and stays private until approved.",
    }


@router.get("/community/reports/my")
def my_community_reports(
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    try:
        total = db.scalar(
            select(func.count()).select_from(ScamReport).where(ScamReport.reporter_username == username)
        ) or 0
        rows = db.scalars(
            select(ScamReport)
            .where(ScamReport.reporter_username == username)
            .order_by(ScamReport.created_at.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    except SQLAlchemyError:
        logger.exception("Failed to query personal reports for user=%s", username)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Report storage is temporarily unavailable.",
        )

    return {
        "reports": [_serialize_report(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(rows) < total,
        "notice": "New submissions remain private and pending review. No reviewed public reports are currently available.",
    }


@router.get("/community/reports")
def community_reports(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    username = _read_session(request.cookies.get(SESSION_COOKIE), settings)
    if not username:
        return {
            "demo_mode": settings.demo_mode,
            "notice": "Sign in to view your submitted reports. No reviewed public reports are currently available.",
            "reports": [],
        }
    try:
        rows = db.scalars(
            select(ScamReport)
            .where(ScamReport.reporter_username == username)
            .order_by(ScamReport.created_at.desc())
            .limit(100)
        ).all()
    except SQLAlchemyError:
        logger.exception("Failed to load reports for user=%s", username)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Report storage is temporarily unavailable.",
        )
    return {
        "demo_mode": settings.demo_mode,
        "notice": "New submissions remain private and pending review. No reviewed public reports are currently available.",
        "reports": [_serialize_report(row) for row in rows],
    }


@router.post("/community/reports", status_code=status.HTTP_201_CREATED)
def submit_community_report(
    body: CommunityReportRequest,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    report = ScamReport(
        reporter_username=username,
        title=body.title,
        scam_type=body.scam_type,
        platform=body.platform,
        district=body.district,
        description=body.description,
        suspicious_identifiers={},
        evidence_metadata={},
        # Moderation status is always assigned server-side.
        status="pending",
    )
    try:
        db.add(report)
        db.flush()
        extracted = extract_scam_dna(
            title=report.title,
            scam_type=report.scam_type,
            platform=report.platform,
            description=report.description,
            suspicious_identifiers=report.suspicious_identifiers or {},
        )
        dna_row = ScamDNA(
            report_id=report.id,
            category=extracted["category"],
            target_audience=extracted["target_audience"],
            impersonation_type=extracted["impersonation_type"],
            manipulation_tactics=extracted["manipulation_tactics"],
            extracted_indicators=extracted["extracted_indicators"],
            language=extracted["language"],
            extraction_version=extracted["extraction_version"],
        )
        db.add(dna_row)
        db.commit()
        db.refresh(report)
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to persist community report for user=%s", username)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not save your report right now. Please try again shortly.",
        )

    indicators = extracted["extracted_indicators"]
    return {
        "report": _serialize_report(report),
        "dna_summary": {
            "category": extracted["category"],
            "language": extracted["language"],
            "target_audience": extracted["target_audience"],
            "impersonation_type": extracted["impersonation_type"],
            "manipulation_tactics": extracted["manipulation_tactics"],
            "identifier_counts": {
                "phones": len(indicators["phones"]),
                "domains": len(indicators["domains"]),
                "emails": len(indicators["emails"]),
                "payment_ids": len(indicators["payment_ids"]),
            },
            "graph_url": f"/api/scam-dna/graph/{report.id}",
        },
        "message": "Report received and Scam DNA extracted. It is pending review and is not a public warning.",
    }
