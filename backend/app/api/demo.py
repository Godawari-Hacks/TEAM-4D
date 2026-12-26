"""Authenticated account sessions and immediate-publish community social feed."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import (
    AnalysisRecord,
    CommunityAbuseFlag,
    CommunityComment,
    CommunityReaction,
    ReportReview,
    SavedResult,
    ScamDNA,
    ScamReport,
)
from app.db.session import get_db
from app.services.image_security import resolve_private_evidence, save_private_evidence, validate_and_read_image
from app.services.scam_dna_extractor import extract_scam_dna
from app.services.scam_dna_matcher import DnaRecord, build_dna_graph

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["community"])
SESSION_COOKIE = "cyberchino_demo_session"
_PUBLISHED_STATUSES = ("published", "reviewed")

_OTP_LINE_RE = re.compile(r"\b(?:otp|pin|mpin|cvv|passcode|password)\s*[:=\-#]?\s*\d{4,8}\b", re.IGNORECASE)
_LONG_ACCT_RE = re.compile(r"\b\d{12,19}\b")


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


def _redact_sensitive_text(text: str | None) -> str:
    """Redact accidental OTPs, PINs, or long bank/card numbers before public display."""
    if not text:
        return ""
    cleaned = _OTP_LINE_RE.sub("[REDACTED-SENSITIVE-CODE]", text)
    cleaned = _LONG_ACCT_RE.sub("[REDACTED-ACCOUNT-NUMBER]", cleaned)
    return cleaned


def _public_reporter_alias(username: str | None, report_id: uuid.UUID) -> tuple[str, str]:
    """Return a privacy-preserving display label and initials without leaking raw private info."""
    if not username:
        short = str(report_id).split("-")[0].upper()[:4]
        return f"Community Member #{short}", "CM"
    masked = f"{username[:2]}***" if len(username) > 2 else "Member"
    return f"Member ({masked})", username[:2].upper()


def _serialize_report(
    report: ScamReport,
    *,
    reaction_count: int = 0,
    comment_count: int = 0,
    user_reacted: bool = False,
    flag_count: int = 0,
    viewer_username: str | None = None,
    redact_public: bool = False,
) -> dict[str, Any]:
    """Serialize report safely; never expose private reporter credentials or raw storage paths."""
    is_owner = bool(viewer_username and report.reporter_username == viewer_username)
    raw_files = (report.evidence_metadata or {}).get("files", []) if isinstance(report.evidence_metadata, dict) else []
    attachments = []
    for f in raw_files:
        if not isinstance(f, dict) or not f.get("stored_name"):
            continue
        stored = f["stored_name"]
        # Use secure API preview URL; never expose filesystem paths or storage credentials.
        preview_path = (
            f"/api/community/reports/{report.id}/media/{stored}"
            if report.status in _PUBLISHED_STATUSES
            else f"/api/community/reports/{report.id}/evidence/{stored}"
        )
        attachments.append({
            "filename": stored,
            "display_name": f.get("display_name", "screenshot"),
            "content_type": f.get("content_type", "image/png"),
            "size_bytes": f.get("size_bytes", 0),
            "preview_url": preview_path,
        })

    alias, initials = _public_reporter_alias(report.reporter_username, report.id)
    description = _redact_sensitive_text(report.description) if redact_public else report.description
    suspicious_msg = _redact_sensitive_text(report.suspicious_message) if redact_public else (report.suspicious_message or "")

    # Only return non-sensitive suspicious identifiers summary
    raw_ids = report.suspicious_identifiers or {}
    indicators_preview = {
        "urls": list(raw_ids.get("domains", [])) if isinstance(raw_ids.get("domains"), list) else [],
        "phones": list(raw_ids.get("phones", [])) if isinstance(raw_ids.get("phones"), list) else [],
        "emails": list(raw_ids.get("emails", [])) if isinstance(raw_ids.get("emails"), list) else [],
        "payment_ids": list(raw_ids.get("payment_ids", [])) if isinstance(raw_ids.get("payment_ids"), list) else [],
    }

    return {
        "id": str(report.id),
        "title": report.title,
        "scam_type": report.scam_type,
        "platform": report.platform or "",
        "district": report.district or "",
        "incident_date": report.incident_date or "",
        "description": description,
        "suspicious_message": suspicious_msg,
        "additional_context": report.additional_context or "",
        "suspicious_identifiers": indicators_preview,
        "status": report.status,
        "verification_label": "COMMUNITY SUBMITTED — UNVERIFIED",
        "reporter_alias": alias,
        "reporter_initials": initials,
        "is_owner": is_owner,
        "evidence_count": len(attachments),
        "attachments": attachments,
        "helpful_count": reaction_count,
        "comment_count": comment_count,
        "user_reacted": user_reacted,
        "flag_count": flag_count,
        "created_at": report.created_at.isoformat() if report.created_at else "",
    }


def _enrich_reports(db: Session, rows: list[ScamReport], viewer: str | None, *, redact_public: bool) -> list[dict[str, Any]]:
    if not rows:
        return []
    ids = [r.id for r in rows]
    react_counts = dict(
        db.execute(
            select(CommunityReaction.report_id, func.count())
            .where(CommunityReaction.report_id.in_(ids))
            .group_by(CommunityReaction.report_id)
        ).all()
    )
    comment_counts = dict(
        db.execute(
            select(CommunityComment.report_id, func.count())
            .where(CommunityComment.report_id.in_(ids))
            .group_by(CommunityComment.report_id)
        ).all()
    )
    flag_counts = dict(
        db.execute(
            select(CommunityAbuseFlag.report_id, func.count())
            .where(CommunityAbuseFlag.report_id.in_(ids))
            .group_by(CommunityAbuseFlag.report_id)
        ).all()
    )
    user_reacted_ids: set[uuid.UUID] = set()
    if viewer:
        user_reacted_ids = set(
            db.scalars(
                select(CommunityReaction.report_id).where(
                    CommunityReaction.report_id.in_(ids),
                    CommunityReaction.username == viewer,
                )
            ).all()
        )
    return [
        _serialize_report(
            r,
            reaction_count=int(react_counts.get(r.id, 0)),
            comment_count=int(comment_counts.get(r.id, 0)),
            user_reacted=r.id in user_reacted_ids,
            flag_count=int(flag_counts.get(r.id, 0)),
            viewer_username=viewer,
            redact_public=redact_public,
        )
        for r in rows
    ]


def _clean_text(value: object) -> object:
    if not isinstance(value, str):
        return value
    return value.replace("\x00", "").strip()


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
    suspicious_message: str = Field(default="", max_length=2000)
    additional_context: str = Field(default="", max_length=1000)

    @field_validator("title", "scam_type", "platform", "district", "description", "suspicious_message", "additional_context", mode="before")
    @classmethod
    def sanitize_text(cls, value: object) -> object:
        return _clean_text(value)


class CommentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: str = Field(min_length=2, max_length=800)

    @field_validator("body", mode="before")
    @classmethod
    def sanitize_body(cls, value: object) -> object:
        return _clean_text(value)


class FlagRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=4, max_length=200)

    @field_validator("reason", mode="before")
    @classmethod
    def sanitize_reason(cls, value: object) -> object:
        return _clean_text(value)


def _check_duplicate_and_rate_limit(db: Session, username: str, title: str, description: str) -> str:
    content_hash = hashlib.sha256(f"{username}|{title.lower()}|{description.lower()}".encode("utf-8")).hexdigest()
    recent_cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    duplicate = db.scalar(
        select(ScamReport.id).where(
            ScamReport.content_hash == content_hash,
            ScamReport.created_at >= recent_cutoff,
        )
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A duplicate report with the same title and description was already submitted recently.",
        )

    burst_cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)
    recent_count = db.scalar(
        select(func.count()).select_from(ScamReport).where(
            ScamReport.reporter_username == username,
            ScamReport.created_at >= burst_cutoff,
        )
    ) or 0
    if recent_count >= 5:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many reports submitted in a short period. Please wait a few minutes.",
        )
    return content_hash


def _save_report_and_dna(
    db: Session,
    *,
    username: str,
    title: str,
    scam_type: str,
    platform: str,
    district: str,
    description: str,
    suspicious_message: str,
    additional_context: str,
    incident_date: str | None,
    identifiers: dict[str, Any],
    saved_files: list[dict[str, Any]],
) -> tuple[ScamReport, dict[str, Any], dict[str, Any]]:
    content_hash = _check_duplicate_and_rate_limit(db, username, title, description)

    report = ScamReport(
        reporter_username=username,
        title=title,
        scam_type=scam_type,
        platform=platform,
        district=district,
        incident_date=incident_date,
        description=description,
        suspicious_message=suspicious_message or None,
        additional_context=additional_context or None,
        content_hash=content_hash,
        suspicious_identifiers=identifiers,
        evidence_metadata={"files": saved_files} if saved_files else {},
        # Published immediately with COMMUNITY SUBMITTED — UNVERIFIED label.
        status="published",
    )
    db.add(report)
    db.flush()

    combined_text = "\n".join(p for p in (description, suspicious_message, additional_context) if p)
    extracted = extract_scam_dna(
        title=report.title,
        scam_type=report.scam_type,
        platform=report.platform,
        description=combined_text,
        suspicious_identifiers=identifiers,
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

    # Compare immediately against existing published Scam DNA records
    existing_rows = db.execute(
        select(ScamReport, ScamDNA)
        .join(ScamDNA, ScamDNA.report_id == ScamReport.id)
        .where(ScamReport.status.in_(_PUBLISHED_STATUSES), ScamReport.id != report.id)
    ).all()
    pool = [
        DnaRecord(
            id=str(r.id),
            code=f"RPT-{str(r.id).split('-')[0].upper()[:6]}",
            title=r.title,
            category=d.category,
            platform=r.platform or "Other",
            district=r.district or "Unspecified",
            incident_date=r.created_at.strftime("%Y-%m-%d") if r.created_at else "",
            language=d.language or "English",
            target_audience=d.target_audience or "general_public",
            impersonation_type=d.impersonation_type,
            manipulation_tactics=tuple(str(t) for t in (d.manipulation_tactics or [])),
            extracted_indicators=dict(d.extracted_indicators or {}),
            is_demo=False,
            summary="",
        )
        for r, d in existing_rows
    ]
    target = DnaRecord(
        id=str(report.id),
        code=f"RPT-{str(report.id).split('-')[0].upper()[:6]}",
        title=report.title,
        category=extracted["category"],
        platform=report.platform or "Other",
        district=report.district or "Unspecified",
        incident_date="",
        language=extracted["language"],
        target_audience=extracted["target_audience"],
        impersonation_type=extracted["impersonation_type"],
        manipulation_tactics=tuple(extracted["manipulation_tactics"]),
        extracted_indicators=extracted["extracted_indicators"],
        is_demo=False,
        summary="",
    )
    graph = build_dna_graph(target, pool, dataset="genuine", include_cross_links=False)

    db.commit()
    db.refresh(report)
    return report, extracted, graph["summary"]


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
        raise HTTPException(status_code=503, detail="Database storage is temporarily unavailable.")

    reports = _enrich_reports(db, rows, username, redact_public=False)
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
        "data_notice": "Reports and resource analyses are stored in Supabase PostgreSQL. Community posts are published immediately as unverified community reports.",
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
            *[f"Shared community report: {r['title']}" for r in reports[:3]],
            *[f"Ran {a['type']} analysis: {a['label']}" for a in analyses[:3]],
        ],
    }


@router.get("/community/stats")
def community_stats(db: Annotated[Session, Depends(get_db)]) -> dict[str, Any]:
    """Return real database counts only for the Community right sidebar."""
    try:
        total_reports = db.scalar(
            select(func.count()).select_from(ScamReport).where(ScamReport.status.in_(_PUBLISHED_STATUSES))
        ) or 0
        total_helpful = db.scalar(select(func.count()).select_from(CommunityReaction)) or 0
        total_comments = db.scalar(select(func.count()).select_from(CommunityComment)) or 0
        category_rows = db.execute(
            select(ScamReport.scam_type, func.count())
            .where(ScamReport.status.in_(_PUBLISHED_STATUSES))
            .group_by(ScamReport.scam_type)
            .order_by(func.count().desc())
        ).all()
    except SQLAlchemyError:
        logger.exception("Failed to load community stats")
        raise HTTPException(status_code=503, detail="Community statistics are temporarily unavailable.")

    return {
        "total_reports": int(total_reports),
        "total_helpful": int(total_helpful),
        "total_comments": int(total_comments),
        "categories": [{"name": name, "count": int(cnt)} for name, cnt in category_rows],
    }


@router.get("/community/reports/public")
def public_community_feed(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db: Annotated[Session, Depends(get_db)],
    limit: int = Query(default=20, ge=1, le=50),
    offset: int = Query(default=0, ge=0),
    category: str = Query(default="all", max_length=80),
    q: str = Query(default="", max_length=120),
) -> dict[str, Any]:
    """Public social feed of immediately published genuine reports (PII redacted)."""
    viewer = _read_session(request.cookies.get(SESSION_COOKIE), settings)
    try:
        stmt = select(ScamReport).where(ScamReport.status.in_(_PUBLISHED_STATUSES))
        count_stmt = select(func.count()).select_from(ScamReport).where(ScamReport.status.in_(_PUBLISHED_STATUSES))

        if category and category != "all":
            stmt = stmt.where(ScamReport.scam_type == category)
            count_stmt = count_stmt.where(ScamReport.scam_type == category)
        if q.strip():
            like = f"%{q.strip()}%"
            cond = (
                ScamReport.title.ilike(like)
                | ScamReport.description.ilike(like)
                | ScamReport.district.ilike(like)
                | ScamReport.platform.ilike(like)
            )
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)

        total = db.scalar(count_stmt) or 0
        rows = db.scalars(stmt.order_by(ScamReport.created_at.desc()).offset(offset).limit(limit)).all()
        reports = _enrich_reports(db, rows, viewer, redact_public=True)
    except SQLAlchemyError:
        logger.exception("Failed to query public community feed")
        raise HTTPException(status_code=503, detail="Community feed is temporarily unavailable.")

    return {
        "reports": reports,
        "total": int(total),
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(rows) < int(total),
        "notice": "All posts are COMMUNITY SUBMITTED — UNVERIFIED. Personal OTPs and account numbers are redacted where detected.",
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
        reports = _enrich_reports(db, rows, username, redact_public=False)
    except SQLAlchemyError:
        logger.exception("Failed to query personal reports for user=%s", username)
        raise HTTPException(status_code=503, detail="Report storage is temporarily unavailable.")

    return {
        "reports": reports,
        "total": int(total),
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(rows) < int(total),
        "notice": "Your submitted reports are published to the community feed as COMMUNITY SUBMITTED — UNVERIFIED.",
    }


@router.get("/community/reports")
def community_reports(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    return public_community_feed(request=request, settings=settings, db=db, limit=50, offset=0)


@router.get("/community/reports/{report_id}/media/{stored_name}")
def view_published_report_media(
    report_id: str,
    stored_name: str,
    db: Annotated[Session, Depends(get_db)],
) -> FileResponse:
    """Secure media proxy for published community report screenshots (never exposes storage paths/keys)."""
    try:
        rid = uuid.UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")

    report = db.scalar(
        select(ScamReport).where(ScamReport.id == rid, ScamReport.status.in_(_PUBLISHED_STATUSES))
    )
    if report is None:
        raise HTTPException(status_code=404, detail="Media not found.")

    files = (report.evidence_metadata or {}).get("files", [])
    match = next((f for f in files if isinstance(f, dict) and f.get("stored_name") == stored_name), None)
    if match is None:
        raise HTTPException(status_code=404, detail="Media not found.")

    path = resolve_private_evidence(stored_name)
    if path is None:
        raise HTTPException(status_code=404, detail="Media file unavailable.")

    return FileResponse(
        path,
        media_type=match.get("content_type", "image/png"),
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=300"},
    )


@router.get("/community/reports/{report_id}/evidence/{stored_name}")
def download_private_evidence(
    report_id: str,
    stored_name: str,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> FileResponse:
    """Serve non-published evidence ONLY to the report owner."""
    try:
        rid = uuid.UUID(report_id)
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

    return FileResponse(
        path,
        media_type=match.get("content_type", "application/octet-stream"),
        filename=match.get("display_name", "evidence"),
        headers={"X-Content-Type-Options": "nosniff"},
    )


@router.post("/community/reports", status_code=status.HTTP_201_CREATED)
def submit_community_report(
    body: CommunityReportRequest,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        report, extracted, graph_summary = _save_report_and_dna(
            db,
            username=username,
            title=body.title,
            scam_type=body.scam_type,
            platform=body.platform,
            district=body.district,
            description=body.description,
            suspicious_message=body.suspicious_message,
            additional_context=body.additional_context,
            incident_date=None,
            identifiers={},
            saved_files=[],
        )
    except HTTPException:
        raise
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to persist community report for user=%s", username)
        raise HTTPException(status_code=503, detail="Could not save your report right now.")

    return {
        "report": _serialize_report(report, viewer_username=username, redact_public=True),
        "dna_summary": {
            "category": extracted["category"],
            "connected_reports": graph_summary["connected_reports"],
            "exact_edges": graph_summary["exact_edges"],
        },
        "message": "Report published to the community feed (COMMUNITY SUBMITTED — UNVERIFIED) and added to Scam DNA.",
    }


@router.post("/community/reports/with-evidence", status_code=status.HTTP_201_CREATED)
async def submit_community_report_with_evidence(
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
    title: Annotated[str, Form(min_length=5, max_length=160)],
    scam_type: Annotated[str, Form(min_length=2, max_length=80)],
    platform: Annotated[str, Form(min_length=2, max_length=80)],
    district: Annotated[str, Form(min_length=2, max_length=100)],
    description: Annotated[str, Form(min_length=20, max_length=3000)],
    suspicious_message: Annotated[str, Form(max_length=2000)] = "",
    additional_context: Annotated[str, Form(max_length=1000)] = "",
    incident_date: Annotated[str, Form()] = "",
    suspicious_url: Annotated[str, Form()] = "",
    suspicious_phone: Annotated[str, Form()] = "",
    suspicious_email: Annotated[str, Form()] = "",
    suspicious_payment_id: Annotated[str, Form()] = "",
    files: Annotated[list[UploadFile], File()] = [],
) -> dict[str, Any]:
    """Authenticated multipart submission — publishes immediately with private evidence storage."""
    if len(files) > 4:
        raise HTTPException(status_code=400, detail="Maximum 4 screenshot attachments allowed per report.")

    saved_files: list[dict[str, Any]] = []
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

    try:
        report, extracted, graph_summary = _save_report_and_dna(
            db,
            username=username,
            title=title.replace("\x00", "").strip(),
            scam_type=scam_type.replace("\x00", "").strip(),
            platform=platform.replace("\x00", "").strip(),
            district=district.replace("\x00", "").strip(),
            description=description.replace("\x00", "").strip(),
            suspicious_message=suspicious_message.replace("\x00", "").strip(),
            additional_context=additional_context.replace("\x00", "").strip(),
            incident_date=incident_date.strip()[:32] or None,
            identifiers=identifiers,
            saved_files=saved_files,
        )
    except HTTPException:
        raise
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to save report with evidence for user=%s", username)
        raise HTTPException(status_code=503, detail="Could not save your report right now.")

    return {
        "report": _serialize_report(report, viewer_username=username, redact_public=True),
        "dna_summary": {
            "category": extracted["category"],
            "connected_reports": graph_summary["connected_reports"],
            "exact_edges": graph_summary["exact_edges"],
        },
        "message": "Report published to the community feed (COMMUNITY SUBMITTED — UNVERIFIED) and added to Scam DNA.",
    }


@router.post("/community/reports/{report_id}/react")
def toggle_helpful_reaction(
    report_id: str,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Toggle helpful reaction for the authenticated user on a published post."""
    try:
        rid = uuid.UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")

    report = db.scalar(select(ScamReport).where(ScamReport.id == rid, ScamReport.status.in_(_PUBLISHED_STATUSES)))
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    existing = db.scalar(
        select(CommunityReaction).where(CommunityReaction.report_id == rid, CommunityReaction.username == username)
    )
    if existing is not None:
        db.delete(existing)
        reacted = False
    else:
        db.add(CommunityReaction(report_id=rid, username=username, reaction_type="helpful"))
        reacted = True
    db.commit()

    total = db.scalar(select(func.count()).select_from(CommunityReaction).where(CommunityReaction.report_id == rid)) or 0
    return {"report_id": report_id, "helpful_count": int(total), "user_reacted": reacted}


@router.get("/community/reports/{report_id}/comments")
def list_report_comments(
    report_id: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        rid = uuid.UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")

    viewer = _read_session(request.cookies.get(SESSION_COOKIE), settings)
    report = db.scalar(select(ScamReport).where(ScamReport.id == rid))
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    rows = db.scalars(
        select(CommunityComment)
        .where(CommunityComment.report_id == rid)
        .order_by(CommunityComment.created_at.asc())
        .limit(100)
    ).all()
    is_post_owner = bool(viewer and report.reporter_username == viewer)
    return {
        "comments": [
            {
                "id": str(c.id),
                "author_alias": f"Member ({c.author_username[:2]}***)" if len(c.author_username) > 2 else "Member",
                "author_initials": c.author_username[:2].upper(),
                "body": _redact_sensitive_text(c.body),
                "can_delete": bool(viewer and (c.author_username == viewer or is_post_owner)),
                "created_at": c.created_at.isoformat() if c.created_at else "",
            }
            for c in rows
        ]
    }


@router.post("/community/reports/{report_id}/comments", status_code=status.HTTP_201_CREATED)
def add_report_comment(
    report_id: str,
    body: CommentRequest,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        rid = uuid.UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")

    report = db.scalar(select(ScamReport).where(ScamReport.id == rid, ScamReport.status.in_(_PUBLISHED_STATUSES)))
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    comment = CommunityComment(report_id=rid, author_username=username, body=body.body)
    db.add(comment)
    db.commit()
    db.refresh(comment)
    total = db.scalar(select(func.count()).select_from(CommunityComment).where(CommunityComment.report_id == rid)) or 0

    return {
        "comment": {
            "id": str(comment.id),
            "author_alias": f"Member ({username[:2]}***)" if len(username) > 2 else "Member",
            "author_initials": username[:2].upper(),
            "body": _redact_sensitive_text(comment.body),
            "can_delete": True,
            "created_at": comment.created_at.isoformat() if comment.created_at else "",
        },
        "comment_count": int(total),
    }


@router.delete("/community/reports/{report_id}/comments/{comment_id}")
def delete_report_comment(
    report_id: str,
    comment_id: str,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Delete a comment if the authenticated user is the comment author OR the post owner."""
    try:
        rid = uuid.UUID(report_id)
        cid = uuid.UUID(comment_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report or comment ID.")

    report = db.scalar(select(ScamReport).where(ScamReport.id == rid))
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    comment = db.scalar(
        select(CommunityComment).where(CommunityComment.id == cid, CommunityComment.report_id == rid)
    )
    if comment is None:
        raise HTTPException(status_code=404, detail="Comment not found.")

    if comment.author_username != username and report.reporter_username != username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to delete this comment.",
        )

    try:
        db.delete(comment)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to delete comment=%s", comment_id)
        raise HTTPException(status_code=503, detail="Could not delete comment right now.")

    total = db.scalar(select(func.count()).select_from(CommunityComment).where(CommunityComment.report_id == rid)) or 0
    return {"deleted": True, "comment_id": comment_id, "comment_count": int(total)}


@router.delete("/community/reports/{report_id}")
def delete_community_report(
    report_id: str,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    """Delete a community post and all associated DNA/reactions/comments/evidence (owner only)."""
    try:
        rid = uuid.UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")

    report = db.scalar(select(ScamReport).where(ScamReport.id == rid))
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    if report.reporter_username != username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only delete your own community posts.",
        )

    evidence_files = (
        [
            f.get("stored_name")
            for f in (report.evidence_metadata or {}).get("files", [])
            if isinstance(f, dict) and f.get("stored_name")
        ]
        if isinstance(report.evidence_metadata, dict)
        else []
    )

    try:
        # Remove dependent rows with RESTRICT FKs before deleting the report;
        # reactions, comments, and abuse flags cascade automatically.
        db.execute(delete(SavedResult).where(SavedResult.report_id == rid))
        db.execute(delete(ReportReview).where(ReportReview.report_id == rid))
        db.execute(delete(ScamDNA).where(ScamDNA.report_id == rid))
        db.delete(report)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Failed to delete report=%s for user=%s", report_id, username)
        raise HTTPException(status_code=503, detail="Could not delete report right now.")

    for stored_name in evidence_files:
        path = resolve_private_evidence(str(stored_name))
        if path is not None:
            path.unlink(missing_ok=True)

    return {"deleted": True, "report_id": report_id}


@router.post("/community/reports/{report_id}/flag", status_code=status.HTTP_201_CREATED)
def flag_inappropriate_report(
    report_id: str,
    body: FlagRequest,
    username: Annotated[str, Depends(require_demo_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    try:
        rid = uuid.UUID(report_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid report ID.")

    report = db.scalar(select(ScamReport).where(ScamReport.id == rid, ScamReport.status.in_(_PUBLISHED_STATUSES)))
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    try:
        db.add(CommunityAbuseFlag(report_id=rid, reporter_username=username, reason=body.reason))
        db.commit()
    except IntegrityError:
        db.rollback()
        return {"report_id": report_id, "flagged": True, "message": "You have already flagged this post for review."}

    return {"report_id": report_id, "flagged": True, "message": "Thank you. Abuse report recorded."}
