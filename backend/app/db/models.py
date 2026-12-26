"""Database models for user-owned records and moderated community reports."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    and_,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.mutable import MutableDict, MutableList
from sqlalchemy.orm import Mapped, foreign, mapped_column, relationship

from app.db.base import Base

# Supabase owns auth.users. Keep only its referenced column in separate metadata so
# SQLAlchemy can resolve the FK without treating the provider-owned table as ours.
_auth_metadata = MetaData()
_auth_users = Table("users", _auth_metadata, Column("id", Uuid(as_uuid=True), primary_key=True), schema="auth")


class Profile(Base):
    """Public profile keyed by the matching Supabase Auth user UUID."""

    __tablename__ = "profiles"
    __table_args__ = (
        CheckConstraint("role IN ('user', 'admin')", name="ck_profiles_role"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(_auth_users.c.id, name="fk_profiles_auth_user", ondelete="CASCADE"),
        primary_key=True,
    )
    full_name: Mapped[str | None] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'user'"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    analyses: Mapped[list[AnalysisRecord]] = relationship(
        back_populates="user", foreign_keys="AnalysisRecord.user_id", passive_deletes=True
    )
    scam_reports: Mapped[list[ScamReport]] = relationship(
        back_populates="reporter", foreign_keys="ScamReport.reporter_id", passive_deletes=True
    )
    deepfake_analyses: Mapped[list[DeepfakeAnalysis]] = relationship(
        back_populates="user", passive_deletes=True
    )
    saved_results: Mapped[list[SavedResult]] = relationship(back_populates="user", passive_deletes=True)
    report_reviews: Mapped[list[ReportReview]] = relationship(
        back_populates="reviewer", foreign_keys="ReportReview.reviewer_id", passive_deletes=True
    )


class AnalysisRecord(Base):
    """Private, user-owned analysis metadata and structured result."""

    __tablename__ = "analysis_records"
    __table_args__ = (
        CheckConstraint(
            "analysis_type IN ('url', 'qr', 'message', 'payment_screenshot')",
            name="ck_analysis_records_type",
        ),
        CheckConstraint(
            "risk_level IN ('unknown', 'low', 'medium', 'high', 'critical')",
            name="ck_analysis_records_risk_level",
        ),
        CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'failed')",
            name="ck_analysis_records_status",
        ),
        UniqueConstraint("id", "user_id", name="uq_analysis_records_id_user"),
        Index("ix_analysis_records_user_created", "user_id", "created_at"),
        Index("ix_analysis_records_owner_username_created", "owner_username", "created_at"),
        Index("ix_analysis_records_status_created", "status", "created_at"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.profiles.id", name="fk_analysis_records_user", ondelete="RESTRICT"),
        nullable=True,
    )
    # Used for session-authenticated backend accounts until Supabase Auth UUIDs are wired.
    owner_username: Mapped[str | None] = mapped_column(String(80))
    source_type: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default=text("'resource_analysis'")
    )
    extracted_indicators: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSONB), nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    analysis_type: Mapped[str] = mapped_column(String(32), nullable=False)
    input_summary: Mapped[str] = mapped_column(Text, nullable=False)
    result: Mapped[dict[str, Any] | list[Any] | None] = mapped_column(JSONB)
    risk_level: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'unknown'")
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'queued'"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    user: Mapped[Profile] = relationship(back_populates="analyses", foreign_keys=[user_id])
    saved_results: Mapped[list[SavedResult]] = relationship(
        back_populates="analysis", foreign_keys="SavedResult.analysis_id", passive_deletes=True
    )


class ScamReport(Base):
    """Community report with a moderation lifecycle and retained audit history."""

    __tablename__ = "scam_reports"
    __table_args__ = (
        CheckConstraint(
            "status IN ('published', 'pending', 'reviewed', 'rejected')", name="ck_scam_reports_status"
        ),
        Index("ix_scam_reports_status_created", "status", "created_at"),
        Index("ix_scam_reports_reporter_created", "reporter_id", "created_at"),
        Index("ix_scam_reports_reporter_username_created", "reporter_username", "created_at"),
        Index("ix_scam_reports_content_hash", "content_hash"),
        Index("ix_scam_reports_district", "district"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    reporter_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.profiles.id", name="fk_scam_reports_reporter", ondelete="SET NULL"),
    )
    # Used for session-authenticated backend accounts until Supabase Auth UUIDs are wired.
    reporter_username: Mapped[str | None] = mapped_column(String(80))
    scam_type: Mapped[str] = mapped_column(String(80), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    platform: Mapped[str | None] = mapped_column(String(120))
    suspicious_identifiers: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSONB), nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    district: Mapped[str | None] = mapped_column(String(120))
    incident_date: Mapped[str | None] = mapped_column(String(32))
    suspicious_message: Mapped[str | None] = mapped_column(Text)
    additional_context: Mapped[str | None] = mapped_column(Text)
    content_hash: Mapped[str | None] = mapped_column(String(64))
    # Metadata and storage object paths only; uploaded binary content belongs in object storage.
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSONB), nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'published'"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    reporter: Mapped[Profile | None] = relationship(
        back_populates="scam_reports", foreign_keys=[reporter_id]
    )
    scam_dna: Mapped[ScamDNA | None] = relationship(
        back_populates="report", uselist=False, passive_deletes=True
    )
    reviews: Mapped[list[ReportReview]] = relationship(back_populates="report", passive_deletes=True)
    saved_results: Mapped[list[SavedResult]] = relationship(
        back_populates="report", foreign_keys="SavedResult.report_id", passive_deletes=True
    )


class ScamDNA(Base):
    """Structured, versioned extraction associated one-to-one with a report."""

    __tablename__ = "scam_dna"
    __table_args__ = (
        CheckConstraint("category <> ''", name="ck_scam_dna_category_nonempty"),
        Index("ix_scam_dna_category", "category"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    report_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.scam_reports.id", name="fk_scam_dna_report", ondelete="RESTRICT"),
        nullable=False,
        unique=True,
    )
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    target_audience: Mapped[str | None] = mapped_column(String(200))
    impersonation_type: Mapped[str | None] = mapped_column(String(160))
    manipulation_tactics: Mapped[list[Any]] = mapped_column(
        MutableList.as_mutable(JSONB), nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    extracted_indicators: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSONB), nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    language: Mapped[str | None] = mapped_column(String(32))
    extraction_version: Mapped[str] = mapped_column(
        String(40), nullable=False, server_default=text("'v1'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    report: Mapped[ScamReport] = relationship(back_populates="scam_dna")


class ScamDnaDemoIncident(Base):
    """Clearly segregated synthetic demo incidents for Scam DNA graph demonstration."""

    __tablename__ = "scam_dna_demo_incidents"
    __table_args__ = (
        CheckConstraint("is_demo = true", name="ck_scam_dna_demo_is_demo_true"),
        CheckConstraint("category <> ''", name="ck_scam_dna_demo_category_nonempty"),
        Index("ix_scam_dna_demo_category", "category"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    demo_key: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    scam_type: Mapped[str] = mapped_column(String(80), nullable=False)
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    platform: Mapped[str] = mapped_column(String(80), nullable=False)
    district: Mapped[str] = mapped_column(String(100), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    language: Mapped[str] = mapped_column(String(40), nullable=False)
    target_audience: Mapped[str] = mapped_column(String(200), nullable=False)
    impersonation_type: Mapped[str | None] = mapped_column(String(160))
    manipulation_tactics: Mapped[list[Any]] = mapped_column(
        MutableList.as_mutable(JSONB), nullable=False, default=list, server_default=text("'[]'::jsonb")
    )
    extracted_indicators: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSONB), nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    extraction_version: Mapped[str] = mapped_column(
        String(40), nullable=False, server_default=text("'v1'")
    )
    incident_date: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class CommunityReaction(Base):
    """Real helpful reaction on a published community report."""

    __tablename__ = "community_reactions"
    __table_args__ = (
        UniqueConstraint("report_id", "username", name="uq_community_reactions_report_user"),
        Index("ix_community_reactions_report", "report_id"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    report_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.scam_reports.id", name="fk_community_reactions_report", ondelete="CASCADE"),
        nullable=False,
    )
    username: Mapped[str] = mapped_column(String(80), nullable=False)
    reaction_type: Mapped[str] = mapped_column(
        String(24), nullable=False, server_default=text("'helpful'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class CommunityComment(Base):
    """Real user comment on a published community report."""

    __tablename__ = "community_comments"
    __table_args__ = (
        Index("ix_community_comments_report_created", "report_id", "created_at"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    report_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.scam_reports.id", name="fk_community_comments_report", ondelete="CASCADE"),
        nullable=False,
    )
    author_username: Mapped[str] = mapped_column(String(80), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class CommunityAbuseFlag(Base):
    """User report-abuse flag for inappropriate community posts."""

    __tablename__ = "community_abuse_flags"
    __table_args__ = (
        UniqueConstraint("report_id", "reporter_username", name="uq_community_abuse_report_user"),
        Index("ix_community_abuse_report", "report_id"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    report_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.scam_reports.id", name="fk_community_abuse_report", ondelete="CASCADE"),
        nullable=False,
    )
    reporter_username: Mapped[str] = mapped_column(String(80), nullable=False)
    reason: Mapped[str] = mapped_column(String(200), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DeepfakeAnalysis(Base):
    """Private media-analysis metadata; media bytes remain in object storage."""

    __tablename__ = "deepfake_analyses"
    __table_args__ = (
        CheckConstraint("media_type IN ('image', 'video')", name="ck_deepfake_analyses_media_type"),
        CheckConstraint(
            "risk_level IN ('unknown', 'low', 'medium', 'high', 'critical')",
            name="ck_deepfake_analyses_risk_level",
        ),
        CheckConstraint(
            "status IN ('queued', 'processing', 'completed', 'failed')",
            name="ck_deepfake_analyses_status",
        ),
        Index("ix_deepfake_analyses_user_created", "user_id", "created_at"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.profiles.id", name="fk_deepfake_analyses_user", ondelete="RESTRICT"),
        nullable=False,
    )
    media_type: Mapped[str] = mapped_column(String(16), nullable=False)
    storage_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    result: Mapped[dict[str, Any] | list[Any] | None] = mapped_column(JSONB)
    risk_level: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default=text("'unknown'")
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'queued'"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    user: Mapped[Profile] = relationship(back_populates="deepfake_analyses")


class SavedResult(Base):
    """Private bookmark to exactly one owned analysis or reviewed public report."""

    __tablename__ = "saved_results"
    __table_args__ = (
        CheckConstraint(
            "(analysis_id IS NOT NULL AND report_id IS NULL) OR "
            "(analysis_id IS NULL AND report_id IS NOT NULL)",
            name="ck_saved_results_exactly_one_target",
        ),
        ForeignKeyConstraint(
            ["analysis_id", "user_id"],
            ["public.analysis_records.id", "public.analysis_records.user_id"],
            name="fk_saved_results_owned_analysis",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["report_id"],
            ["public.scam_reports.id"],
            name="fk_saved_results_report",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("user_id", "analysis_id", name="uq_saved_results_user_analysis"),
        UniqueConstraint("user_id", "report_id", name="uq_saved_results_user_report"),
        Index("ix_saved_results_user_created", "user_id", "created_at"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.profiles.id", name="fk_saved_results_user", ondelete="CASCADE"),
        nullable=False,
    )
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    report_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    user: Mapped[Profile] = relationship(back_populates="saved_results", foreign_keys=[user_id])
    analysis: Mapped[AnalysisRecord | None] = relationship(
        back_populates="saved_results",
        foreign_keys=[analysis_id],
        primaryjoin=lambda: and_(
            foreign(SavedResult.analysis_id) == AnalysisRecord.id,
            SavedResult.user_id == AnalysisRecord.user_id,
        ),
    )
    report: Mapped[ScamReport | None] = relationship(
        back_populates="saved_results", foreign_keys=[report_id]
    )


class ReportReview(Base):
    """Append-only moderation decision and reviewer notes."""

    __tablename__ = "report_reviews"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('approve', 'reject', 'needs_info')", name="ck_report_reviews_decision"
        ),
        Index("ix_report_reviews_report_created", "report_id", "created_at"),
        Index("ix_report_reviews_reviewer_created", "reviewer_id", "created_at"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    report_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.scam_reports.id", name="fk_report_reviews_report", ondelete="RESTRICT"),
        nullable=False,
    )
    reviewer_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("public.profiles.id", name="fk_report_reviews_reviewer", ondelete="RESTRICT"),
        nullable=False,
    )
    decision: Mapped[str] = mapped_column(String(24), nullable=False)
    review_notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    report: Mapped[ScamReport] = relationship(back_populates="reviews")
    reviewer: Mapped[Profile] = relationship(
        back_populates="report_reviews", foreign_keys=[reviewer_id]
    )


class Subscription(Base):
    """User subscription and payment verification record."""

    __tablename__ = "subscriptions"
    __table_args__ = (
        CheckConstraint(
            "plan_type IN ('free', 'premium_monthly', 'premium_yearly')",
            name="ck_subscriptions_plan_type",
        ),
        CheckConstraint(
            "status IN ('inactive', 'pending', 'active', 'expired', 'cancelled', 'failed')",
            name="ck_subscriptions_status",
        ),
        Index("ix_subscriptions_username_status", "username", "status"),
        Index("ix_subscriptions_username_created", "username", "created_at"),
        UniqueConstraint("payment_reference", name="uq_subscriptions_payment_reference"),
        UniqueConstraint("idempotency_key", name="uq_subscriptions_idempotency_key"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    username: Mapped[str] = mapped_column(String(80), nullable=False)
    plan_type: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, server_default=text("'pending'"))
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    payment_provider: Mapped[str | None] = mapped_column(String(24))
    payment_reference: Mapped[str | None] = mapped_column(String(120))
    amount_npr: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    currency: Mapped[str] = mapped_column(String(8), nullable=False, server_default=text("'NPR'"))
    idempotency_key: Mapped[str | None] = mapped_column(String(128))
    provider_payload: Mapped[dict[str, Any]] = mapped_column(
        MutableDict.as_mutable(JSONB), nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class ScanUsageCounter(Base):
    """Atomic per-user monthly scan usage counter keyed by Asia/Kathmandu YYYY-MM."""

    __tablename__ = "scan_usage_counters"
    __table_args__ = (
        UniqueConstraint("username", "billing_period", name="uq_scan_usage_user_period"),
        Index("ix_scan_usage_user_period", "username", "billing_period"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    username: Mapped[str] = mapped_column(String(80), nullable=False)
    billing_period: Mapped[str] = mapped_column(String(7), nullable=False)
    scans_used: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class ScanIdempotencyKey(Base):
    """Idempotency records preventing duplicate analyzer submissions from consuming extra scans."""

    __tablename__ = "scan_idempotency_keys"
    __table_args__ = (
        UniqueConstraint("username", "idempotency_key", name="uq_scan_idempotency_user_key"),
        Index("ix_scan_idempotency_created", "created_at"),
        {"schema": "public"},
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    username: Mapped[str] = mapped_column(String(80), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    analysis_type: Mapped[str] = mapped_column(String(32), nullable=False)
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True))
    response_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
