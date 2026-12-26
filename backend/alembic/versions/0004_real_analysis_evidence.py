"""Add private analysis ownership, extracted indicators, and incident_date.

Revision ID: 0004_real_analysis_evidence
Revises: 0003_demo_incidents

Additive, non-destructive migration enabling real database-backed Resources
analyses (URL, QR, payment screenshot) and community incident dates.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004_real_analysis_evidence"
down_revision = "0003_demo_incidents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "analysis_records",
        "user_id",
        existing_type=sa.Uuid(),
        nullable=True,
        schema="public",
    )
    op.add_column(
        "analysis_records",
        sa.Column("owner_username", sa.String(length=80), nullable=True),
        schema="public",
    )
    op.add_column(
        "analysis_records",
        sa.Column("source_type", sa.String(length=32), server_default=sa.text("'resource_analysis'"), nullable=False),
        schema="public",
    )
    op.add_column(
        "analysis_records",
        sa.Column(
            "extracted_indicators",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        schema="public",
    )
    op.create_index(
        "ix_analysis_records_owner_username_created",
        "analysis_records",
        ["owner_username", "created_at"],
        schema="public",
    )
    op.execute(
        "REVOKE SELECT (owner_username), INSERT (owner_username), UPDATE (owner_username) "
        "ON public.analysis_records FROM PUBLIC, anon, authenticated"
    )

    op.add_column(
        "scam_reports",
        sa.Column("incident_date", sa.String(length=32), nullable=True),
        schema="public",
    )


def downgrade() -> None:
    raise RuntimeError("Automatic downgrade is disabled to preserve analysis and report records.")
