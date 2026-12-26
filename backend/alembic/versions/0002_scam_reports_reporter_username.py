"""Add private reporter_username column to public.scam_reports.

Revision ID: 0002_reporter_username
Revises: 0001_database_foundation

Additive migration for mapping backend session-authenticated accounts
(aayush, sakshyam, sujal) to persisted ScamReport rows without creating
synthetic rows in Supabase's provider-owned auth.users table.
The existing nullable reporter_id -> public.profiles.id FK is preserved
for future Supabase Auth integration.
"""

from alembic import op
import sqlalchemy as sa

revision = "0002_reporter_username"
down_revision = "0001_database_foundation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scam_reports",
        sa.Column("reporter_username", sa.String(length=80), nullable=True),
        schema="public",
    )
    op.create_index(
        "ix_scam_reports_reporter_username_created",
        "scam_reports",
        ["reporter_username", "created_at"],
        schema="public",
    )
    # reporter_username stays private to server-side writes and reads; do not grant
    # direct anon/authenticated access via Supabase Data API.
    op.execute(
        "REVOKE SELECT (reporter_username), INSERT (reporter_username), UPDATE (reporter_username) "
        "ON public.scam_reports FROM PUBLIC, anon, authenticated"
    )


def downgrade() -> None:
    raise RuntimeError(
        "Automatic downgrade is disabled to preserve reporter attribution data. "
        "Use a separately reviewed migration if rollback is required."
    )
