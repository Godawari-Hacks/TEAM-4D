"""Create segregated public.scam_dna_demo_incidents table.

Revision ID: 0003_demo_incidents
Revises: 0002_reporter_username

Additive migration storing clearly labelled fictional demo incidents
completely separately from genuine public.scam_reports rows.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_demo_incidents"
down_revision = "0002_reporter_username"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scam_dna_demo_incidents",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("demo_key", sa.String(length=40), nullable=False),
        sa.Column("is_demo", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("scam_type", sa.String(length=80), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False),
        sa.Column("platform", sa.String(length=80), nullable=False),
        sa.Column("district", sa.String(length=100), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("language", sa.String(length=40), nullable=False),
        sa.Column("target_audience", sa.String(length=200), nullable=False),
        sa.Column("impersonation_type", sa.String(length=160), nullable=True),
        sa.Column("manipulation_tactics", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("extracted_indicators", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("extraction_version", sa.String(length=40), server_default=sa.text("'v1'"), nullable=False),
        sa.Column("incident_date", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("is_demo = true", name="ck_scam_dna_demo_is_demo_true"),
        sa.CheckConstraint("category <> ''", name="ck_scam_dna_demo_category_nonempty"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("demo_key"),
        schema="public",
    )
    op.create_index("ix_scam_dna_demo_category", "scam_dna_demo_incidents", ["category"], schema="public")
    op.execute("ALTER TABLE public.scam_dna_demo_incidents ENABLE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON public.scam_dna_demo_incidents FROM PUBLIC, anon, authenticated")
    op.execute("GRANT SELECT ON public.scam_dna_demo_incidents TO anon, authenticated")
    op.execute(
        "CREATE POLICY scam_dna_demo_read_public ON public.scam_dna_demo_incidents "
        "FOR SELECT TO anon, authenticated USING (is_demo = true)"
    )
    op.execute("GRANT ALL ON public.scam_dna_demo_incidents TO service_role")


def downgrade() -> None:
    raise RuntimeError("Automatic downgrade is disabled; use a reviewed migration if rollback is needed.")
