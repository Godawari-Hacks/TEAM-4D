"""Immediate-publish community social feed, reactions, comments, and abuse flags.

Revision ID: 0005_community_social_feed
Revises: 0004_real_analysis_evidence

Non-destructive migration:
- Allows 'published' status on public.scam_reports and migrates existing 'pending'
  genuine reports to 'published' without deleting any content or evidence.
- Adds suspicious_message, additional_context, and content_hash columns.
- Adds community_reactions, community_comments, and community_abuse_flags tables.
"""

from alembic import op
import sqlalchemy as sa

revision = "0005_community_social_feed"
down_revision = "0004_real_analysis_evidence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_scam_reports_status", "scam_reports", schema="public", type_="check")
    op.create_check_constraint(
        "ck_scam_reports_status",
        "scam_reports",
        "status IN ('published', 'pending', 'reviewed', 'rejected')",
        schema="public",
    )
    op.alter_column(
        "scam_reports",
        "status",
        existing_type=sa.String(length=16),
        server_default=sa.text("'published'"),
        schema="public",
    )
    # Preserve all existing genuine pending reports by migrating them to published.
    op.execute("UPDATE public.scam_reports SET status = 'published' WHERE status = 'pending'")

    op.add_column("scam_reports", sa.Column("suspicious_message", sa.Text(), nullable=True), schema="public")
    op.add_column("scam_reports", sa.Column("additional_context", sa.Text(), nullable=True), schema="public")
    op.add_column("scam_reports", sa.Column("content_hash", sa.String(length=64), nullable=True), schema="public")
    op.create_index("ix_scam_reports_content_hash", "scam_reports", ["content_hash"], schema="public")
    op.execute(
        "REVOKE SELECT (content_hash), INSERT (content_hash), UPDATE (content_hash) "
        "ON public.scam_reports FROM PUBLIC, anon, authenticated"
    )

    op.execute("DROP POLICY IF EXISTS scam_reports_read_public_or_owner ON public.scam_reports")
    op.execute(
        "CREATE POLICY scam_reports_read_public_or_owner ON public.scam_reports "
        "FOR SELECT TO anon, authenticated "
        "USING (status IN ('published', 'reviewed') OR reporter_id = (SELECT auth.uid()) OR public.is_current_user_admin())"
    )
    op.execute("DROP POLICY IF EXISTS scam_dna_read_reviewed_or_admin ON public.scam_dna")
    op.execute(
        "CREATE POLICY scam_dna_read_reviewed_or_admin ON public.scam_dna "
        "FOR SELECT TO anon, authenticated "
        "USING (public.is_current_user_admin() OR EXISTS ("
        "SELECT 1 FROM public.scam_reports r WHERE r.id = scam_dna.report_id AND r.status IN ('published', 'reviewed')))"
    )

    op.create_table(
        "community_reactions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("report_id", sa.Uuid(), nullable=False),
        sa.Column("username", sa.String(length=80), nullable=False),
        sa.Column("reaction_type", sa.String(length=24), server_default=sa.text("'helpful'"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["report_id"], ["public.scam_reports.id"], name="fk_community_reactions_report", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("report_id", "username", name="uq_community_reactions_report_user"),
        schema="public",
    )
    op.create_index("ix_community_reactions_report", "community_reactions", ["report_id"], schema="public")

    op.create_table(
        "community_comments",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("report_id", sa.Uuid(), nullable=False),
        sa.Column("author_username", sa.String(length=80), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["report_id"], ["public.scam_reports.id"], name="fk_community_comments_report", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        schema="public",
    )
    op.create_index("ix_community_comments_report_created", "community_comments", ["report_id", "created_at"], schema="public")

    op.create_table(
        "community_abuse_flags",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("report_id", sa.Uuid(), nullable=False),
        sa.Column("reporter_username", sa.String(length=80), nullable=False),
        sa.Column("reason", sa.String(length=200), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["report_id"], ["public.scam_reports.id"], name="fk_community_abuse_report", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("report_id", "reporter_username", name="uq_community_abuse_report_user"),
        schema="public",
    )
    op.create_index("ix_community_abuse_report", "community_abuse_flags", ["report_id"], schema="public")

    for tbl in ("community_reactions", "community_comments", "community_abuse_flags"):
        op.execute(f"ALTER TABLE public.{tbl} ENABLE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON public.{tbl} FROM PUBLIC, anon, authenticated")
        op.execute(f"GRANT ALL ON public.{tbl} TO service_role")


def downgrade() -> None:
    raise RuntimeError("Automatic downgrade is disabled to preserve community feed data.")
