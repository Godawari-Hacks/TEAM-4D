"""Initial CYBERCHINO NEPAL database foundation.

Revision ID: 0001_database_foundation
Revises:
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_database_foundation"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "profiles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("full_name", sa.String(length=200), nullable=True),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("role", sa.String(length=16), server_default=sa.text("'user'"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("role IN ('user', 'admin')", name="ck_profiles_role"),
        sa.ForeignKeyConstraint(["id"], ["auth.users.id"], name="fk_profiles_auth_user", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        schema="public",
    )
    op.create_table(
        "analysis_records",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_type", sa.String(length=32), nullable=False),
        sa.Column("input_summary", sa.Text(), nullable=False),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("risk_level", sa.String(length=16), server_default=sa.text("'unknown'"), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'queued'"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("analysis_type IN ('url', 'qr', 'message', 'payment_screenshot')", name="ck_analysis_records_type"),
        sa.CheckConstraint("risk_level IN ('unknown', 'low', 'medium', 'high', 'critical')", name="ck_analysis_records_risk_level"),
        sa.CheckConstraint("status IN ('queued', 'processing', 'completed', 'failed')", name="ck_analysis_records_status"),
        sa.ForeignKeyConstraint(["user_id"], ["public.profiles.id"], name="fk_analysis_records_user", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "user_id", name="uq_analysis_records_id_user"),
        schema="public",
    )
    op.create_index("ix_analysis_records_user_created", "analysis_records", ["user_id", "created_at"], schema="public")
    op.create_index("ix_analysis_records_status_created", "analysis_records", ["status", "created_at"], schema="public")

    op.create_table(
        "scam_reports",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("reporter_id", sa.Uuid(), nullable=True),
        sa.Column("scam_type", sa.String(length=80), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("platform", sa.String(length=120), nullable=True),
        sa.Column("suspicious_identifiers", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("district", sa.String(length=120), nullable=True),
        sa.Column("evidence_metadata", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("status IN ('pending', 'reviewed', 'rejected')", name="ck_scam_reports_status"),
        sa.ForeignKeyConstraint(["reporter_id"], ["public.profiles.id"], name="fk_scam_reports_reporter", ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        schema="public",
    )
    op.create_index("ix_scam_reports_status_created", "scam_reports", ["status", "created_at"], schema="public")
    op.create_index("ix_scam_reports_reporter_created", "scam_reports", ["reporter_id", "created_at"], schema="public")
    op.create_index("ix_scam_reports_district", "scam_reports", ["district"], schema="public")

    op.create_table(
        "deepfake_analyses",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("media_type", sa.String(length=16), nullable=False),
        sa.Column("storage_path", sa.String(length=1024), nullable=False),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("risk_level", sa.String(length=16), server_default=sa.text("'unknown'"), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'queued'"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("media_type IN ('image', 'video')", name="ck_deepfake_analyses_media_type"),
        sa.CheckConstraint("risk_level IN ('unknown', 'low', 'medium', 'high', 'critical')", name="ck_deepfake_analyses_risk_level"),
        sa.CheckConstraint("status IN ('queued', 'processing', 'completed', 'failed')", name="ck_deepfake_analyses_status"),
        sa.ForeignKeyConstraint(["user_id"], ["public.profiles.id"], name="fk_deepfake_analyses_user", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        schema="public",
    )
    op.create_index("ix_deepfake_analyses_user_created", "deepfake_analyses", ["user_id", "created_at"], schema="public")

    op.create_table(
        "scam_dna",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("report_id", sa.Uuid(), nullable=False),
        sa.Column("category", sa.String(length=100), nullable=False),
        sa.Column("target_audience", sa.String(length=200), nullable=True),
        sa.Column("impersonation_type", sa.String(length=160), nullable=True),
        sa.Column("manipulation_tactics", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("extracted_indicators", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("language", sa.String(length=32), nullable=True),
        sa.Column("extraction_version", sa.String(length=40), server_default=sa.text("'v1'"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("category <> ''", name="ck_scam_dna_category_nonempty"),
        sa.ForeignKeyConstraint(["report_id"], ["public.scam_reports.id"], name="fk_scam_dna_report", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("report_id"),
        schema="public",
    )
    op.create_index("ix_scam_dna_category", "scam_dna", ["category"], schema="public")

    op.create_table(
        "saved_results",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("analysis_id", sa.Uuid(), nullable=True),
        sa.Column("report_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("(analysis_id IS NOT NULL AND report_id IS NULL) OR (analysis_id IS NULL AND report_id IS NOT NULL)", name="ck_saved_results_exactly_one_target"),
        sa.ForeignKeyConstraint(["user_id"], ["public.profiles.id"], name="fk_saved_results_user", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["analysis_id", "user_id"], ["public.analysis_records.id", "public.analysis_records.user_id"], name="fk_saved_results_owned_analysis", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["report_id"], ["public.scam_reports.id"], name="fk_saved_results_report", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "analysis_id", name="uq_saved_results_user_analysis"),
        sa.UniqueConstraint("user_id", "report_id", name="uq_saved_results_user_report"),
        schema="public",
    )
    op.create_index("ix_saved_results_user_created", "saved_results", ["user_id", "created_at"], schema="public")

    op.create_table(
        "report_reviews",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("report_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(length=24), nullable=False),
        sa.Column("review_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("decision IN ('approve', 'reject', 'needs_info')", name="ck_report_reviews_decision"),
        sa.ForeignKeyConstraint(["report_id"], ["public.scam_reports.id"], name="fk_report_reviews_report", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["reviewer_id"], ["public.profiles.id"], name="fk_report_reviews_reviewer", ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        schema="public",
    )
    op.create_index("ix_report_reviews_report_created", "report_reviews", ["report_id", "created_at"], schema="public")
    op.create_index("ix_report_reviews_reviewer_created", "report_reviews", ["reviewer_id", "created_at"], schema="public")

    # Keep updated_at correct for writes from SQL clients, not just ORM updates.
    op.execute("""
        CREATE FUNCTION public.set_updated_at() RETURNS trigger
        LANGUAGE plpgsql SET search_path = '' AS $$
        BEGIN NEW.updated_at = pg_catalog.now(); RETURN NEW; END;
        $$
    """)
    op.execute("CREATE TRIGGER trg_profiles_updated_at BEFORE UPDATE ON public.profiles FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()")
    op.execute("CREATE TRIGGER trg_scam_reports_updated_at BEFORE UPDATE ON public.scam_reports FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()")

    # Definer function avoids recursive profile RLS while checking admin status.
    op.execute("""
        CREATE FUNCTION public.is_current_user_admin() RETURNS boolean
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $$
          SELECT EXISTS (
            SELECT 1 FROM public.profiles p
            WHERE p.id = (SELECT auth.uid()) AND p.role = 'admin'
          );
        $$
    """)
    op.execute("REVOKE ALL ON FUNCTION public.is_current_user_admin() FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION public.is_current_user_admin() TO anon, authenticated")

    for table in (
        "profiles", "analysis_records", "scam_reports", "scam_dna",
        "deepfake_analyses", "saved_results", "report_reviews",
    ):
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        # Remove any broad schema/default grants before adding the narrow policy surface below.
        op.execute(f"REVOKE ALL ON public.{table} FROM PUBLIC, anon, authenticated")

    op.execute("GRANT SELECT ON public.profiles TO authenticated")
    op.execute("GRANT UPDATE (full_name) ON public.profiles TO authenticated")
    op.execute("CREATE POLICY profiles_read_self_or_admin ON public.profiles FOR SELECT TO authenticated USING (id = (SELECT auth.uid()) OR public.is_current_user_admin())")
    op.execute("CREATE POLICY profiles_update_name_self ON public.profiles FOR UPDATE TO authenticated USING (id = (SELECT auth.uid())) WITH CHECK (id = (SELECT auth.uid()))")

    for table in ("analysis_records", "deepfake_analyses"):
        op.execute(f"GRANT SELECT ON public.{table} TO authenticated")
        op.execute(f"CREATE POLICY {table}_read_owner ON public.{table} FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()) OR public.is_current_user_admin())")

    # Reporter UUID and evidence metadata (which may contain private storage paths) stay private.
    op.execute("GRANT SELECT (id, scam_type, title, description, platform, suspicious_identifiers, district, status, created_at, updated_at) ON public.scam_reports TO anon, authenticated")
    op.execute("GRANT INSERT (reporter_id, scam_type, title, description, platform, suspicious_identifiers, district, evidence_metadata) ON public.scam_reports TO authenticated")
    op.execute("CREATE POLICY scam_reports_read_public_or_owner ON public.scam_reports FOR SELECT TO anon, authenticated USING (status = 'reviewed' OR reporter_id = (SELECT auth.uid()) OR public.is_current_user_admin())")
    op.execute("CREATE POLICY scam_reports_submit_pending ON public.scam_reports FOR INSERT TO authenticated WITH CHECK (reporter_id = (SELECT auth.uid()) AND status = 'pending')")
    # Only admins may change moderation status; report content and evidence stay immutable to clients.
    op.execute("GRANT UPDATE (status) ON public.scam_reports TO authenticated")
    op.execute("CREATE POLICY scam_reports_admin_moderate ON public.scam_reports FOR UPDATE TO authenticated USING (public.is_current_user_admin()) WITH CHECK (public.is_current_user_admin())")

    op.execute("GRANT SELECT ON public.scam_dna TO anon, authenticated")
    op.execute("CREATE POLICY scam_dna_read_reviewed_or_admin ON public.scam_dna FOR SELECT TO anon, authenticated USING (public.is_current_user_admin() OR EXISTS (SELECT 1 FROM public.scam_reports r WHERE r.id = scam_dna.report_id AND r.status = 'reviewed'))")

    op.execute("GRANT SELECT, INSERT, DELETE ON public.saved_results TO authenticated")
    op.execute("CREATE POLICY saved_results_read_owner ON public.saved_results FOR SELECT TO authenticated USING (user_id = (SELECT auth.uid()))")
    op.execute("CREATE POLICY saved_results_add_owner ON public.saved_results FOR INSERT TO authenticated WITH CHECK (user_id = (SELECT auth.uid()) AND (analysis_id IS NOT NULL OR EXISTS (SELECT 1 FROM public.scam_reports r WHERE r.id = saved_results.report_id AND r.status = 'reviewed')))")
    op.execute("CREATE POLICY saved_results_remove_owner ON public.saved_results FOR DELETE TO authenticated USING (user_id = (SELECT auth.uid()))")

    op.execute("GRANT SELECT, INSERT ON public.report_reviews TO authenticated")
    op.execute("CREATE POLICY report_reviews_admin_read ON public.report_reviews FOR SELECT TO authenticated USING (public.is_current_user_admin())")
    op.execute("CREATE POLICY report_reviews_admin_insert ON public.report_reviews FOR INSERT TO authenticated WITH CHECK (public.is_current_user_admin() AND reviewer_id = (SELECT auth.uid()))")

    # Supabase's trusted service role is reserved for server-side provisioning and writes.
    for table in (
        "profiles", "analysis_records", "scam_reports", "scam_dna",
        "deepfake_analyses", "saved_results", "report_reviews",
    ):
        op.execute(f"GRANT ALL ON public.{table} TO service_role")


def downgrade() -> None:
    raise RuntimeError(
        "This migration stores user and moderation data. Automatic downgrade is disabled; "
        "use a separately reviewed data-preserving migration if rollback is required."
    )
