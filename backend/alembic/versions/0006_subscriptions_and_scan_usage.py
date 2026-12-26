"""Add subscriptions, monthly scan_usage_counters, and scan_idempotency_keys.

Revision ID: 0006_subscriptions_usage
Revises: 0005_community_social_feed

Non-destructive additive migration for freemium scan limits and Nepal payment subscriptions.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_subscriptions_usage"
down_revision = "0005_community_social_feed"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "subscriptions",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("username", sa.String(length=80), nullable=False),
        sa.Column("plan_type", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("payment_provider", sa.String(length=24), nullable=True),
        sa.Column("payment_reference", sa.String(length=120), nullable=True),
        sa.Column("amount_npr", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("currency", sa.String(length=8), server_default=sa.text("'NPR'"), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=True),
        sa.Column("provider_payload", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("plan_type IN ('free', 'premium_monthly', 'premium_yearly')", name="ck_subscriptions_plan_type"),
        sa.CheckConstraint("status IN ('inactive', 'pending', 'active', 'expired', 'cancelled', 'failed')", name="ck_subscriptions_status"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("payment_reference", name="uq_subscriptions_payment_reference"),
        sa.UniqueConstraint("idempotency_key", name="uq_subscriptions_idempotency_key"),
        schema="public",
    )
    op.create_index("ix_subscriptions_username_status", "subscriptions", ["username", "status"], schema="public")
    op.create_index("ix_subscriptions_username_created", "subscriptions", ["username", "created_at"], schema="public")

    op.create_table(
        "scan_usage_counters",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("username", sa.String(length=80), nullable=False),
        sa.Column("billing_period", sa.String(length=7), nullable=False),
        sa.Column("scans_used", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username", "billing_period", name="uq_scan_usage_user_period"),
        schema="public",
    )
    op.create_index("ix_scan_usage_user_period", "scan_usage_counters", ["username", "billing_period"], schema="public")

    op.create_table(
        "scan_idempotency_keys",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("username", sa.String(length=80), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("analysis_type", sa.String(length=32), nullable=False),
        sa.Column("analysis_id", sa.Uuid(), nullable=True),
        sa.Column("response_snapshot", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username", "idempotency_key", name="uq_scan_idempotency_user_key"),
        schema="public",
    )
    op.create_index("ix_scan_idempotency_created", "scan_idempotency_keys", ["created_at"], schema="public")


def downgrade() -> None:
    op.drop_index("ix_scan_idempotency_created", table_name="scan_idempotency_keys", schema="public")
    op.drop_table("scan_idempotency_keys", schema="public")
    op.drop_index("ix_scan_usage_user_period", table_name="scan_usage_counters", schema="public")
    op.drop_table("scan_usage_counters", schema="public")
    op.drop_index("ix_subscriptions_username_created", table_name="subscriptions", schema="public")
    op.drop_index("ix_subscriptions_username_status", table_name="subscriptions", schema="public")
    op.drop_table("subscriptions", schema="public")
