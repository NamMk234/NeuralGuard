"""Initial schema — scan_results, feedback, model_versions, drift_logs

Revision ID: 0001_initial
Revises:
Create Date: 2025-01-15 09:00:00.000000
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── scan_results ─────────────────────────────────────────────────────────
    op.create_table(
        "scan_results",
        sa.Column("id",                   sa.String(64),  primary_key=True),
        sa.Column("timestamp",            sa.DateTime(),  nullable=False),
        sa.Column("sender",               sa.String(512), nullable=True),
        sa.Column("subject_hash",         sa.String(64),  nullable=True),
        sa.Column("phishing_probability", sa.Float(),     nullable=False),
        sa.Column("risk_level",           sa.String(16),  nullable=False),
        sa.Column("verdict",              sa.String(16),  nullable=False),
        sa.Column("score_roberta",        sa.Float(),     nullable=True),
        sa.Column("score_clip",           sa.Float(),     nullable=True),
        sa.Column("score_urltran",        sa.Float(),     nullable=True),
        sa.Column("score_dom",            sa.Float(),     nullable=True),
        sa.Column("top_flags",            postgresql.JSON(), nullable=True),
        sa.Column("latency_ms",           sa.Float(),     nullable=True),
        sa.Column("model_version",        sa.String(16),  nullable=True),
        sa.Column("feature_vector",       postgresql.JSON(), nullable=True),
    )
    op.create_index("ix_scan_timestamp", "scan_results", ["timestamp"])
    op.create_index("ix_scan_risk",      "scan_results", ["risk_level"])
    op.create_index("ix_scan_verdict",   "scan_results", ["verdict"])

    # ── feedback ──────────────────────────────────────────────────────────────
    op.create_table(
        "feedback",
        sa.Column("id",             sa.String(64),  primary_key=True),
        sa.Column("timestamp",      sa.DateTime(),  nullable=False),
        sa.Column("scan_id",        sa.String(64),  sa.ForeignKey("scan_results.id"), nullable=True),
        sa.Column("feedback_type",  sa.String(32),  nullable=False),
        sa.Column("original_score", sa.Float(),     nullable=True),
        sa.Column("user_note",      sa.Text(),      nullable=True),
        sa.Column("email_hash",     sa.String(64),  nullable=True),
        sa.Column("processed",      sa.Boolean(),   default=False),
    )
    op.create_index("ix_feedback_type",      "feedback", ["feedback_type"])
    op.create_index("ix_feedback_processed", "feedback", ["processed"])

    # ── model_versions ────────────────────────────────────────────────────────
    op.create_table(
        "model_versions",
        sa.Column("id",             sa.Integer(),   primary_key=True, autoincrement=True),
        sa.Column("version",        sa.String(16),  nullable=False, unique=True),
        sa.Column("deployed_at",    sa.DateTime(),  nullable=False),
        sa.Column("is_active",      sa.Boolean(),   default=False),
        sa.Column("f1_score",       sa.Float(),     nullable=True),
        sa.Column("auc_roc",        sa.Float(),     nullable=True),
        sa.Column("false_pos_rate", sa.Float(),     nullable=True),
        sa.Column("notes",          sa.Text(),      nullable=True),
    )

    # ── drift_logs ────────────────────────────────────────────────────────────
    op.create_table(
        "drift_logs",
        sa.Column("id",               sa.Integer(),      primary_key=True, autoincrement=True),
        sa.Column("timestamp",        sa.DateTime(),     nullable=False),
        sa.Column("drift_detected",   sa.Boolean(),      nullable=False),
        sa.Column("drift_score",      sa.Float(),        nullable=True),
        sa.Column("drifted_features", postgresql.JSON(), nullable=True),
        sa.Column("window_size",      sa.Integer(),      nullable=True),
        sa.Column("action_taken",     sa.String(64),     nullable=True),
    )
    op.create_index("ix_drift_timestamp", "drift_logs", ["timestamp"])

    # ── Seed initial model version ────────────────────────────────────────────
    op.execute("""
        INSERT INTO model_versions (version, deployed_at, is_active, f1_score, auc_roc, false_pos_rate, notes)
        VALUES ('v2.3.1', NOW(), TRUE, 0.974, 0.998, 0.002, 'Initial production deployment')
    """)


def downgrade() -> None:
    op.drop_table("drift_logs")
    op.drop_table("feedback")
    op.drop_table("scan_results")
    op.drop_table("model_versions")
