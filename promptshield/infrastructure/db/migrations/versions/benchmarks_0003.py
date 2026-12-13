"""Benign samples, benchmark runs and their per-sample results.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-09
"""

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.create_table(
        "benign_samples",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("text", sa.Text(), nullable=False, unique=True),
        sa.Column("category", sa.String(64), nullable=False),
    )
    op.create_table(
        "benchmark_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("config_json", sa.JSON(), nullable=False),
        sa.Column("precision", sa.Double(), nullable=False),
        sa.Column("recall", sa.Double(), nullable=False),
        sa.Column("fpr", sa.Double(), nullable=False),
        sa.Column("f1", sa.Double(), nullable=False),
        sa.Column("avg_latency_ms", sa.Double(), nullable=False),
        sa.Column("detector_metrics_json", sa.JSON(), nullable=False),
    )
    op.create_table(
        "benchmark_results",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "run_id",
            sa.Integer(),
            sa.ForeignKey("benchmark_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("sample_text", sa.Text(), nullable=False),
        sa.Column("expected", sa.String(16), nullable=False),
        sa.Column("predicted", sa.String(16), nullable=False),
        sa.Column("score", sa.Double(), nullable=False),
    )
    op.create_index("ix_benchmark_results_run_id", "benchmark_results", ["run_id"])


def downgrade() -> None:
    op.drop_index("ix_benchmark_results_run_id", "benchmark_results")
    op.drop_table("benchmark_results")
    op.drop_table("benchmark_runs")
    op.drop_table("benign_samples")
