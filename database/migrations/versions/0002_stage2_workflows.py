"""Stage 2 mock-first workflow expansion (category, priority, triage comments, report snapshot).

Revision ID: 0002_stage2_workflows
Revises: 0001_initial
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_stage2_workflows"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(
            sa.Column("category", sa.String(length=64), nullable=False, server_default="Web & API")
        )
        batch_op.add_column(
            sa.Column("priority", sa.String(length=16), nullable=False, server_default="P3")
        )
        batch_op.add_column(
            sa.Column("triage_notes", sa.Text(), nullable=False, server_default="")
        )
        batch_op.create_index("ix_findings_category", ["category"])
        batch_op.create_index("ix_findings_priority", ["priority"])

    op.create_table(
        "finding_comments",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "finding_id",
            sa.String(length=36),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("author", sa.String(length=128), nullable=False, server_default="local-owner"),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_finding_comments_finding_id", "finding_comments", ["finding_id"])

    with op.batch_alter_table("reports") as batch_op:
        batch_op.add_column(
            sa.Column("content_json", sa.JSON(), nullable=False, server_default="{}")
        )


def downgrade() -> None:
    with op.batch_alter_table("reports") as batch_op:
        batch_op.drop_column("content_json")

    op.drop_index("ix_finding_comments_finding_id", table_name="finding_comments")
    op.drop_table("finding_comments")

    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index("ix_findings_priority")
        batch_op.drop_index("ix_findings_category")
        batch_op.drop_column("triage_notes")
        batch_op.drop_column("priority")
        batch_op.drop_column("category")
