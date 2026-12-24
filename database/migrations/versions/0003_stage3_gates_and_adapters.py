"""Stage 3 security gates table, execution mode, and authorization context persistence.

Revision ID: 0003_stage3_gates_and_adapters
Revises: 0002_stage2_workflows
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_stage3_gates_and_adapters"
down_revision = "0002_stage2_workflows"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("scan_jobs") as batch_op:
        batch_op.add_column(
            sa.Column("execution_mode", sa.String(length=16), nullable=False, server_default="mock")
        )
        batch_op.add_column(
            sa.Column("authorization_context_json", sa.JSON(), nullable=False, server_default="{}")
        )

    op.create_table(
        "security_gates",
        sa.Column("gate_id", sa.String(length=64), primary_key=True, nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("mandatory", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="unverified"),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("evidence_ref", sa.String(length=256), nullable=False, server_default=""),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("security_gates")
    with op.batch_alter_table("scan_jobs") as batch_op:
        batch_op.drop_column("authorization_context_json")
        batch_op.drop_column("execution_mode")
