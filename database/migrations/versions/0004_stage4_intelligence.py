"""Stage 4 findings intelligence, risk scoring, asset criticality/exposure, and remediation metadata.

Revision ID: 0004_stage4_intelligence
Revises: 0003_stage3_gates_and_adapters
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_stage4_intelligence"
down_revision = "0003_stage3_gates_and_adapters"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("assets") as batch_op:
        batch_op.add_column(sa.Column("criticality", sa.String(length=24), nullable=False, server_default="unknown"))
        batch_op.add_column(sa.Column("exposure", sa.String(length=24), nullable=False, server_default="unknown"))
        batch_op.add_column(sa.Column("tags_json", sa.JSON(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("last_assessed_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.create_index("ix_assets_criticality", ["criticality"])
        batch_op.create_index("ix_assets_exposure", ["exposure"])

    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(sa.Column("tags_json", sa.JSON(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("assigned_to", sa.String(length=128), nullable=False, server_default="local-owner"))
        batch_op.add_column(sa.Column("exploitability", sa.String(length=24), nullable=False, server_default="unknown"))
        batch_op.add_column(sa.Column("risk_score", sa.Float(), nullable=False, server_default="0.0"))
        batch_op.add_column(sa.Column("risk_band", sa.String(length=24), nullable=False, server_default="Minimal"))
        batch_op.add_column(
            sa.Column("scoring_version", sa.String(length=32), nullable=False, server_default="sentinel-risk/v1.0")
        )
        batch_op.add_column(sa.Column("remediation_due_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("remediation_status", sa.String(length=32), nullable=False, server_default="Pending"))
        batch_op.add_column(sa.Column("remediation_verified", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch_op.add_column(sa.Column("external_intel_json", sa.JSON(), nullable=False, server_default="{}"))
        batch_op.create_index("ix_findings_risk_score", ["risk_score"])
        batch_op.create_index("ix_findings_risk_band", ["risk_band"])


def downgrade() -> None:
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index("ix_findings_risk_band")
        batch_op.drop_index("ix_findings_risk_score")
        batch_op.drop_column("external_intel_json")
        batch_op.drop_column("remediation_verified")
        batch_op.drop_column("remediation_status")
        batch_op.drop_column("remediation_due_at")
        batch_op.drop_column("scoring_version")
        batch_op.drop_column("risk_band")
        batch_op.drop_column("risk_score")
        batch_op.drop_column("exploitability")
        batch_op.drop_column("assigned_to")
        batch_op.drop_column("tags_json")

    with op.batch_alter_table("assets") as batch_op:
        batch_op.drop_index("ix_assets_exposure")
        batch_op.drop_index("ix_assets_criticality")
        batch_op.drop_column("last_assessed_at")
        batch_op.drop_column("tags_json")
        batch_op.drop_column("exposure")
        batch_op.drop_column("criticality")
