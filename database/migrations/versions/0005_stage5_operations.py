"""Stage 5 operations: durable finding history, notifications, preferences, and mock scheduler.

Revision ID: 0005_stage5_operations
Revises: 0004_stage4_intelligence
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_stage5_operations"
down_revision = "0004_stage4_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "finding_status_history",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("finding_id", sa.String(length=36), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("previous_status", sa.String(length=32), nullable=True),
        sa.Column("new_status", sa.String(length=32), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False, server_default="local-owner"),
        sa.Column("origin", sa.String(length=32), nullable=False, server_default="manual"),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("scan_job_id", sa.String(length=36), sa.ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_finding_status_history_finding_id", "finding_status_history", ["finding_id"])
    op.create_index("ix_finding_status_history_created_at", "finding_status_history", ["created_at"])

    op.create_table(
        "notifications",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False, server_default="Informational"),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("body", sa.Text(), nullable=False, server_default=""),
        sa.Column("project_id", sa.String(length=36), nullable=True),
        sa.Column("finding_id", sa.String(length=36), nullable=True),
        sa.Column("scan_job_id", sa.String(length=36), nullable=True),
        sa.Column("dedup_key", sa.String(length=128), nullable=False, unique=True),
        sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_notifications_event_type", "notifications", ["event_type"])
    op.create_index("ix_notifications_is_read", "notifications", ["is_read"])
    op.create_index("ix_notifications_created_at", "notifications", ["created_at"])

    op.create_table(
        "notification_preferences",
        sa.Column("id", sa.String(length=32), primary_key=True, nullable=False),
        sa.Column("enabled_event_types_json", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("min_severity", sa.String(length=32), nullable=False, server_default="Informational"),
        sa.Column("external_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "assessment_schedules",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scope_id", sa.String(length=36), sa.ForeignKey("scopes.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("adapter_id", sa.String(length=64), nullable=False, server_default="mock"),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("scenario", sa.String(length=64), nullable=False, server_default="standard"),
        sa.Column("frequency", sa.String(length=24), nullable=False, server_default="daily"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(length=32), nullable=False, server_default="Never"),
        sa.Column("last_job_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_assessment_schedules_project_id", "assessment_schedules", ["project_id"])
    op.create_index("ix_assessment_schedules_enabled", "assessment_schedules", ["enabled"])
    op.create_index("ix_assessment_schedules_next_run_at", "assessment_schedules", ["next_run_at"])

    op.create_table(
        "schedule_runs",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "schedule_id",
            sa.String(length=36),
            sa.ForeignKey("assessment_schedules.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scan_job_id", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="Queued"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("scheduled_for", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_schedule_runs_schedule_id", "schedule_runs", ["schedule_id"])


def downgrade() -> None:
    op.drop_index("ix_schedule_runs_schedule_id", table_name="schedule_runs")
    op.drop_table("schedule_runs")
    op.drop_index("ix_assessment_schedules_next_run_at", table_name="assessment_schedules")
    op.drop_index("ix_assessment_schedules_enabled", table_name="assessment_schedules")
    op.drop_index("ix_assessment_schedules_project_id", table_name="assessment_schedules")
    op.drop_table("assessment_schedules")
    op.drop_table("notification_preferences")
    op.drop_index("ix_notifications_created_at", table_name="notifications")
    op.drop_index("ix_notifications_is_read", table_name="notifications")
    op.drop_index("ix_notifications_event_type", table_name="notifications")
    op.drop_table("notifications")
    op.drop_index("ix_finding_status_history_created_at", table_name="finding_status_history")
    op.drop_index("ix_finding_status_history_finding_id", table_name="finding_status_history")
    op.drop_table("finding_status_history")
