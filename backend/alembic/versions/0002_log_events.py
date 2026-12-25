"""add log_events table

Revision ID: 0002_log_events
Revises: 0001_initial_auth
Create Date: 2026-12-24
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_log_events"
down_revision: Union[str, None] = "0001_initial_auth"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "log_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_ip", sa.String(length=45), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("user_agent", sa.String(length=512), nullable=False, server_default=""),
        sa.Column("payload", sa.Text(), nullable=False, server_default=""),
        sa.Column("event_type", sa.String(length=64), nullable=False, server_default="http"),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_log_events_id"), "log_events", ["id"], unique=False)
    op.create_index(op.f("ix_log_events_timestamp"), "log_events", ["timestamp"], unique=False)
    op.create_index(op.f("ix_log_events_source_ip"), "log_events", ["source_ip"], unique=False)
    op.create_index(op.f("ix_log_events_event_type"), "log_events", ["event_type"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_log_events_event_type"), table_name="log_events")
    op.drop_index(op.f("ix_log_events_source_ip"), table_name="log_events")
    op.drop_index(op.f("ix_log_events_timestamp"), table_name="log_events")
    op.drop_index(op.f("ix_log_events_id"), table_name="log_events")
    op.drop_table("log_events")
