"""Persist bounded detector retry state without changing immutable raw evidence."""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("detection_tasks", sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("detection_tasks", sa.Column("retry_after", sa.Numeric(20, 0), nullable=False, server_default="0"))
    op.add_column("detection_tasks", sa.Column("error_code", sa.String(100), nullable=True))
    op.create_index("ix_detection_tasks_ready", "detection_tasks", ["status", "retry_after", "id"])


def downgrade():
    raise RuntimeError("Destructive downgrade requires explicit reviewed restore plan")
