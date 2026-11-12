"""Persist per-admin encrypted SSH credentials without changing prior history."""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ssh_saved_credentials",
        sa.Column("host_id", sa.String(36), sa.ForeignKey("hosts.id"), primary_key=True),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("users.id"), primary_key=True),
        sa.Column("ciphertext", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.Numeric(20, 0), nullable=False),
    )


def downgrade():
    raise RuntimeError("Destructive downgrade requires explicit reviewed restore plan")
