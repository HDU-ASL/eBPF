"""Store SSH endpoint identity independently of Agent heartbeat and credentials."""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ssh_hosts",
        sa.Column("host_id", sa.String(36), sa.ForeignKey("hosts.id"), primary_key=True),
        sa.Column("address", sa.String(253), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(128), nullable=False),
        sa.Column("fingerprint", sa.String(80), nullable=False),
        sa.Column("created_at", sa.Numeric(20, 0), nullable=False),
    )


def downgrade():
    raise RuntimeError("Destructive downgrade requires explicit reviewed restore plan")
