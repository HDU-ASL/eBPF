"""Initial P0 tables, indexes and lease state; downgrade is deliberately guarded."""
from alembic import op
from pathlib import Path

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    source=Path(__file__).resolve().parents[1]/"schema0001.sql"
    for statement in source.read_text(encoding="utf-8").split(";\n"):
        if statement.strip():op.execute(statement)


def downgrade():
    raise RuntimeError("Destructive downgrade requires explicit reviewed restore plan")
