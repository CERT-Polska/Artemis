"""Add an optional creation time cutoff to tag archive requests."""

import sqlalchemy as sa
from alembic import op

revision = "3ed2c79ba521"
down_revision = "07eb88fe697f"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tag_archive_request", sa.Column("time_to", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("tag_archive_request", "time_to")
