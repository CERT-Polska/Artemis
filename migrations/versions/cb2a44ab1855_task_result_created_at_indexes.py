"""Index task_result by creation time, so that the oldest or newest results are found without sorting the table."""

from alembic import op

revision = "cb2a44ab1855"
down_revision = "3ed2c79ba521"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(op.f("ix_task_result_created_at"), "task_result", ["created_at"], unique=False)
    op.create_index("ix_task_result_status_created_at", "task_result", ["status", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_task_result_status_created_at", table_name="task_result")
    op.drop_index(op.f("ix_task_result_created_at"), table_name="task_result")
