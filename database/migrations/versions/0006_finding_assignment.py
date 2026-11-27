"""add_finding_assignment

Revision ID: 0006_finding_assignment
Revises: 0005_dedup_fields
Create Date: 2026-11-27 13:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0006_finding_assignment"
down_revision: Union[str, None] = "0005_dedup_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = [c["name"] for c in insp.get_columns("findings")]

    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if "assigned_to" not in cols:
        if is_postgres:
            op.add_column(
                "findings",
                sa.Column("assigned_to", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=True)
            )
            op.create_index("ix_findings_assigned_to", "findings", ["assigned_to"])
        else:
            with op.batch_alter_table("findings") as batch_op:
                batch_op.add_column(
                    sa.Column("assigned_to", sa.Uuid(), sa.ForeignKey("users.id", name="fk_findings_assigned_to", ondelete="RESTRICT"), nullable=True)
                )
                batch_op.create_index("ix_findings_assigned_to", ["assigned_to"])


def downgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if is_postgres:
        op.drop_index("ix_findings_assigned_to", table_name="findings")
        op.drop_column("findings", "assigned_to")
    else:
        with op.batch_alter_table("findings") as batch_op:
            batch_op.drop_index("ix_findings_assigned_to")
            batch_op.drop_column("assigned_to")
