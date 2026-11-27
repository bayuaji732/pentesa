"""add_evidence_repro_fields

Revision ID: 0007_evidence_repro_fields
Revises: 0006_finding_assignment
Create Date: 2026-11-27 14:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0007_evidence_repro_fields"
down_revision: Union[str, None] = "0006_finding_assignment"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = [c["name"] for c in insp.get_columns("finding_evidence")]

    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if "original_request_url" not in cols:
        if is_postgres:
            op.add_column("finding_evidence", sa.Column("original_request_url", sa.String(2048), nullable=True))
            op.add_column("finding_evidence", sa.Column("redirect_chain", sa.JSON(), nullable=True))
            op.add_column("finding_evidence", sa.Column("expected_status_code", sa.Integer(), nullable=True))
            op.add_column("finding_evidence", sa.Column("final_destination_url", sa.String(2048), nullable=True))
        else:
            with op.batch_alter_table("finding_evidence") as batch_op:
                batch_op.add_column(sa.Column("original_request_url", sa.String(2048), nullable=True))
                batch_op.add_column(sa.Column("redirect_chain", sa.JSON(), nullable=True))
                batch_op.add_column(sa.Column("expected_status_code", sa.Integer(), nullable=True))
                batch_op.add_column(sa.Column("final_destination_url", sa.String(2048), nullable=True))


def downgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if is_postgres:
        op.drop_column("finding_evidence", "final_destination_url")
        op.drop_column("finding_evidence", "expected_status_code")
        op.drop_column("finding_evidence", "redirect_chain")
        op.drop_column("finding_evidence", "original_request_url")
    else:
        with op.batch_alter_table("finding_evidence") as batch_op:
            batch_op.drop_column("final_destination_url")
            batch_op.drop_column("expected_status_code")
            batch_op.drop_column("redirect_chain")
            batch_op.drop_column("original_request_url")
