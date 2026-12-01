"""add_uq_findings_project_dedup

Revision ID: 0008_uq_findings_project_dedup
Revises: 0007_evidence_repro_fields
Create Date: 2026-12-01 11:30:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0008_uq_findings_project_dedup"
down_revision: Union[str, None] = "0007_evidence_repro_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing_indexes = {idx["name"] for idx in insp.get_indexes("findings")}
    if "uq_findings_project_dedup" not in existing_indexes:
        op.create_index(
            "uq_findings_project_dedup",
            "findings",
            ["project_id", "dedup_signature"],
            unique=True,
        )


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    existing_indexes = {idx["name"] for idx in insp.get_indexes("findings")}
    if "uq_findings_project_dedup" in existing_indexes:
        op.drop_index("uq_findings_project_dedup", table_name="findings")
