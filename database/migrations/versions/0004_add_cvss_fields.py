"""add_cvss_fields

Revision ID: 0004_add_cvss_fields
Revises: 0003_add_password_changed_at
Create Date: 2026-11-27 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0004_add_cvss_fields"
down_revision: Union[str, None] = "0003_add_password_changed_at"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


CWE_CVSS4_MAPPINGS = {
    "CWE-89": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "score": 9.3,
        "severity": "Critical",
    },
    "CWE-78": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        "score": 10.0,
        "severity": "Critical",
    },
    "CWE-22": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
        "score": 8.7,
        "severity": "High",
    },
    "CWE-918": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N",
        "score": 9.2,
        "severity": "Critical",
    },
    "CWE-639": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        "score": 7.1,
        "severity": "High",
    },
    "CWE-862": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        "score": 7.1,
        "severity": "High",
    },
    "CWE-79": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:L/SI:L/SA:N",
        "score": 5.1,
        "severity": "Medium",
    },
    "CWE-352": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
        "score": 5.1,
        "severity": "Medium",
    },
}


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = [c["name"] for c in insp.get_columns("findings")]

    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if "cvss_version" not in cols:
        if is_postgres:
            op.add_column("findings", sa.Column("cvss_version", sa.String(10), server_default="4.0", nullable=False))
            op.add_column("findings", sa.Column("cvss_source", sa.String(20), server_default="ESTIMATED", nullable=False))
            op.add_column("findings", sa.Column("cvss_reviewed_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=True))
            op.add_column("findings", sa.Column("cvss_reviewed_at", sa.DateTime(timezone=True), nullable=True))
        else:
            with op.batch_alter_table("findings") as batch_op:
                batch_op.add_column(sa.Column("cvss_version", sa.String(10), server_default="4.0", nullable=False))
                batch_op.add_column(sa.Column("cvss_source", sa.String(20), server_default="ESTIMATED", nullable=False))
                batch_op.add_column(sa.Column("cvss_reviewed_by", sa.Uuid(), sa.ForeignKey("users.id", name="fk_findings_cvss_reviewed_by", ondelete="RESTRICT"), nullable=True))
                batch_op.add_column(sa.Column("cvss_reviewed_at", sa.DateTime(timezone=True), nullable=True))

    # Deterministic backfill
    for cwe, data in CWE_CVSS4_MAPPINGS.items():
        bind.execute(
            sa.text(
                "UPDATE findings SET "
                "cvss_vector = :vec, "
                "cvss_score = :score, "
                "severity = :sev, "
                "cvss_source = 'ESTIMATED', "
                "cvss_version = '4.0' "
                "WHERE UPPER(cwe_id) = :cwe AND cvss_reviewed_by IS NULL"
            ),
            {"vec": data["vector"], "score": data["score"], "sev": data["severity"], "cwe": cwe}
        )

    mapped_cwes = list(CWE_CVSS4_MAPPINGS.keys())
    bind.execute(
        sa.text(
            "UPDATE findings SET "
            "cvss_vector = NULL, "
            "cvss_score = NULL, "
            "cvss_source = 'ESTIMATED', "
            "cvss_version = '4.0' "
            "WHERE cvss_reviewed_by IS NULL AND (cwe_id IS NULL OR UPPER(cwe_id) NOT IN :mapped)"
        ).bindparams(sa.bindparam("mapped", expanding=True)),
        {"mapped": mapped_cwes}
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if is_postgres:
        op.drop_column("findings", "cvss_reviewed_at")
        op.drop_column("findings", "cvss_reviewed_by")
        op.drop_column("findings", "cvss_source")
        op.drop_column("findings", "cvss_version")
    else:
        with op.batch_alter_table("findings") as batch_op:
            batch_op.drop_column("cvss_reviewed_at")
            batch_op.drop_column("cvss_reviewed_by")
            batch_op.drop_column("cvss_source")
            batch_op.drop_column("cvss_version")
