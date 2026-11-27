"""add_dedup_fields

Revision ID: 0005_dedup_fields
Revises: 0004_add_cvss_fields
Create Date: 2026-11-27 12:00:00.000000

"""
import hashlib
from typing import Sequence, Union
from urllib.parse import urlparse

from alembic import op
import sqlalchemy as sa


revision: str = "0005_dedup_fields"
down_revision: Union[str, None] = "0004_add_cvss_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    cols = [c["name"] for c in insp.get_columns("findings")]

    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if "dedup_signature" not in cols:
        if is_postgres:
            op.add_column("findings", sa.Column("dedup_signature", sa.String(64), nullable=True))
            op.add_column("findings", sa.Column("occurrence_count", sa.Integer, server_default="1", nullable=False))
            op.create_index("ix_findings_dedup_signature", "findings", ["dedup_signature"])
        else:
            with op.batch_alter_table("findings") as batch_op:
                batch_op.add_column(sa.Column("dedup_signature", sa.String(64), nullable=True))
                batch_op.add_column(sa.Column("occurrence_count", sa.Integer, server_default="1", nullable=False))
                batch_op.create_index("ix_findings_dedup_signature", ["dedup_signature"])

    # Deterministic backfill for existing findings
    rows = bind.execute(sa.text(
        "SELECT f.id, f.project_id, f.affected_parameter, f.cwe_id, e.url_path, e.http_method "
        "FROM findings f "
        "LEFT JOIN endpoints e ON f.endpoint_id = e.id;"
    )).fetchall()

    for r in rows:
        fid, pid, param, cwe, path, method = r[0], r[1], r[2], r[3], r[4], r[5]
        clean_path = (path or "global").strip()
        if clean_path:
            parsed = urlparse(clean_path)
            clean_path = (parsed.path or "/").rstrip("/") if len(parsed.path or "/") > 1 else (parsed.path or "/")
        clean_method = (method or "GET").strip().upper()
        clean_param = (param or "").strip().lower()
        clean_cwe = (cwe or "").strip().upper()
        sig_raw = f"{pid}|{clean_path.lower()}|{clean_method}|{clean_param}|{clean_cwe}"
        sig = hashlib.sha256(sig_raw.encode("utf-8")).hexdigest()

        bind.execute(
            sa.text(
                "UPDATE findings SET dedup_signature = :sig, occurrence_count = 1 "
                "WHERE id = :fid AND dedup_signature IS NULL"
            ),
            {"sig": sig, "fid": fid}
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind is not None and bind.dialect.name == "postgresql"

    if is_postgres:
        op.drop_index("ix_findings_dedup_signature", table_name="findings")
        op.drop_column("findings", "occurrence_count")
        op.drop_column("findings", "dedup_signature")
    else:
        with op.batch_alter_table("findings") as batch_op:
            batch_op.drop_index("ix_findings_dedup_signature")
            batch_op.drop_column("occurrence_count")
            batch_op.drop_column("dedup_signature")
