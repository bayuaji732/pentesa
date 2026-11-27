"""PostgreSQL scratch database migration verification for Wave 1b-ii migrations.

Tests migrations 0004 through 0007 on a scratch database (pentesa_migtest)
inside the PostgreSQL container, including upgrade, downgrade round-trip,
deterministic backfill validation, and clean teardown.
"""

import asyncio
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
import uuid

import sqlalchemy as sa
from sqlalchemy.ext.asyncio import create_async_engine


def get_base_db_url() -> tuple[str, str]:
    url = os.getenv("PENTESA_DATABASE_URL", "")
    if not url:
        raise RuntimeError("PENTESA_DATABASE_URL environment variable is required")
    base_parts = url.rsplit("/", 1)
    return base_parts[0] + "/postgres", base_parts[0] + "/pentesa_migtest"


async def main():
    start_time = datetime.now(timezone.utc).isoformat()
    admin_url, scratch_url = get_base_db_url()

    print("=" * 80)
    print("PENTESA WAVE 1b-ii POSTGRESQL SCRATCH MIGRATION VERIFICATION")
    print(f"Timestamp (UTC): {start_time}")
    print("Database Engine: PostgreSQL 16 (pentesa-db)")
    print("Scratch DB: pentesa_migtest")
    print("=" * 80)

    # 1. Setup fresh scratch database
    print("\n[STEP 1] Recreating scratch database 'pentesa_migtest'...")
    eng_admin = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    async with eng_admin.connect() as conn:
        await conn.execute(sa.text("DROP DATABASE IF EXISTS pentesa_migtest;"))
        await conn.execute(sa.text("CREATE DATABASE pentesa_migtest;"))
    await eng_admin.dispose()
    print("  Scratch database 'pentesa_migtest' created.")

    # 2. Upgrade to 0003 baseline
    print("\n[STEP 2] Migrating to 0003 baseline...")
    env_mig = os.environ.copy()
    env_mig["PENTESA_DATABASE_URL"] = scratch_url
    cmd = [sys.executable, "-m", "alembic", "upgrade", "0003_add_password_changed_at"]
    res = subprocess.run(cmd, env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0003 upgrade failed: {res.stderr}"
    print("  0003 baseline migration applied.")

    # Seed sample findings to test backfill in 0004
    eng = create_async_engine(scratch_url)
    async with eng.connect() as conn:
        # Create user & project first
        u_id = str(uuid.uuid4())
        p_id = str(uuid.uuid4())
        f1_id = str(uuid.uuid4())
        f2_id = str(uuid.uuid4())
        f3_id = str(uuid.uuid4())
        await conn.execute(sa.text(f"""
            INSERT INTO users (id, email, password_hash, full_name, role, is_active, created_at, updated_at)
            VALUES ('{u_id}', 'tester@pentesa.lab', 'hash', 'Test User', 'ADMIN', true, NOW(), NOW());
        """))
        await conn.execute(sa.text(f"""
            INSERT INTO projects (
                id, name, target_domains, allowed_cidrs, excluded_paths, allow_internal_networks,
                authorization_start, authorization_end, created_by, status, created_at, updated_at
            ) VALUES (
                '{p_id}', 'Mig Test Project', '["example.com"]'::json, '[]'::json, '[]'::json, false,
                NOW(), NOW() + INTERVAL '30 days', '{u_id}', 'ACTIVE', NOW(), NOW()
            );
        """))
        await conn.execute(sa.text(f"""
            INSERT INTO findings (id, project_id, title, description, severity, status, confidence, detection_source, cwe_id, is_simulated, created_at, updated_at)
            VALUES 
                ('{f1_id}', '{p_id}', 'SQLi Test', 'SQLi desc', 'Medium', 'Detected', 'High', 'nuclei', 'CWE-89', false, NOW(), NOW()),
                ('{f2_id}', '{p_id}', 'XSS Test', 'XSS desc', 'Low', 'Detected', 'High', 'nuclei', 'CWE-79', false, NOW(), NOW()),
                ('{f3_id}', '{p_id}', 'Unknown CWE Test', 'Unknown desc', 'Low', 'Detected', 'Low', 'manual', 'CWE-9999', false, NOW(), NOW());
        """))
        await conn.commit()
    print("  Seeded sample findings with CWE-89, CWE-79, and CWE-9999.")

    # 3. Upgrade to 0004_add_cvss_fields
    print("\n[STEP 3] Upgrading to 0004_add_cvss_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0004_add_cvss_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0004 upgrade failed: {res.stderr}\n{res.stdout}"
    print("  0004 migration executed successfully.")

    # Verify columns and deterministic backfill
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0004_add_cvss_fields"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'findings';"
        ))).fetchall()]
        assert "cvss_version" in cols
        assert "cvss_source" in cols
        assert "cvss_reviewed_by" in cols
        assert "cvss_reviewed_at" in cols

        # Check backfill values
        rows = (await conn.execute(sa.text(
            "SELECT cwe_id, cvss_vector, cvss_score, severity, cvss_source, cvss_version FROM findings ORDER BY cwe_id;"
        ))).fetchall()
        for r in rows:
            print(f"    CWE: {r[0]} | Vector: {r[1]} | Score: {r[2]} | Sev: {r[3]} | Source: {r[4]} | Ver: {r[5]}")

        # CWE-79 check
        r_79 = next(r for r in rows if r[0] == "CWE-79")
        assert float(r_79[2]) == 5.1
        assert r_79[3] == "Medium"
        assert r_79[4] == "ESTIMATED"
        assert r_79[5] == "4.0"

        # CWE-89 check
        r_89 = next(r for r in rows if r[0] == "CWE-89")
        assert float(r_89[2]) == 9.3
        assert r_89[3] == "Critical"
        assert r_89[4] == "ESTIMATED"
        assert r_89[5] == "4.0"

        # CWE-9999 check (unmapped -> None)
        r_9999 = next(r for r in rows if r[0] == "CWE-9999")
        assert r_9999[1] is None
        assert r_9999[2] is None
        assert r_9999[4] == "ESTIMATED"
        assert r_9999[5] == "4.0"
    print("  [PASS] 0004 deterministic backfill validated.")

    # 4. Downgrade 0004 -> 0003
    print("\n[STEP 4] Downgrading 0004 -> 0003_add_password_changed_at...")
    res = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0003_add_password_changed_at"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0004 downgrade failed: {res.stderr}"
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0003_add_password_changed_at"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'findings';"
        ))).fetchall()]
        assert "cvss_version" not in cols
        assert "cvss_reviewed_by" not in cols
    print("  [PASS] 0004 downgrade verified successfully.")

    # 5. Re-upgrade 0004
    print("\n[STEP 5] Re-upgrading to 0004_add_cvss_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0004_add_cvss_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0004 re-upgrade failed: {res.stderr}"
    print("  [PASS] 0004 re-upgrade round trip verified.")

    # 6. Upgrade 0005_dedup_fields
    print("\n[STEP 6] Upgrading to 0005_dedup_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0005_dedup_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0005 upgrade failed: {res.stderr}\n{res.stdout}"
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0005_dedup_fields"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'findings';"
        ))).fetchall()]
        assert "dedup_signature" in cols
        assert "occurrence_count" in cols

        # Check backfill values
        rows = (await conn.execute(sa.text(
            "SELECT title, dedup_signature, occurrence_count FROM findings ORDER BY title;"
        ))).fetchall()
        for r in rows:
            print(f"    Title: {r[0]} | Dedup Signature: {r[1]} | Count: {r[2]}")
            assert r[1] is not None
            assert len(r[1]) == 64
            assert r[2] == 1
    print("  [PASS] 0005 deterministic backfill validated.")

    # 7. Downgrade 0005 -> 0004
    print("\n[STEP 7] Downgrading 0005 -> 0004_add_cvss_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0004_add_cvss_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0005 downgrade failed: {res.stderr}"
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0004_add_cvss_fields"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'findings';"
        ))).fetchall()]
        assert "dedup_signature" not in cols
        assert "occurrence_count" not in cols
    print("  [PASS] 0005 downgrade verified successfully.")

    # 8. Re-upgrade 0005
    print("\n[STEP 8] Re-upgrading to 0005_dedup_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0005_dedup_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0005 re-upgrade failed: {res.stderr}"
    print("  [PASS] 0005 re-upgrade round trip verified.")

    # 9. Upgrade 0006_finding_assignment
    print("\n[STEP 9] Upgrading to 0006_finding_assignment...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0006_finding_assignment"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0006 upgrade failed: {res.stderr}\n{res.stdout}"
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0006_finding_assignment"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'findings';"
        ))).fetchall()]
        assert "assigned_to" in cols
    print("  [PASS] 0006 upgrade verified.")

    # 10. Downgrade 0006 -> 0005
    print("\n[STEP 10] Downgrading 0006 -> 0005_dedup_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0005_dedup_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0006 downgrade failed: {res.stderr}"
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0005_dedup_fields"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'findings';"
        ))).fetchall()]
        assert "assigned_to" not in cols
    print("  [PASS] 0006 downgrade verified successfully.")

    # 11. Re-upgrade 0006
    print("\n[STEP 11] Re-upgrading to 0006_finding_assignment...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0006_finding_assignment"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0006 re-upgrade failed: {res.stderr}"
    print("  [PASS] 0006 re-upgrade round trip verified.")

    # 12. Upgrade 0007_evidence_repro_fields
    print("\n[STEP 12] Upgrading to 0007_evidence_repro_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0007_evidence_repro_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0007 upgrade failed: {res.stderr}\n{res.stdout}"
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0007_evidence_repro_fields"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'finding_evidence';"
        ))).fetchall()]
        assert "original_request_url" in cols
        assert "redirect_chain" in cols
        assert "expected_status_code" in cols
        assert "final_destination_url" in cols
    print("  [PASS] 0007 upgrade verified.")

    # 13. Downgrade 0007 -> 0006
    print("\n[STEP 13] Downgrading 0007 -> 0006_finding_assignment...")
    res = subprocess.run([sys.executable, "-m", "alembic", "downgrade", "0006_finding_assignment"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0007 downgrade failed: {res.stderr}"
    async with eng.connect() as conn:
        rev = (await conn.execute(sa.text("SELECT version_num FROM alembic_version;"))).scalar()
        assert rev == "0006_finding_assignment"
        cols = [r[0] for r in (await conn.execute(sa.text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'finding_evidence';"
        ))).fetchall()]
        assert "original_request_url" not in cols
        assert "redirect_chain" not in cols
        assert "expected_status_code" not in cols
        assert "final_destination_url" not in cols
    print("  [PASS] 0007 downgrade verified successfully.")

    # 14. Re-upgrade 0007
    print("\n[STEP 14] Re-upgrading to 0007_evidence_repro_fields...")
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "0007_evidence_repro_fields"], env=env_mig, capture_output=True, text=True)
    assert res.returncode == 0, f"0007 re-upgrade failed: {res.stderr}"
    print("  [PASS] 0007 re-upgrade round trip verified.")

    # 15. Teardown
    await eng.dispose()
    eng_admin = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    async with eng_admin.connect() as conn:
        await conn.execute(sa.text("DROP DATABASE IF EXISTS pentesa_migtest;"))
    await eng_admin.dispose()
    print("\n[STEP 15] Teardown complete. Scratch DB dropped.")
    print("=" * 80)
    print("ALL MIGRATION CHECKS PASSED ON POSTGRESQL SCRATCH DATABASE.")
    print("=" * 80)


if __name__ == "__main__":
    asyncio.run(main())
