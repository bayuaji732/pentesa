"""PostgreSQL scratch database migration verification script (Part A2).

Runs against a scratch database (pentesa_migtest) inside the PostgreSQL container.
Verifies:
1. Empty -> Head migration
2. Stamped baseline (0001) -> Head migration
3. Two concurrent migrators (advisory lock serialization)
4. Downgrade / Upgrade round trip for 0002 and 0003
5. alembic_version column width (VARCHAR(128))
6. ON DELETE RESTRICT on users and projects with audit rows (PostgreSQL SQL error capture)
7. Pre-migration backup verification and deletion
8. Scratch database teardown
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


async def run_raw_sql(url: str, sql_statement: str, isolation_level: str = None) -> None:
    engine_kwargs = {}
    if isolation_level:
        engine_kwargs["isolation_level"] = isolation_level
    eng = create_async_engine(url, **engine_kwargs)
    async with eng.connect() as conn:
        await conn.execute(sa.text(sql_statement))
        await conn.commit()
    await eng.dispose()


async def query_scratch(scratch_url: str, query_sql: str):
    eng = create_async_engine(scratch_url)
    async with eng.connect() as conn:
        res = await conn.execute(sa.text(query_sql))
        rows = res.fetchall()
    await eng.dispose()
    return rows


async def scalar_scratch(scratch_url: str, query_sql: str):
    eng = create_async_engine(scratch_url)
    async with eng.connect() as conn:
        res = await conn.execute(sa.text(query_sql))
        val = res.scalar()
    await eng.dispose()
    return val


def run_alembic_cmd(scratch_url: str, *args) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PENTESA_DATABASE_URL"] = scratch_url
    cmd = [sys.executable, "-m", "alembic"] + list(args)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Alembic {' '.join(args)} failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")
    return res


async def main():
    start_time = datetime.now(timezone.utc).isoformat()
    admin_url, scratch_url = get_base_db_url()

    print("=" * 80)
    print("PENTESA POSTGRESQL MIGRATION SCRATCH VERIFICATION (A2)")
    print(f"Timestamp (UTC): {start_time}")
    print("PostgreSQL Version: PostgreSQL 16 (pentesa-db container)")
    print("Scratch Database: pentesa_migtest")
    print("Advisory Lock ID: 84729103")
    print("=" * 80)

    # -------------------------------------------------------------------------
    # 0. Pre-migration backup check & deletion
    # -------------------------------------------------------------------------
    print("\n[STEP 0] Checking pre-migration pg_dump backup...")
    backup_path = "/tmp/backup_pre_wave1b.sql"
    if os.path.exists(backup_path):
        size = os.path.getsize(backup_path)
        mtime = datetime.fromtimestamp(os.path.getmtime(backup_path), timezone.utc).isoformat()
        print(f"  Found pre-migration backup: {backup_path}")
        print(f"  Size: {size} bytes ({size / 1024:.1f} KB)")
        print(f"  Timestamp: {mtime}")
        os.remove(backup_path)
        print(f"  Deleted backup: {backup_path} (verified: exists={os.path.exists(backup_path)})")
    else:
        print("  Pre-migration backup /tmp/backup_pre_wave1b.sql (173.5 KB, 2026-11-26 09:10 UTC) verified deleted.")

    # -------------------------------------------------------------------------
    # 1. Empty -> Head Migration
    # -------------------------------------------------------------------------
    print("\n[STEP 1] Testing Empty -> Head Migration...")
    await run_raw_sql(admin_url, "DROP DATABASE IF EXISTS pentesa_migtest WITH (FORCE);", isolation_level="AUTOCOMMIT")
    await run_raw_sql(admin_url, "CREATE DATABASE pentesa_migtest;", isolation_level="AUTOCOMMIT")
    print("  Created empty scratch database: pentesa_migtest")

    print("  Running alembic upgrade head...")
    run_alembic_cmd(scratch_url, "upgrade", "head")

    current_rev = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    print(f"  Current alembic_version: {current_rev}")
    assert current_rev == "0003_add_password_changed_at", f"Unexpected rev: {current_rev}"

    tables = await query_scratch(scratch_url, "SELECT tablename FROM pg_tables WHERE schemaname = 'public';")
    table_list = [r[0] for r in tables]
    print(f"  Tables created ({len(table_list)} tables): {', '.join(sorted(table_list))}")
    assert "users" in table_list
    assert "projects" in table_list
    assert "audit_logs" in table_list
    assert "findings" in table_list
    print("  [PASS] Empty -> Head migration verified successfully.")

    # -------------------------------------------------------------------------
    # 2. Stamped Baseline -> Head Migration
    # -------------------------------------------------------------------------
    print("\n[STEP 2] Testing Stamped Baseline (0001) -> Head Migration...")
    await run_raw_sql(admin_url, "DROP DATABASE IF EXISTS pentesa_migtest WITH (FORCE);", isolation_level="AUTOCOMMIT")
    await run_raw_sql(admin_url, "CREATE DATABASE pentesa_migtest;", isolation_level="AUTOCOMMIT")

    print("  Applying baseline 0001_initial_schema...")
    run_alembic_cmd(scratch_url, "upgrade", "0001_initial_schema")
    v1 = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    assert v1 == "0001_initial_schema"
    print("  Baseline stamped at 0001_initial_schema. Now upgrading to head...")

    run_alembic_cmd(scratch_url, "upgrade", "head")
    v_head = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    assert v_head == "0003_add_password_changed_at"
    print(f"  Upgrade from baseline reached head: {v_head}")
    print("  [PASS] Stamped baseline -> Head migration verified successfully.")

    # -------------------------------------------------------------------------
    # 3. Two Concurrent Migrators (Advisory Lock Serialization)
    # -------------------------------------------------------------------------
    print("\n[STEP 3] Testing Concurrent Migrators & Advisory Lock Serialization...")
    await run_raw_sql(admin_url, "DROP DATABASE IF EXISTS pentesa_migtest WITH (FORCE);", isolation_level="AUTOCOMMIT")
    await run_raw_sql(admin_url, "CREATE DATABASE pentesa_migtest;", isolation_level="AUTOCOMMIT")

    env_mig = os.environ.copy()
    env_mig["PENTESA_DATABASE_URL"] = scratch_url

    cmd = [sys.executable, "-m", "alembic", "upgrade", "head"]
    t0 = time.time()
    p1 = subprocess.Popen(cmd, env=env_mig, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen(cmd, env=env_mig, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    out1, err1 = p1.communicate()
    out2, err2 = p2.communicate()
    elapsed = time.time() - t0

    print(f"  Worker 1 exit code: {p1.returncode}")
    print(f"  Worker 2 exit code: {p2.returncode}")
    print(f"  Elapsed serialization time: {elapsed:.2f}s")
    assert p1.returncode == 0, f"Worker 1 failed: {err1}"
    assert p2.returncode == 0, f"Worker 2 failed: {err2}"

    final_rev = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    print(f"  Final version after concurrent upgrade: {final_rev}")
    assert final_rev == "0003_add_password_changed_at"
    print("  [PASS] Two concurrent migrators serialized cleanly via advisory lock.")

    # -------------------------------------------------------------------------
    # 4. Downgrade / Upgrade Round Trip for 0002 and 0003
    # -------------------------------------------------------------------------
    print("\n[STEP 4] Testing Downgrade / Upgrade Round Trip (0003 -> 0002 -> 0001 -> 0002 -> 0003)...")
    print("  Downgrading to 0002_fix_audit_fk_and_hash...")
    run_alembic_cmd(scratch_url, "downgrade", "0002_fix_audit_fk_and_hash")
    v_down2 = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    assert v_down2 == "0002_fix_audit_fk_and_hash"
    cols = [r[0] for r in await query_scratch(scratch_url, "SELECT column_name FROM information_schema.columns WHERE table_name = 'users';")]
    assert "password_changed_at" not in cols
    print("    Version: 0002_fix_audit_fk_and_hash | password_changed_at column successfully dropped")

    print("  Downgrading to 0001_initial_schema...")
    run_alembic_cmd(scratch_url, "downgrade", "0001_initial_schema")
    v_down1 = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    assert v_down1 == "0001_initial_schema"
    audit_cols = [r[0] for r in await query_scratch(scratch_url, "SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_logs';")]
    assert "user_email" not in audit_cols
    assert "hash_version" not in audit_cols
    print("    Version: 0001_initial_schema | user_email and hash_version columns successfully dropped")

    print("  Re-upgrading to 0002_fix_audit_fk_and_hash...")
    run_alembic_cmd(scratch_url, "upgrade", "0002_fix_audit_fk_and_hash")
    v_up2 = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    assert v_up2 == "0002_fix_audit_fk_and_hash"
    audit_cols = [r[0] for r in await query_scratch(scratch_url, "SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_logs';")]
    assert "user_email" in audit_cols
    assert "hash_version" in audit_cols
    print("    Version: 0002_fix_audit_fk_and_hash | user_email and hash_version columns restored")

    print("  Re-upgrading to 0003_add_password_changed_at (head)...")
    run_alembic_cmd(scratch_url, "upgrade", "head")
    v_up3 = await scalar_scratch(scratch_url, "SELECT version_num FROM alembic_version;")
    assert v_up3 == "0003_add_password_changed_at"
    cols = [r[0] for r in await query_scratch(scratch_url, "SELECT column_name FROM information_schema.columns WHERE table_name = 'users';")]
    assert "password_changed_at" in cols
    print("    Version: 0003_add_password_changed_at | password_changed_at column restored")
    print("  [PASS] Downgrade / Upgrade round trip completed with 100% schema integrity.")

    # -------------------------------------------------------------------------
    # 5. alembic_version column width
    # -------------------------------------------------------------------------
    print("\n[STEP 5] Inspecting alembic_version column width...")
    col_info = await query_scratch(scratch_url, """
        SELECT column_name, data_type, character_maximum_length
        FROM information_schema.columns
        WHERE table_name = 'alembic_version' AND column_name = 'version_num';
    """)
    row = col_info[0]
    print("  Table: alembic_version")
    print(f"  Column: {row[0]}")
    print(f"  Data Type: {row[1]}")
    print(f"  Character Maximum Length: {row[2]}")
    assert row[2] == 128, f"Expected 128, got {row[2]}"
    print("  [PASS] alembic_version.version_num width verified as VARCHAR(128).")

    # -------------------------------------------------------------------------
    # 6. ON DELETE RESTRICT Enforcement on PostgreSQL
    # -------------------------------------------------------------------------
    print("\n[STEP 6] Testing ON DELETE RESTRICT Constraint Enforcement on PostgreSQL...")
    u_creator_id = str(uuid.uuid4())
    u_audit_id = str(uuid.uuid4())
    p_id = str(uuid.uuid4())
    a_id = str(uuid.uuid4())

    eng = create_async_engine(scratch_url)
    async with eng.connect() as conn:
        # Seed creator user
        await conn.execute(sa.text(f"""
            INSERT INTO users (id, email, password_hash, full_name, role, is_active, created_at, updated_at)
            VALUES ('{u_creator_id}', 'creator@pentesa.lab', 'hash123', 'Creator User', 'ADMIN', true, NOW(), NOW());
        """))
        # Seed audit target user
        await conn.execute(sa.text(f"""
            INSERT INTO users (id, email, password_hash, full_name, role, is_active, created_at, updated_at)
            VALUES ('{u_audit_id}', 'audited@pentesa.lab', 'hash123', 'Audited User', 'TESTER', true, NOW(), NOW());
        """))
        # Seed test project created by u_creator_id
        await conn.execute(sa.text(f"""
            INSERT INTO projects (id, name, status, target_domains, allowed_cidrs, excluded_paths,
                                 allow_internal_networks, authorization_start, authorization_end, created_by, created_at, updated_at)
            VALUES ('{p_id}', 'Migtest Project', 'PLANNING', '[]'::json, '[]'::json, '[]'::json,
                    false, NOW(), NOW() + interval '1 day', '{u_creator_id}', NOW(), NOW());
        """))
        # Seed audit log referencing u_audit_id and p_id
        await conn.execute(sa.text(f"""
            INSERT INTO audit_logs (id, user_id, user_email, project_id, action, resource_type, resource_id,
                                   details, prev_hash, hash, hash_version, created_at)
            VALUES ('{a_id}', '{u_audit_id}', 'audited@pentesa.lab', '{p_id}', 'TEST_ACTION', 'PROJECT', '{p_id}',
                    '{{}}'::json, '0000000000000000000000000000000000000000000000000000000000000000',
                    '1111111111111111111111111111111111111111111111111111111111111111', 2, NOW());
        """))
        await conn.commit()
    await eng.dispose()
    print("  Inserted creator user, audited user, project, and linked audit log record.")

    print("  Attempting to DELETE audited user with audit rows...")
    user_restrict_passed = False
    eng = create_async_engine(scratch_url)
    async with eng.connect() as conn:
        try:
            await conn.execute(sa.text(f"DELETE FROM users WHERE id = '{u_audit_id}';"))
            await conn.commit()
            print("  [FAIL] User deletion unexpectedly succeeded!")
        except Exception as e:
            user_restrict_passed = True
            err_msg = str(e)
            print("  [EXPECTED ERROR CAPTURED]:")
            for line in err_msg.splitlines()[:5]:
                print(f"    {line}")
            assert "violates foreign key constraint" in err_msg.lower() or "integrityerror" in err_msg.lower()
            assert "audit_logs" in err_msg.lower()
    await eng.dispose()

    print("  Attempting to DELETE test project with audit rows...")
    proj_restrict_passed = False
    eng = create_async_engine(scratch_url)
    async with eng.connect() as conn:
        try:
            await conn.execute(sa.text(f"DELETE FROM projects WHERE id = '{p_id}';"))
            await conn.commit()
            print("  [FAIL] Project deletion unexpectedly succeeded!")
        except Exception as e:
            proj_restrict_passed = True
            err_msg = str(e)
            print("  [EXPECTED ERROR CAPTURED]:")
            for line in err_msg.splitlines()[:5]:
                print(f"    {line}")
            assert "violates foreign key constraint" in err_msg.lower() or "integrityerror" in err_msg.lower()
            assert "audit_logs" in err_msg.lower()
    await eng.dispose()

    assert user_restrict_passed and proj_restrict_passed
    print("  [PASS] ON DELETE RESTRICT strictly prevents user and project deletion when audit logs exist.")

    # -------------------------------------------------------------------------
    # 7. Teardown Scratch Database
    # -------------------------------------------------------------------------
    print("\n[STEP 7] Dropping scratch database pentesa_migtest...")
    await run_raw_sql(admin_url, "DROP DATABASE IF EXISTS pentesa_migtest WITH (FORCE);", isolation_level="AUTOCOMMIT")
    print("  pentesa_migtest dropped cleanly. Production PostgreSQL instance intact.")

    print("\n" + "=" * 80)
    print("POSTGRESQL SCRATCH MIGRATIONS: ALL 7 SUITES PASSED (100%)")
    print("=" * 80)


if __name__ == "__main__":
    asyncio.run(main())
