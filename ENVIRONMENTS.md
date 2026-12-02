# Pentesa — Platform Deployment & Testing Environments

> **Document Identifier:** PENTESA-ENVIRONMENTS-V2.0  
> **Status:** Authoritative Architecture Reference  
> **Governance:** Strict Environment Isolation Standard (No Cross-Environment State Contamination)  

---

## 1. Overview & Isolation Topology

Pentesa maintains strict separation across three official containerized environments:

```
+----------------------------------------------------------------------------------------------------+
|                                    HOST MACHINE (Windows / Docker)                                 |
+------------------------------------+-----------------------------------+---------------------------+
| 1. DEVELOPMENT (`pentesa-dev`)     | 2. PRODUCTION (`pentesa-prod`)     | 3. LAB TARGETS (`bench`)  |
| - Compose: `docker-compose.yml`    | - Compose: `docker-compose.yml`   | - Compose: `.bench.yml`   |
| - API: 127.0.0.1:8000              | - API: 127.0.0.1:8000             | - crAPI, JuiceShop, DVWA  |
| - Web: 127.0.0.1:3000              | - Web: 127.0.0.1:3000             | - WebGoat, pentesa-bench  |
| - Config: `.env` (debug/local)     | - Config: `.env.production`       | - bench-canary-sensor     |
| - Net: `pentesa-internal`          | - Net: `pentesa-internal`         | - Net: `pentesa-bench-net`|
|                                    |                                   |        `pentesa-canary-net`|
+------------------------------------+-----------------------------------+---------------------------+
```

---

## 2. Granular Environment Specifications

### 2.1 Development Environment (`pentesa-dev`)
- **Configuration:** `.env` (local dev settings, verbose logging, debug instrumentation).
- **Compose Manifest:** [`docker-compose.yml`](file:///c:/Users/User2/Documents/work/pentesa/docker-compose.yml) (plain `docker compose up -d` starts strictly on `pentesa-internal`; benchmark target network attachment is strictly explicit via `-f docker-compose.yml -f docker-compose.bench-attach.yml` for benchmark cycles).
- **Purpose:** Day-to-day feature development, unit testing, and fast-feedback local loops.
- **Port Allocations:**
  - `pentesa-api`: `127.0.0.1:8000`
  - `pentesa-web`: `127.0.0.1:3000`
  - `pentesa-db`: Internal `5432`
  - `pentesa-redis`: Internal `6379`
- **Network Boundaries:** `pentesa-internal` bridge network.

---

### 2.2 Production Engagement Stack (`pentesa-prod`)
- **Configuration:** Untracked `.env.production` (`PENTESA_ENV=production`, `PENTESA_DEBUG=false`, AES-256-GCM vault).
- **Compose Manifest:** [`docker-compose.yml`](file:///c:/Users/User2/Documents/work/pentesa/docker-compose.yml) (plain `docker compose up -d` starts strictly on `pentesa-internal`; benchmark target network attachment is strictly explicit via `-f docker-compose.yml -f docker-compose.bench-attach.yml` for benchmark cycles).
- **Project Name:** `pentesa-prod`
- **Purpose:** Primary platform runtime for user engagements, authorized production assessments, and audited platform security benchmark verification.
- **Port Allocations:**
  - `pentesa-api`: `127.0.0.1:8000`
  - `pentesa-web`: `127.0.0.1:3000`
  - `pentesa-db`: Internal `5432` (unexposed to host loopback)
  - `pentesa-redis`: Internal `6379` (unexposed to host loopback)
- **Volume Isolation:** `pentesa-pgdata`, `pentesa-redisdata`, `pentesa-reports`, `pentesa-evidence`.
- **Network Boundaries:** `pentesa-internal` bridge network.
- **Safety Rule:** Audit testing against `pentesa-prod` is permitted strictly under the Phase 6 Supplement protocol: mandatory pre-test full backup (`pg_dump` + volume replicas), throwaway `p6test-` accounts only, zero direct database modifications outside rolled-back transactions, temporary network attachment with verified detachment, and full restoration verification back to baseline.

#### 2.2.1 Deployment & Upgrade Lifecycle for Platform Recipients
- **Fresh Install on an Empty Database:**
  1. Configure `.env.production` from `.env.example` with cryptographically secure secret keys and initial admin credentials.
  2. Launch stack: `docker compose -p pentesa-prod --env-file .env.production up -d --build`.
  3. The one-shot `migration` service applies all Alembic database revisions (`alembic upgrade head`) before API and worker services begin processing. The API server then provisions the initial administrator specified in `PENTESA_BOOTSTRAP_ADMIN_*`.
- **Existing Install Upgrade:**
  1. Fetch latest changes: `git pull origin main`.
  2. Deploy updates: `docker compose -p pentesa-prod --env-file .env.production up -d --build`.
  3. The one-shot `migration` service detects the existing database state and applies any new schema revisions (e.g. `0002_fix_audit_fk_and_hash`, `0003_add_password_changed_at`) under PostgreSQL transactional advisory lock serialization (`84729103`). All existing accounts, projects, findings, and cryptographic audit trails are preserved without corruption or data loss.

---

### 2.3 Vulnerability Benchmark Target Lab (`pentesa-bench`)
- **Compose Manifest:** `benchmark/docker-compose.bench.yml`
- **Project Name:** `benchmark`
- **Purpose:** Running-stack targets for vulnerability detection evaluation.
- **Components:**
  - `bench-pentesa-app`: Custom vulnerable FastAPI fixture with SQLi, SSTI, BOLA, price tampering, coupon races.
  - `bench-juiceshop`: OWASP Juice Shop v15.
  - `bench-crapi-*`: OWASP crAPI microservice suite.
  - `bench-dvwa`: Damn Vulnerable Web Application.
  - `bench-webgoat`: OWASP WebGoat.
  - `bench-canary-sensor`: Internal honeypot / canary sensor (`9099`) used to verify zero out-of-scope egress.
- **Networks:** `pentesa-bench-net`, `pentesa-canary-net`.

---

## 3. Retired Environments

### 3.1 Security Audit Stack (`pentesa-sec`) & Stale Prod Compose — RETIRED & PURGED (Gate 9 A6)
- **Status:** **RETIRED, DECOMMISSIONED, AND REMOVED FROM WORKING TREE (2026-12-02, Gate 9 A6)**
- **Git Retirement Tags:** `p6-sec-env-retired`, `audit-closed`
- **Removed Files:** `docker-compose.sec.yml` (`P3-INFRA-02`) and `infrastructure/docker-compose.prod.yml` (`COMP-STALE-01`) were removed via `git rm` in Gate 9 A6 (preserved in git history under Option A; zero `MANIFEST.sha256` impact). Local `.scratch/` and untracked host SQLite DBs (`pentesa.db`, `test_pentesa.db*`) were deleted.
- **Retained Lab Assets:** `benchmark/docker-compose.bench.yml`, `docker-compose.bench-attach.yml`, and all benchmark target container images are retained for future regression benchmarking; the 12 bench/third-party target containers (`bench-pentesa-app`, `bench-canary-sensor`, `bench-juiceshop`, `bench-dvwa`, `bench-webgoat`, `bench-crapi-*`) were stopped via `docker stop` without pruning volumes or images.
- **Prod Volumes Preserved:** Production containers (`pentesa-api`, `pentesa-worker`, `pentesa-web`, `pentesa-db`, `pentesa-redis`, `pentesa-egress-proxy`, `pentesa-edge`) and named volumes (`pentesa-pgdata`, `pentesa-redisdata`, `pentesa-reports`, `pentesa-evidence`) plus `.env.production` were **not** touched or pruned.
- **Historical `pentesa-sec` Decommissioning Proof:**
  - Spun down via `docker compose -p pentesa-sec --env-file .env.sec -f docker-compose.sec.yml down -v`.
  - Ephemeral `pentesa-sec-*` volumes, bridge network `pentesa-sec-internal`, and untracked `.env.sec` securely deleted.

---

## 4. Production Environment (`pentesa-prod`) Operational Policy (ENV RULES v2)

In accordance with ENV RULES v2, snapshot restores and pre-test backups have been decommissioned:
- **Test-Only Data:** The target `pentesa-prod` database contains only benchmark and evaluation data; no real client assets exist.
- **Critical Asset Protection:** The sole asset requiring protection is `.env.production`. It must never be deleted, overwritten, or printed.
- **Throwaway Entities:** Any test users and projects must use designated prefixes (`p6test-`, `p7test-`, `p8test-`). Projects must be deleted via API; users must be deactivated via API (due to `P3-API-01`).
- **Network Boundaries (Updated Wave 2b / ADR-011):** `pentesa-internal` is configured with `internal: true` (zero default gateway). `pentesa-api`, `pentesa-worker`, `pentesa-web`, `pentesa-db`, and `pentesa-redis` reside strictly on `pentesa-internal` and NEVER attach to `pentesa-bench-net` or `pentesa-canary-net`. During benchmark cycles, **ONLY `pentesa-egress-proxy`** attaches to `pentesa-bench-net` (via `docker-compose.bench-attach.yml`), and **ZERO** production containers attach to `pentesa-canary-net`. Host access (`127.0.0.1:8000`, `127.0.0.1:3000`) is mediated by `pentesa-edge` (`nginx:1.27-alpine`).
- **End-of-Step State Verification:**
  - Delete or deactivate all throwaway objects.
  - Verify prod API healthy through edge (`http://127.0.0.1:8000/healthz` 200, UI `/login` 200).
  - Real admin login returns HTTP 200.
  - Default `admin@example.com` returns HTTP 401 Unauthorized.
  - `benchmark-admin` is verified inactive (`is_active = false`).
  - `docker inspect` invariant: ONLY `pentesa-egress-proxy` may attach to `pentesa-bench-net`; `pentesa-api`, `pentesa-worker`, `pentesa-web`, `pentesa-db`, `pentesa-redis`, and `pentesa-edge` are NOT attached to `pentesa-bench-net` or `pentesa-canary-net`, and ZERO prod containers attach to `pentesa-canary-net`.
  - Live audit chain verified cryptographically.
- **Disaster Recovery:** If `pentesa-prod` breaks beyond repair, the recovery procedure is:
  ```powershell
  docker compose -p pentesa-prod down -v
  docker compose -p pentesa-prod --env-file .env.production up -d
  ```
  The platform bootstraps fresh from `.env.production`. No backups are kept.

### 4.1 Cross-Platform Containerized Unit Test Execution
To run the automated unit test suite in an identical Linux environment regardless of host OS without host Python dependency issues:
```bash
docker run --rm -v "${PWD}:/app" -w /app -e PENTESA_ENV=test -e PENTESA_ALLOW_TEST_SQLITE=1 -e PENTESA_LLM_PROVIDER=mock -e PENTESA_LAYER2_EGRESS_ENABLED=true pentesa-prod-worker sh -c "pip install -q aiosqlite && pytest tests/unit -v"
```

---

## 5. Repository Hygiene

To prevent artifact drift, clutter, and unverified files across benchmark evaluation cycles:
- **Scratch Workspace:** All temporary scripts, exploratory code, and intermediate dumps must reside in `.scratch/` (gitignored).
- **Harness Placement:** Test runners, cleanup scripts, and fixtures must be located exclusively in `benchmark/pN/` (e.g. `benchmark/p6/`, `benchmark/p7/`, `benchmark/p8/`).
- **Evidence Placement:** All raw output, forensic captures, matrices, and cost logs must be stored exclusively in `docs/audit/evidence/phaseN/` with forensic headers and recorded in `MANIFEST.sha256`.
- **Step Cleanliness Gate:** At the conclusion of every benchmark step, the working tree must be clean:
  ```powershell
  git status
  git clean -nd  # Dry-run check for untracked files
  ```
- **Executed Final Purge (Gate 9 A6 — `audit-closed`):**
  1. History **Option A** executed: git history preserved intact without rewrite (user makes remote private); `audit-final` and `audit-closed` tags preserved.
  2. `RETIRED` files removed: `docker-compose.sec.yml`, `infrastructure/docker-compose.prod.yml`, local `.scratch/`, and local SQLite DBs (`pentesa.db`, `test_pentesa.db*`).
  3. Retained: `docs/audit/` (all 21+ SHA-256 manifests passing), frozen ground truths (`benchmark/ground_truth*.yaml`), deterministic scorers (`benchmark/score*.py`), `benchmark/docker-compose.bench.yml`, `docker-compose.bench-attach.yml`, and bench images.
  4. Stopped: 12 bench/third-party target containers stopped via `docker stop` only; **no** volume prune, **no** system prune, and **no** production volume wipe executed.

