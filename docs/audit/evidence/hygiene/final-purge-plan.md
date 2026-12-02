# Pentesa — Final Repository & Environment Purge Plan (Phase 10D)

> **Document Identifier:** `PENTESA-AUDIT-10D-PURGE-PLAN-V1.0`  
> **Date:** 2026-12-02  
> **Status:** **PLAN ONLY — NO DELETIONS AND NO GIT HISTORY REWRITES EXECUTED**  
> **Pre-Purge Tag:** `audit-final` (created prior to any cleanup action)  
> **Governing Rules:** ENV RULES v2 — NEVER delete/overwrite `.env.production`; NEVER prune Docker volumes (`docker volume prune` / `docker compose down -v` strictly prohibited).

---

## 1. Repository File & Directory Classification

Every top-level file and directory in `c:\Users\User2\Documents\work\pentesa` is classified into one of four categories:

| Path | Category | Rationale | References / `MANIFEST.sha256` Impact |
|---|---|---|---|
| `agents/` | `KEEP-PRODUCT` | Core 7-agent AI penetration testing engine (`AGT-01`..`AGT-15`, LLM provider). | Referenced by runtime & unit suites. |
| `apps/` | `KEEP-PRODUCT` | FastAPI backend (`apps/api/`) and Next.js 15.5.24 frontend (`apps/web/`). | Referenced by `docker-compose.yml` & Playwright smoke. |
| `database/` | `KEEP-PRODUCT` | SQLAlchemy models, Alembic migrations (`0001`–`0008`), seeders. | Referenced by runtime & migrations. |
| `infrastructure/docker/`, `infrastructure/edge/` | `KEEP-PRODUCT` | Active `Dockerfile.api`, `Dockerfile.web`, `nginx.conf` (`pentesa-edge`). | Referenced by root `docker-compose.yml`. |
| `integrations/` | `KEEP-PRODUCT` | Active Tier-1 tool runners (`nuclei`, `ffuf`). | Referenced by runtime & unit tests. |
| `packages/` | `KEEP-PRODUCT` | Shared config, security, audit, HTTP client, schemas, CVSS/CWE JSON data. | Referenced by all services. |
| `services/` | `KEEP-PRODUCT` | Orchestrator, scope engine, discovery engine, evidence engine, reporting engine, `egress_proxy/`. | Referenced by runtime & unit tests. |
| `fonts/`, `data/` | `KEEP-PRODUCT` | Bundled OFL fonts (`Carlito`, `Liberation Sans`) & wordlists/evidence mount root. | Referenced by `renderer.py` & `docker-compose.yml`. |
| `scripts/` | `KEEP-PRODUCT` | Operational scripts (e.g., `scripts/change_password.py`). | Referenced by runbooks & Wave 1b-i. |
| `skills/` | `KEEP-PRODUCT` | 18 `SKILL.md` capability specifications (documented as static reference per `NI-05`/`ADR-006`). | Referenced by `docs/16-skill-system.md`. |
| `docs/00..24-*.md`, `docs/decisions/`, `ENVIRONMENTS.md`, `README.md` | `KEEP-PRODUCT` | Living product, architecture, and environment docs (reconciled per `ADR-006`). | Referenced by onboarding & ADRs. |
| `docker-compose.yml`, `docker-compose.bench-attach.yml`, `alembic.ini`, `pyproject.toml`, `requirements.txt`, `requirements-dev.txt`, `uv.lock`, `.env.example`, `.env.production.example`, `.dockerignore`, `.gitignore`, `.gitattributes`, `.github/` | `KEEP-PRODUCT` | Authoritative deployment, dependency lock, CI, and environment templates. | Referenced by builds & CI. |
| `.env.production` *(gitignored)* | `KEEP-PRODUCT` (PROTECTED) | Live production secrets & gateway config. **NEVER delete, overwrite, commit, or print.** | Excluded from git via `.gitignore`. |
| `docs/audit/` (reports, `adr/`, `evidence/`, `patches/`) | `KEEP-AUDIT-RECORD` | Immutable audit trail (Phases 1–10), ADRs `001`–`011`, and SHA-256 manifested evidence. | **Protected by `MANIFEST.sha256` files** across `phase2`..`phase10`. Do NOT modify or delete. |
| `tests/` | `KEEP-REGRESSION` | Unit & regression test suites (`346+` host / `348+` container tests). | Required for CI & ongoing regression gates. |
| `benchmark/` (frozen `ground_truth*.yaml`, `score*.py`, `bench_app/`, `canary/`, `docker-compose.bench.yml`, `p5..p8` harnesses) | `KEEP-REGRESSION` | Frozen benchmark targets, ground truths, and scorers for post-audit Wave 3/4 re-measurement. | Referenced by `docs/audit/` & `MANIFEST.sha256` hashes. Keep frozen files intact. |
| `specs/`, `test-plans/` | `KEEP-AUDIT-RECORD` | Original project specifications and test plans. | Referenced by `01-repository-audit.md`. |
| `docker-compose.sec.yml` | `RETIRED` | Legacy Phase 6 security-test compose overlay; superseded by `pentesa-prod` + `pentesa-egress-proxy`. | Referenced in `docs/audit/03-defect-register.md` (`P3-INFRA-02`) and `07-security-assessment.md` as historical; NOT in any `MANIFEST.sha256`. Safe to `git rm` upon approval. |
| `infrastructure/docker-compose.prod.yml` | `RETIRED` | Stale duplicate production compose with hardcoded placeholder password (`COMP-STALE-01`); superseded by root `docker-compose.yml`. | Referenced in `03-defect-register.md` (`COMP-STALE-01`) as quarantined; NOT in any `MANIFEST.sha256`. Safe to `git rm` upon approval. |
| `docker-compose.test.yml` | `RETIRED` (optional) | Legacy test compose; superseded by `docker-compose.yml` + `pytest`. Verify no CI workflow references it before `git rm`. | Check `.github/workflows/` before removal; NOT in any `MANIFEST.sha256`. |
| `.scratch/` *(untracked local)* | `RETIRED` | Ad-hoc Wave 1c/Gate 5 scratch scripts & temporary SQLite DBs (`b3_test.db`, `host_test.db`, `prototype_template*.pdf`). | Untracked; zero `MANIFEST.sha256` impact. Safe to delete locally upon approval. |
| `pentesa.db`, `test_pentesa.db` *(untracked local)* | `RETIRED` | Local host SQLite test artifacts created by host `pytest` runs. | Untracked; zero `MANIFEST.sha256` impact. Safe to delete locally upon approval. |
| `benchmark/p6/seed_sec_environment.py`, `benchmark/p6b/hotfix_cleanup_and_demo_prep.py`, `benchmark/p9/run_wave1a_acceptance.py` | `RETIRED` (superseded runners) | One-off phase runners superseded by `tests/unit/` and Phase 10 final harnesses. | Historical references in `docs/audit/evidence/phase6/` & `phase9/`; NOT in `MANIFEST.sha256`. Optional archive or `git rm` upon approval. |

---

## 2. Docker & Host Cleanup List (Post-Approval Only)

> [!CAUTION]
> **NEVER run `docker volume prune`, `docker system prune --volumes`, or `docker compose down -v`.** Production PostgreSQL (`pentesa_pgdata`) and Redis volumes must remain intact.

1. **Stop Benchmark Stack (when benchmarking is finished):**
   - `docker compose -f benchmark/docker-compose.bench.yml down` *(NO `-v`)* — stops `bench-pentesa-app`, `bench-juiceshop`, `bench-dvwa`, `bench-webgoat`, `bench-crapi-*`, and `bench-canary-sensor`.
2. **Detach `pentesa-egress-proxy` from `pentesa-bench-net` (when returning to normal non-bench operation):**
   - Recreate prod stack using `docker compose up -d` (without `-f docker-compose.bench-attach.yml`).
3. **Host Temp & Build Cache Cleanup (safe, volume-preserving):**
   - Remove local `.scratch/`, `test_pentesa.db*`, `pentesa.db`, and `/tmp/p10_*` inside `pentesa-api`.
   - Optional: `docker image prune -f` (dangling untagged build layers only; never touch named volumes).

---

## 3. Git History, Remote Contents & Secret Rotation Status

### 3.1 Remote & Exposed Secret Status
- **Configured Remote:** `origin -> https://github.com/bayuaji732/pentesa.git`
- **`SEC-LEAK-01` (P0 — Closed / Rotated):**
  - Historical commits `a1af61f`, `5cede9b`, `fbb2e31`, `afad8b1` contained `docker-compose.phase2.yml` and `docs/audit/evidence/phase2/r1_default_admin.txt` with 5 development/Phase-2 credentials.
  - **Status:** `docker-compose.phase2.yml` retired via `git rm`; upstream LiteLLM gateway API key rotated; live production secrets isolated exclusively in gitignored `.env.production`.
- **`SEC-LEAK-02` (P1 — Mitigated; History Purge Pending):**
  - Historical commit `55c0a09` referenced `benchmark-admin` password in `benchmark/setup_engagement_and_scope_check.py`.
  - **Status:** Account `benchmark-admin` is deactivated (`is_active=False`) in production PostgreSQL; script updated in `14ce83d` to use untracked env fallback.

### 3.2 Git History Remediation Options (User Decision Required)

| Option | Description | Pros | Cons / Impact |
|---|---|---|---|
| **Option A (Recommended): Keep History + Private Remote + Rotated Secrets + Sanitized Snapshot** | Keep the private audit repository history intact as the immutable compliance record; verify `origin` (`github.com/bayuaji732/pentesa`) is **Private**; confirm all `SEC-LEAK-01` secrets are rotated and `SEC-LEAK-02` `benchmark-admin` remains deactivated; if external sharing is ever needed, export a clean single-commit snapshot (`git archive`) to a separate repo. | Preserves all **55+ signed/referenced audit tags** (`gt-frozen-3b`, `phase2-final`..`phase10-complete`, `audit-final`) and every `Git SHA` cited in `MANIFEST.sha256` and evidence headers; zero broken provenance. | Historical plaintext strings remain visible to collaborators with read access to the private audit repo (mitigated because secrets are rotated / account deactivated). |
| **Option B: Rewrite History with `git filter-repo`** | Run `git filter-repo --invert-paths --path docker-compose.phase2.yml` + blob-callback scrubbing `benchmark/setup_engagement_and_scope_check.py` (commit `55c0a09`) and `docs/audit/evidence/phase2/r1_default_admin.txt`, then force-push all branches and tags to `origin` and contact GitHub Support to clear cached PR/commit views. | Removes historical secret literals from git object store. | **Breaks every commit SHA from `a1af61f` onward**, invalidating **50+ tags** (`phase2-final`, `gt-frozen-3b`, `phase3-complete`..`wave2c-complete`, `audit-final`, `phase10-complete`) and making every `Git SHA:` header in `docs/audit/evidence/phase2..phase10/` point to orphaned/non-existent commits. Requires coordinated force-push and re-clone by all contributors. |

---

## 4. Approval Gate
No files have been deleted and no git history has been altered. Please reply with:
1. Approval to execute Section 1 (`RETIRED` file removals) and Section 2 (Docker/host cleanup), and
2. Selection of **Option A** (Recommended) or **Option B** (`git filter-repo`) for Section 3.
