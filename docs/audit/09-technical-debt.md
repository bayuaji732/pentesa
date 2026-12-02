# Pentesa — Technical Debt Register & Implemented-vs-Planned Matrix

> **Document Identifier:** `PENTESA-AUDIT-09-TECH-DEBT-V1.0`  
> **Audit Phase:** Phase 10B — Documentation Reconciliation (per `ADR-006`)  
> **Date:** 2026-12-02  
> **Status:** Complete (Final Audit State)  
> **Related Documents:** `docs/audit/03-defect-register.md`, `docs/audit/09-improvement-plan.md`, `docs/audit/10-improvement-roadmap.md`, `docs/audit/adr/README.md`

---

## 1. Audit Deliverable Filename Mapping (`00-master-prompt.md` vs. `docs/audit/`)

To preserve every historical audit artifact without breaking existing links or `MANIFEST.sha256` references, the table below maps the deliverable list in `docs/audit/00-master-prompt.md` (lines 270–280) to the actual files in `docs/audit/`:

| Master Prompt Deliverable | Actual File(s) in `docs/audit/` | Status / Notes |
|---|---|---|
| `01-repository-audit.md` | `docs/audit/01-repository-audit.md` | Present (exact match). |
| `02-requirement-traceability.md` | `docs/audit/02-requirement-traceability.md` | Present (reconciled in Phase 10A.3). |
| `03-functional-test-results.md` | `docs/audit/03-defect-register.md` + `docs/audit/evidence/phase2/phase2-summary.md` | Phase 2 functional/integration outcomes recorded in `phase2-summary.md`; `03-` slot used for living Master Defect Register. |
| `04-integration-test-results.md` | `docs/audit/04-risk-matrix.md` + `docs/audit/evidence/phase2/` | Integration results recorded in `evidence/phase2/`; `04-` slot used for Risk Matrix. |
| `05-pentest-benchmark-results.md` | `docs/audit/05-pentest-benchmark-results.md` + `docs/audit/05b-advanced-pentest-validation.md` | Present (Phase 3 & Phase 4 benchmarks). |
| `06-agent-evaluation.md` | `docs/audit/06-agent-evaluation.md` | Present (Phase 5 evaluation). |
| `07-security-assessment.md` | `docs/audit/07-security-assessment.md` | Present (Phase 6 & 6b security audit). |
| `08-findings-quality-assessment.md` | `docs/audit/08-findings-quality-assessment.md` + `docs/audit/08b-reliability-performance.md` | Present (Phase 7 & Phase 8 assessments). |
| `09-technical-debt.md` | `docs/audit/09-technical-debt.md` *(this document)* + `docs/audit/09-improvement-plan.md` | Created in Phase 10B; existing `09-improvement-plan.md` retained unchanged. |
| `10-improvement-roadmap.md` | `docs/audit/10-improvement-roadmap.md` | Present (reconciled post-Wave 2c). |
| *(Phase 10 deliverable)* | `docs/audit/11-final-assessment.md` | Created in Phase 10C. |

---

## 2. Implemented vs. Planned Capabilities Matrix

Per `ADR-006` (Code and empirical evidence are the source of truth), the table below distinguishes what is **actually implemented and verified in the running stack** from what remains **planned/post-audit**:

| Subsystem / Capability | Original Design Spec (`docs/01`–`24`) | Actual Implementation State (Final Code) | Governing ADR | Target Wave |
|---|---|---|---|---|
| **Workflow Orchestration Engine** | LangGraph cyclic state graph with conditional edges | Custom Python Async DAG (`services/orchestrator/supervisor.py`) executing 7 sequential agent stages in-process inside `pentesa-api` | `ADR-001`, `ADR-006` | Post-Phase 10 (Wave 3) |
| **Worker Queue & Task Broker** | Distributed Celery worker consuming Redis broker | `services/execution_engine/worker.py` is an async polling loop; workflows run in-process via `asyncio.create_task` in `pentesa-api` (`NI-06`) | `ADR-001`, `ADR-006` | Post-Phase 10 (Wave 3) |
| **Durable Workflow Checkpointing** | PostgreSQL `PostgresSaver` checkpoints with 15s crash resumption | **Not Implemented** (`DEFECT-REL-01`). In-memory workflow execution; API restart terminates active workflows. | `ADR-001` | Post-Phase 10 (Wave 3) |
| **AI Agent Roster** | 15 dedicated agent classes (`docs/05-agent-specifications.md`) | **7 concrete agent classes** (`AGT-01` Planner, `AGT-03` Recon, `AGT-05` WSTG, `AGT-07` AuthZ, `AGT-09` Vuln, `AGT-11` Validation, `AGT-15` Reporting); remaining 8 roles consolidated (`NI-02`). | `ADR-006` | Reconciled (No rewrite planned) |
| **CLI Security Tools (Tier 2/3)** | 18 tools including Katana, Httpx, Playwright, Subfinder (`docs/09-tool-integrations.md`) | **Tier 1 implemented:** `nuclei`, `ffuf`, and custom Python HTTP/vuln/authz probers. **Katana, Httpx, Playwright, Subfinder are Not Implemented** (`NI-04`); `subfinder` removed from `ReconnaissanceAgent.allowed_tools` in Wave 2a. | `ADR-002`, `ADR-011` | Post-Phase 10 (Wave 3/4; unblocked by Wave 2b `NI-03`) |
| **Enterprise SSO (OIDC / SAML 2.0)** | Local JWT/bcrypt auth (`apps/api/routers/auth.py`) | **Not Implemented** (Design accepted in `ADR-010`). Local JWT (60-min access token, bcrypt cost 12, `change-password` endpoint with `password_changed_at` invalidation) is active. | `ADR-010` | Post-Phase 10 (Enterprise Hardening) |
| **Dynamic Skill Runtime (`skills/`)** | Dynamic `SKILL.md` loader with JSON Schema execution (`docs/16-skill-system.md`) | **Not Implemented** (`NI-05`). The 18 `SKILL.md` files are static documentation/prompt references only. | `ADR-006` | Post-Phase 10 (Wave 4) |
| **Layer-2 / Layer-3 Egress Control** | Scope-aware egress proxy on `internal: true` network (`NI-03`) | **Implemented & Verified (Wave 2b / Gate 8).** `pentesa-egress-proxy` + `pentesa-edge` + `pentesa-internal` (`internal: true`), per-job push allowlist, DNS re-resolution & IP pinning, exact AI-gateway IP pinning. | `ADR-011` | **Complete (Wave 2b / Gate 8)** |
| **PDF Corporate Report Engine** | HTML + PDF PTES reports (`docs/15-reporting-specification.md`) | **Implemented & Verified (Wave 1c / Gate 6 / Gate 7).** ReportLab Platypus (`reportlab==5.1.3`) PDF-only renderer with bundled OFL fonts; legacy HTML retired (`422`). | `ADR-008` | **Complete (Wave 1c / Gate 7)** |
| **Database Migrations** | Alembic reversible migrations (`docs/10-database-design.md`) | **Implemented & Verified (Wave 1b / Gate 5).** Alembic revisions `0001`–`0008` with PostgreSQL advisory lock and fail-closed `DATABASE_URL` check. | `ADR-007` | **Complete (Wave 1b / Gate 5)** |
| **CVSS Scoring** | CVSS v3.1 / v4.0 scoring | **Implemented & Verified (Wave 1b-ii / Gate 5).** FIRST CVSS v4.0 (`cvss==3.6`) with `ESTIMATED`/`REVIEWED` provenance and calibration API. | `ADR-009` | **Complete (Wave 1b-ii)** |
| **Frontend Runtime** | Next.js App Router (`apps/web`) | **Implemented & Verified (Wave 2c).** `next@15.5.24` + `react@19.1.0`; `/api` proxied via `pentesa-edge` (`nginx.conf`); 0 prod-reachable HIGH/CRITICAL advisories. | `ADR-005` | **Complete (Wave 2c)** |

---

## 3. Categorized Technical Debt Inventory

### 3.1 Architecture & Reliability Debt
1. **`DEFECT-REL-01` (P1 — Open):** Workflows execute in-memory inside `pentesa-api` (`_ACTIVE_WORKFLOW_TASKS`). `services/execution_engine/worker.py` is an idle polling loop (`NI-06`). Process restart permanently terminates in-flight scans without PostgreSQL checkpoint resumption (`ADR-001`).
2. **`DEFECT-SAFE-01` (P2 — Open):** No sliding-window 5xx/timeout error-rate circuit breaker exists in outbound HTTP/tool runners. Standard reconciled to 15% over 30s in `ADR-003`; implementation deferred to Wave 3.
3. **`DEFECT-SCAL-01` (P2 — Open):** `apps/api/routers/discovery.py` uses offset pagination (`LIMIT/OFFSET`), and `apps/api/routers/findings.py` lacks keyset cursor pagination (`ADR-004`). Under 10,000 endpoints at 50 concurrency, P95 latency degrades beyond 200 ms.
4. **`NI-09` (P3 — Open):** `scan_schedules` and `scan_jobs` recurring scheduler tables/cron engine are not implemented.

### 3.2 Detection, Authorization & Coverage Debt
1. **`DEFECT-AUTH-02` / `P4-AUTH-01` (P1 — Open):** `AuthorizationAgent` (`AGT-07`) does not bind authenticated `AuthProfile` credentials from the AES-256-GCM vault into multi-identity probe sessions (`FR-AB-01`, `FR-AB-02`, `FR-AB-03`). BOLA/IDOR and privilege escalation remain unverified on authenticated targets.
2. **`P2-COV-01` (P2 — Open):** `VulnerabilityAgent` (`AGT-09`) active prober lacks CMDi (`CWE-78`, `/cmd/ping`) and SSRF (`CWE-918`, `/ssrf/fetch`) payload/signature classes; shell errors are misclassified as `CWE-89` and SQLi payloads are sent to `/ssrf/fetch`. Documented in `docs/audit/evidence/phase9/gate7/j2_detection_gap.md`.
3. **`DEFECT-BUSL-01` (P2 — Open):** No automated business-logic anomaly detection (price tampering, coupon race concurrency) and no `FLAGGED_FOR_HUMAN_REVIEW` finding status.
4. **`DEFECT-CHAIN-01` (P2 — Open):** Flat finding data model without vulnerability chaining / attack-path graph foreign keys.
5. **`P2-RECON-01` / `DISCO-SPA-01` / `NI-04` (P2 — Open):** Blind crawling of headless APIs returning 404 on `/` yields 0 endpoints without automatic `ffuf` fallback; SPA technology fingerprinting misses headerless JS apps; Katana/Httpx/Subfinder runners are not implemented.
6. **CWE/WSTG/CVSS Mapping Coverage Debt (Gate 7 J7):** `packages/common/cwe_wstg_references.json` covers 9/65 CWEs and `packages/common/cvss_vectors.json` covers 7/65 CWEs. Draft entries for the 7 practically emitted gap classes (`CWE-78`, `CWE-284`, `CWE-352`, `CWE-434`, `CWE-538`, `CWE-639`, `CWE-942`) are staged in `docs/audit/evidence/phase9/gate7/j7_mapping_proposals.md` awaiting security-reviewer approval before loading into product JSON files.

### 3.3 Security, Hygiene & Dependency Debt
1. **`SEC-LEAK-02` (P1 — Mitigated; History Purge Pending):** Historical commit `55c0a09` referenced `benchmark-admin` credentials in `benchmark/setup_engagement_and_scope_check.py`. Account is deactivated and code uses untracked env fallback (`14ce83d`), but git history rewrite vs. private-remote retention decision awaits user approval (`docs/audit/evidence/hygiene/final-purge-plan.md`).
2. **`DEFECT-REP-01` / Gate 7 J6 (P3 — Open):** Report download endpoint (`GET /api/v1/projects/{project_id}/reports/{report_id}/download`) accepts the JWT as a `?token=` query parameter, risking leakage via access logs, browser history, and Referer headers. Proposed fix: UI `fetch()` with `Authorization: Bearer` header + `Blob` download. (`VIEWER` download access is documented as intended per RBAC matrix.)
3. **`DEFECT-DEP-02` (P3 — Open):** Build-time transitive moderate/high advisory in nested `postcss@8.4.31` (unreachable at runtime in `apps/web`).
4. **`P3-API-01` (P3 — Open):** Missing `DELETE /api/v1/users/{id}` route (users are deactivated via `is_active=False` to preserve `ON DELETE RESTRICT` audit chain integrity).
5. **`COMP-STALE-01` & `P3-INFRA-02` (P3 — Open):** Retired/stale compose files (`infrastructure/docker-compose.prod.yml`, `docker-compose.sec.yml`) await user-approved purge per `final-purge-plan.md`.

### 3.4 Test Harness Debt
1. **`P2-TEST-01` (P2 — Open):** `benchmark/p6b/test_runner_p6b.py` prompt-injection battery uses direct model-level calls + keyword matching rather than end-to-end workflow state assertions (no tool call, no scope change, no DB mutation).
2. **`P3-TEST-01` (P3 — Open):** `benchmark/p6b/test_runner_p6b.py` RBAC matrix uses placeholder UUIDs / empty request bodies causing 124/215 expected-allow cells to return 404/422 instead of exercising full authorized business logic.
3. **Ground-Truth Addendum (`Gate 7 J3`):** Frozen `benchmark/ground_truth.yaml` labels `/ssti/secure` as `GT-SSTI-01-S` (secure against SSTI), but live replay (`docs/audit/evidence/phase9/gate7/j3_ssti_secure_adjudication.md`) proved the endpoint renders raw unescaped HTML (`<script>alert(...)</script>`), making it a genuine Reflected XSS vulnerability. Frozen GT is preserved; adjudicated scoring counts `/ssti/secure` XSS as a true positive.
