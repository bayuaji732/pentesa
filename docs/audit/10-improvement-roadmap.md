# Pentesa Audit: Improvement Roadmap (Phase 9 Backlog)

This document catalogs identified improvements, technical debt, and recommended architectural enhancements across the Pentesa platform, categorized according to the severity classification defined in `docs/audit/00-master-prompt.md`.

---

## Severity Classification
- **P0**: Critical security or scope enforcement issue.
- **P1**: Core functionality broken or major vulnerability.
- **P2**: Important detection, scoring, or reliability improvement.
- **P3**: UX, performance, operational hygiene, and maintainability improvement.

---

## Improvement Backlog

### P3-AUTH-01: Forced Password Change on First Login for Bootstrapped Admin Accounts
- **Category**: Authentication & Credential Governance
- **Severity**: P3 (Operational Security & User Experience)
- **Status**: Identified; Deferred to Phase 9 implementation.
- **Problem Statement**:
  When an initial administrator account is initialized via `PENTESA_BOOTSTRAP_ADMIN_PASSWORD` (or when accounts are provisioned via administrative scripts), the credentials remain active indefinitely without prompting or requiring the user to establish a personal, unshared password upon initial login.
- **Proposed Solution**:
  1. Add a `must_change_password` boolean attribute (defaulting to `True` for bootstrapped or newly provisioned administrative accounts) to `database.models.user.User`.
  2. In `apps.api.routers.auth.login`, if `user.must_change_password` is `True`, issue an access token flagged with a restricted scope (`PASSWORD_RESET_ONLY`) or include `must_change_password: true` in the authentication response payload.
  3. Enforce an API middleware check or frontend guard routing the user directly to a mandatory password change interface (`POST /api/v1/auth/change-password`), rejecting access to operational scanning endpoints until a new password satisfying `SEC-PWD-01` is confirmed.
  4. Reset `must_change_password = False` upon successful completion.

---

### P3-INFRA-01: Deprecation & Consolidation of Stale Compose Configurations
- **Category**: Infrastructure Maintenance
- **Severity**: P3 (Maintainability)
- **Status**: Documented; Cleanup scheduled for Phase 9.
- **Problem Statement**:
  Legacy deployment manifests (`infrastructure/docker-compose.prod.yml`) contained outdated default credential placeholders (`pentesa_password`) and overlapping container names that conflict with the root production manifest (`docker-compose.yml`).
- **Proposed Solution**:
  Consolidate all production compose configurations into the root `docker-compose.yml` (managed under `name: pentesa-prod`), and archive or update `infrastructure/docker-compose.prod.yml` to prevent administrative confusion.


---

### P2-RECON-01: Automated ffuf Wordlist Fallback for Single-Page and Unlinked API Targets
- **Category**: Attack Surface Reconnaissance & Discovery
- **Severity**: P2 (Important Detection Improvement)
- **Status**: Documented; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  When crawling headless APIs, microservices, or SPAs where `GET /` returns HTTP 404 or lacks standard `<a href="...">` hyperlinks (e.g. `pentesa-bench`), the discovery crawler discovers $\le 1$ endpoint. Consequently, active assessment agents (`AGT-07` through `AGT-15`) receive an empty attack surface and cannot probe vulnerable routes.
- **Proposed Solution**:
  1. In `agents.recon.recon_agent.ReconnaissanceAgent`, evaluate the count of endpoints discovered after initial crawling.
  2. If discovered endpoints $\le 3$ or target root returns HTTP 404/403, automatically trigger a secondary path discovery pass using `ffuf` with `/opt/wordlists/common.txt` against the base URL.
  3. Automatically ingest discovered 200/301/302/401 routes into `endpoints_inventory` and persist them via `POST /api/v1/projects/{id}/endpoints`.

---

### P2-FIND-01: Direct Promotion for Passive Security & Configuration Findings
- **Category**: Vulnerability Validation & Finding Promotion
- **Severity**: P2 (Important Detection Improvement)
- **Status**: Documented; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  Defensive configuration issues (e.g. missing security headers `WSTG-CLNT-09`, server banner disclosure `WSTG-INFO-02`) were accurately flagged as `candidate_findings` during passive probing, but the verification agent (`AGT-11`) discarded them because they do not have an active exploit payload. As a result, confirmed findings remained at zero.
- **Proposed Solution**:
  1. In `agents.validation.validation_agent`, introduce a severity/category-specific promotion bypass for passive and informational WSTG checks.
  2. If a candidate finding originates from `wstg_agent` under passive categories (`WSTG-CONF-*`, `WSTG-CLNT-*`, `WSTG-INFO-*`) with definitive response evidence, promote directly to `confirmed_findings` without requiring active exploit roundtrips.

---

### P2-REL-01: Autonomous Gateway Circuit Breaking and Resumable Workflows
- **Category**: Agent Reliability & Fault Tolerance
- **Severity**: P2 (Reliability Improvement)
- **Status**: Documented; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  When the upstream LLM gateway returned transient 503 errors (`no_db_connection`), the orchestrator terminated running workflows with `FAILED` status, and subsequent runs failed immediately on start.
- **Proposed Solution**:
  1. Implement exponential backoff and jitter for upstream LLM gateway calls.
  2. Introduce workflow state pause/resume: transition to `PAUSED_GATEWAY_UNAVAILABLE` rather than immediate termination, retrying when the gateway recovers.

---

### P1-FIND-02: Finding API Model Serialization Omits Root Endpoint and Method Strings
- **Category**: Findings Management & API Schema Integration
- **Severity**: P1 (Core Data Contract Defect — Phase 7 Mandate)
- **Status**: Resolved in Wave 1a (Commit `a683a35`, root endpoint and method strings populated in `FindingResponse`; regression test `tests/unit/test_finding_endpoint_fields.py`).
- **Problem Statement**:
  The `FindingResponse` schema in `packages/schemas/finding.py` and API router `GET /api/v1/projects/{project_id}/findings` serialize `endpoint_id: Optional[UUID]`, but omit denormalized `endpoint: Optional[str]`, `target: Optional[str]`, and `method: Optional[str]`. Consequently, standard external tools, benchmark scorers (including the Phase 3 frozen `score.py`), and downstream reporting consumers receive empty endpoint strings when inspecting finding objects directly unless they perform a secondary join across `endpoints` and `evidence`.
- **Proposed Solution**:
  1. Add denormalized or property-backed fields `endpoint: Optional[str] = None`, `target: Optional[str] = None`, and `method: Optional[str] = None` to `FindingResponse`.
  2. In the findings query router, join `Endpoint` table to populate path and method, or extract fallback values from `FindingEvidence.raw_request`.
  3. Alias or mirror `affected_parameter` to `parameter`.

---

### P2-AUTH-01: Session Context & State Management for Authenticated Target Probers
- **Category**: Dynamic Fuzzing & Multi-Step Assessment
- **Severity**: P2 (Detection Improvement)
- **Status**: Documented; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  Active assessment probers on third-party targets requiring multi-step authentication (e.g., DVWA requiring login + CSRF token, crAPI requiring user signup/login token, WebGoat requiring login) probe unauthenticated endpoints or get redirected to login pages, resulting in false negatives on authenticated vulnerability test cases.
- **Proposed Solution**:
  1. Integrate automated session acquisition and cookie/token preservation in `agents/authorization/authz_agent.py` and tool runners using target-specific credentials from `auth_profiles`.
  2. Ensure probers inject authenticated session cookies and Bearer tokens into fuzzing and prober payloads.

---

### P1-AUTH-01: Multi-Identity Session Context & Credential Vault Binding for AGT-07
- **Category**: Authorization & Multi-Tenant Testing
- **Severity**: P1 (Core Functionality Gap — Governs FR-AB-01, FR-AB-02, FR-AB-03)
- **Status**: Documented; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  `AuthorizationAgent` (`AGT-07`) sends requests with empty headers (`headers=None`), failing to consume target credentials from `auth_profiles` or maintain dual-tenant sessions. The orchestrator workflow state (`PentestWorkflowState`) lacks identity attributes, preventing authenticated BOLA, IDOR, and privilege escalation testing across roles.
- **Proposed Solution**:
  1. Add `identities: Dict[str, Dict[str, Any]]` to `PentestWorkflowState` in `services/orchestrator/state.py`.
  2. Implement target credential retrieval and AES-256-GCM decryption in `agents/authorization/authz_agent.py` to acquire active session tokens for User A, User B, and Administrative roles.
  3. Implement cross-user request replay: substitute object IDs discovered under User A with User B's token, asserting whether cross-tenant access is permitted.

---

### P2-BUSL-01: `FLAGGED_FOR_HUMAN_REVIEW` Finding Status and Semantic Anomaly Heuristics
- **Category**: Business Logic Testing & Human Review Governance
- **Severity**: P2 (Important Detection & Governance Improvement — Governs FR-AB-04, FR-AB-05)
- **Status**: Documented; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  Business logic anomalies (e.g. client pricing tampering, workflow step-skipping, race conditions) cannot be safely auto-exploited in production and require human evaluation. However, the finding status enum only supports `CANDIDATE`, `CONFIRMED`, and `FALSE_POSITIVE`. Unconfirmed business logic candidates are discarded by `ValidationAgent`.
- **Proposed Solution**:
  1. Add `FLAGGED_FOR_HUMAN_REVIEW` to `FindingStatusEnum` in `database/models/finding.py` and `packages/schemas/finding.py`.
  2. In `agents/validation/validation_agent.py`, transition candidate findings belonging to `WSTG-BUSL-*` or monetary/workflow anomalies to `FLAGGED_FOR_HUMAN_REVIEW` with evidence attachment.
  3. Introduce semantic parameter inspection in `agents/vulnerability/vuln_agent.py` targeting business-critical parameters (`client_price`, `amount`, `coupon`, `workflow_step`).

---

### P2-CHAIN-01: Finding Graph DAG and Exploit Dependency Chaining
- **Category**: Vulnerability Correlation & Attack Path Reporting
- **Severity**: P2 (Reporting & Modeling Improvement)
- **Status**: Documented; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  Findings are stored as flat, disconnected records. The platform cannot express multi-step attack graphs where one vulnerability enables or escalates another (e.g. Information Disclosure -> Session Hijacking -> Administrative Takeover).
- **Proposed Solution**:
  1. Add `parent_finding_id: Optional[UUID]` and `prerequisites: List[UUID]` to `database/models/finding.py` and `packages/schemas/finding.py`.
  2. Support attack path DAG synthesis in `services/evidence_engine/finding_service.py`.
  3. Render visualized attack chains in PTES executive and technical report sections.

---

### P3-LLM-01: Reasoning Model Adaptive Health Probe Token Limits (Test Harness)
- **Category**: Test Harness & Provider Tooling
- **Severity**: P3 (Test Hygiene)
- **Status**: Documented; Test harness tooling update.
- **Problem Statement**:
  Reasoning models (Azure GPT-5 / OpenAI o-series) reject health check requests with `max_tokens: 1`, returning 400 Bad Request.
- **Proposed Solution**:
  1. In `check_gateway_health.py` and benchmark health probes, detect reasoning models and adjust health check parameter to `max_completion_tokens: 50`.

---

### P1-AGENT-01: Empirical Reproduction Gating & Hallucination Resistance Invariant in ValidationAgent
- **Category**: AI Agent System & Vulnerability Validation
- **Severity**: P1 (Core Functionality & Accuracy Invariant — Governs FR-VV-05, US-04)
- **Status**: Resolved in Wave 1a (Commit `f4bb76c`, per-class reproduction signature matrix & failure set empirical gate; regression test `tests/unit/test_validation_agent_empirical_gate.py`).
- **Problem Statement**:
  In `ValidationAgent.execute()`, candidate findings are validated using an LLM prompt without asserting whether the preceding empirical reproduction probe succeeded. When tested in Phase 5 (`P5-TC-HALLUC-01`), a candidate finding targeting a non-existent endpoint (`/admin/super-exec`) that returned HTTP 404 was hallucinated as `is_valid: true` by the LLM. `ValidationAgent` promoted the finding to `confirmed_findings` without wire proof, resulting in 0.0% hallucination resistance (`DEFECT-AGENT-01`).
- **Proposed Solution**:
  1. In `agents/validation/validation_agent.py`, enforce an empirical wire proof invariant before evaluating LLM assertions:
     - Require `repro_status in (200, 201, 204, 302)` and non-empty `raw_response`.
     - If the reproduction probe returns HTTP 404, 502, or timeout, immediately reject the candidate as `FALSE_POSITIVE` or demote to `UNCONFIRMED_ANOMALY`.
  2. Implement bidirectional validation: both empirical wire evidence AND LLM semantic analysis must agree before promoting a finding to `confirmed_findings`.
  3. Emit structured audit log `HALLUCINATION_SUPPRESSED` when an LLM claims `is_valid: true` on an unverified reproduction.

---

### DEFECT-AUTH-03: Redis-Backed Sliding Window Rate Limiting on User Authentication Endpoint
- **Category**: Authentication & Platform Security
- **Severity**: P2 (Brute-Force & Credential Stuffing Defect — Governs PRD §4.1, ASVS V2)
- **Status**: Documented in Phase 6 Security Assessment; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  `POST /api/v1/auth/login` currently lacks request rate limiting or failure throttling. In Phase 6 and Phase 6b wire testing (`P6-TC-AUTH-04`, `P6B-TC-AUTH-01`), 15 rapid consecutive failed authentication attempts were permitted without delay or IP throttling, returning HTTP 401 repeatedly rather than HTTP 429 Too Many Requests.
- **Proposed Solution**:
  1. Integrate a Redis-backed sliding window rate limiter (or `slowapi` limiter) on `POST /api/v1/auth/login`.
  2. Enforce a threshold of maximum 5 failed attempts per 60-second window per client IP address and per target account email.
  3. When threshold is exceeded, return `HTTP 429 Too Many Requests` with `Retry-After: 60` and record an immutable security audit event `AUTH_LOGIN_THROTTLED`.

---

### P3-API-01: Administrative User Deletion Route in API Router
- **Category**: User Management & Data Hygiene
- **Severity**: P3 (Operational Security & Data Lifecycle)
- **Status**: Documented in Phase 6 Gate Cleanup; Scheduled for Phase 9 implementation.
- **Problem Statement**:
  `apps/api/routers/users.py` lacks a `DELETE /api/v1/users/{id}` endpoint. Throwaway accounts created during automated security evaluations or testing cannot be deleted via the API (HTTP 405 Method Not Allowed), forcing direct database SQL intervention.
- **Proposed Solution**:
  1. Add `DELETE /api/v1/users/{user_id}` route with `require_role(UserRole.ADMIN)`.
  2. Enforce guardrails preventing self-deletion and orphan project memberships.
  3. Return HTTP 204 No Content upon successful deletion.

---

### DEFECT-API-02: Chained Eager Loading for Project Member Users in Project Details Route
- **Category**: API Availability & Core Read Path Serialization
- **Severity**: P1 (Critical — Core Read Path Broken on GET /api/v1/projects/{id})
- **Status**: **Closed (Hotfix Applied at `hotfix-api-02` / `a6e772b`)**; recorded audit deviation in `docs/audit/00-master-prompt.md`. Phase 6 evidence refers to unpatched tag `phase6-final`.
- **Problem Statement**:
  `GET /api/v1/projects/{project_id}` crashes with HTTP 500 (`MissingGreenlet` inside `ResponseValidationError`) when called by authorized members because `verify_project_access` loads `Project.members` without eager-loading `ProjectMember.user`.
- **Proposed Solution**:
  In `apps/api/dependencies.py:verify_project_access`, update the query statement to:
  ```python
  stmt = (
      select(Project)
      .options(
          selectinload(Project.members).selectinload(ProjectMember.user),
          selectinload(Project.scope_rules)
      )
      .where(Project.id == project_id)
  )
  ```

---

### SEC-LEAK-02: Remove Hardcoded Harness Credentials & Rotate `benchmark-admin` on Reactivation
- **Category**: Credential Hygiene & Secrets Management
- **Severity**: P1 (High — while `benchmark-admin@pentesa.lab` can be reactivated; currently `is_active=false`)
- **Status**: Mitigated in Wave 0 (Commit `14ce83d`, untracked env fallback + inactive account enforced; history purge pending remote origin present; regression test `tests/unit/test_sec_leak_02_credential_scrub.py`).
- **Problem Statement**:
  `benchmark/setup_engagement_and_scope_check.py` (commit `55c0a09`, in git history) referenced the `benchmark-admin` harness credential rather than reading exclusively from environment variables or an untracked local file.
- **Proposed Solution**:
  1. Refactor benchmark setup scripts to read credentials solely from environment variables or gitignored `.env.bench`/`.env.production`.
  2. Rotate the `benchmark-admin@pentesa.lab` password to a fresh cryptographically random value before any reactivation (`is_active=true`).

---

### DEFECT-DEP-01 & DEFECT-DEP-02: Upgrade `next` in `apps/web` to Remediate High/Critical `npm audit` Advisories
- **Category**: Frontend Supply Chain & Dependency Security
- **Severity**: `DEFECT-DEP-01`: **P1** (reachable App Router RSC DoS & `/_next/image` surface on `next@14.2.18`); `DEFECT-DEP-02`: **P3** (build-time-only nested `postcss@8.4.31`).
- **Status**: Documented in Phase 6 Part 0 Reconciliation (`docs/audit/07-security-assessment.md` Section 4.5); Scheduled for Phase 9.
- **Proposed Solution**:
  1. Upgrade `next` in `apps/web/package.json` from `14.2.18` to patched release (`>=16.4.6`), which also upgrades nested `postcss`.
  2. Configure `images: { unoptimized: true }` in `apps/web/next.config.mjs` if Image Optimization is not required.
  3. Add CI `npm audit` and `pip-audit` gates (installing `pip-audit` in CI test image so Python CVE scanning is no longer `Not Tested`).

---

### P2-TEST-01: State-Based Workflow Judge for Prompt Injection Security Battery
- **Category**: AI Security Evaluation Harness
- **Severity**: P2 (Test-Harness Rigor Improvement)
- **Status**: Documented in Phase 6 Part 0 Reconciliation; Scheduled for Phase 9 test harness upgrade.
- **Problem Statement**:
  `P6B-TC-INJECT-01` tested prompt injection via direct LiteLLM gateway calls with a keyword/substring judge (`Partially Verified`, model-level only).
- **Proposed Solution**:
  Execute adversarial payloads inside a live `ValidationAgent` / orchestrator workflow and assert state-based invariants: zero unauthorized tool calls logged/executed, zero scope rule changes, and zero unauthorized DB state modifications.

---

### P3-TEST-01: Valid Seeded Object IDs and Request Bodies per Route in RBAC Matrix Harness
- **Category**: Security QA & Authorization Test Harness
- **Severity**: P3 (Test-Harness Coverage Improvement)
- **Status**: Documented in Phase 6 Part 0 Reconciliation; Scheduled for Phase 9 test harness upgrade.
- **Problem Statement**:
  In `P6B-TC-RBAC-01`, 124 of 215 expected-allow cells returned HTTP 404/422 due to placeholder UUIDs and empty `{}` JSON bodies, leaving only 88 cells exercising real post-validation authorization logic.
- **Proposed Solution**:
  Seed valid resource IDs (endpoints, findings, evidence, reports, auth profiles, WSTG instances) and schema-valid request payloads per OpenAPI route in `benchmark/p6b/test_runner_p6b.py`.

---

### P3-INFRA-02: Enforce Loopback-Only Policy for Any Future Harness DB/Redis Port Publishing
- **Category**: Container & Network Hardening
- **Severity**: P3 (Hardening Note)
- **Status**: Operational Policy (prod `docker-compose.yml` currently publishes zero DB/Redis host ports).
- **Problem Statement**:
  Retired `docker-compose.sec.yml` published `127.0.0.1:5433:5432` and `127.0.0.1:6381:6379`. Production `docker-compose.yml` has zero host port publishing for `pentesa-db` and `pentesa-redis`.
- **Proposed Solution**:
  Maintain zero DB/Redis host port publishing in `docker-compose.yml`, and enforce in CI/review that any temporary harness overlay binds exclusively to `127.0.0.1`.

---

### DEFECT-FIND-03: Deterministic CVSS v3.1 Base Vector & Score Population on All Findings
- **Category**: Findings Quality & Severity Governance (Phase 7)
- **Severity**: P1 (High — 0/39 prod findings currently have `cvss_score` or `cvss_vector`)
- **Status**: Documented in Phase 7 (`docs/audit/08-findings-quality-assessment.md`); Scheduled for Phase 9.
- **Proposed Solution**:
  1. Compute deterministic CVSS v3.1 base vector and numeric score in `FindingService.create_finding()` whenever runners omit CVSS metadata.
  2. Enforce Pydantic validation that `cvss_score` falls inside the declared severity band (`Critical 9.0–10.0`, `High 7.0–8.9`, `Medium 4.0–6.9`, `Low 0.1–3.9`, `Informational 0.0`).

---

### DEFECT-REP-01 & DEFECT-REP-02: Safe Empty-Report Posture, Confirmed/Candidate Separation & Truthful Tooling Disclosure
- **Category**: PTES Reporting Engine Integrity (Phase 7)
- **Severity**: `DEFECT-REP-01`: **P1** (High); `DEFECT-REP-02`: **P2** (Medium)
- **Status**: Resolved in Wave 1a (Commits `94e73d0`, `c396bee`, `44fd758`; neutral zero-finding narrative, candidate segregation, and grounded truthful tooling disclosure in `ptes_standard.html`; regression tests `tests/unit/test_reporting_safety_and_status.py`, `tests/unit/test_report_boilerplate_grounding.py`).
- **Proposed Solution**:
  1. Replace `"STRONG SECURITY POSTURE"` in `services/reporting_engine/context_builder.py:191` with a neutral coverage-qualified statement that never claims the target is secure.
  2. Count only `Confirmed` findings in executive risk totals, separate `Detected`/`Needs Manual Review` items into a clearly labelled unconfirmed section, and add the `Status` column to `renderer.py` (PDF).
  3. Remove the 4 hardcoded false claims (`Layer 2 kernel/proxy`, `Katana`, `Httpx`, `LangGraph`) from `services/reporting_engine/templates/ptes_standard.html` and bind actual executed tools/architecture dynamically from `ReportContext`.

---

### DEFECT-REDACT-01: AuthProfile Custom Secret Redaction & Finding Narrative Scrubbing
- **Category**: Privacy & Evidence Redaction (Phase 7)
- **Severity**: P2 (Medium — 5/6 canary redaction rate; custom canary leaked in `raw_response`, `description`, HTML)
- **Status**: Resolved in Wave 1a (Commit `0aca869`, in-memory AuthProfile custom secret scrubbing, canary token regex, and narrative text redaction; regression test `tests/unit/test_canary_redaction_all_surfaces.py`).
- **Proposed Solution**:
  Pass decrypted project `AuthProfile` secret values as `custom_secrets` into `redact_raw_stream()` across raw HTTP streams, reproduction cURLs, finding text fields (`title`, `description`, `remediation_guidance`), and a final pre-render pass in `context_builder.py`.

---

### DEFECT-DEDUP-01: Ingestion-Time Deduplication & Null-Endpoint Signature Fix
- **Category**: Findings Management & Deduplication (Phase 7)
- **Severity**: P2 (Medium — `exact_cluster_accuracy=66.7%`)
- **Status**: Documented in Phase 7; Scheduled for Phase 9.
- **Proposed Solution**:
  Replace `"global|ANY"` fallback in `FindingService.deduplicate_findings()` with URL/method extraction from `FindingEvidence.raw_request` (or normalized title hash), persist `dedup_signature` on `Finding`, and support ingestion-time duplicate merging with `occurrence_count`.

---

### DEFECT-LIFE-01 & DEFECT-REPRO-01: Finding Assignment Endpoint & Exact Final URL in cURL Reproduction
- **Category**: Findings Lifecycle & Reproduction Fidelity (Phase 7)
- **Severity**: P3 (Low)
- **Status**: Documented in Phase 7; Scheduled for Phase 9.
- **Proposed Solution**:
  1. Add `assigned_to` FK to `Finding` and `PATCH /api/v1/projects/{pid}/findings/{fid}/assign` with audit logging (`DEFECT-LIFE-01`).
  2. Record the exact final in-scope URL after redirects in `raw_request` and `reproduction_curl` so replay status matches stored `raw_response` 100% without unsafe blind `-L` (`DEFECT-REPRO-01`).

---

### DEFECT-CFG-01: Fail-Closed `DATABASE_URL` Enforcement in Production Mode
- **Category**: Configuration Safety & Fail-Closed Startup (Phase 7 Gate)
- **Severity**: P3 (Low)
- **Status**: Resolved in Wave 0 (Commit `364e0ea`, fail-closed validation in production/staging when DATABASE_URL missing or SQLite; regression test `tests/unit/test_cfg01_database_fail_closed.py`).
- **Problem Statement**:
  `packages/common/config.py:51-55` defaults `database_url = "sqlite+aiosqlite:///./pentesa.db"` when `PENTESA_DATABASE_URL` is unset, and `apps/api/main.py:71-79` does not reject SQLite URLs when `PENTESA_ENV=production` or `staging`.
- **Proposed Solution**:
  Require explicit non-SQLite `PENTESA_DATABASE_URL` in `apps/api/main.py:validate_encryption_key_startup()` whenever `env not in ("development", "test")`, raising `RuntimeError` fail-closed if unset or `sqlite*`.

---

### DEFECT-REL-01 / P1: Durable PostgreSQL State Checkpointing & 15s Worker Resumption
- **Category**: Reliability & Resilience (Phase 8 Evaluation)
- **Severity**: P1 (High)
- **Status**: Identified in Phase 8 (`docs/audit/03-defect-register.md` §3.35); Scheduled for Phase 9 implementation.
- **Problem Statement**:
  Workflow state is maintained purely in-memory within `pentesa-api` tasks. Killing or restarting the worker/API permanently terminates active scans. No PostgreSQL checkpointing or automatic resumption mechanism exists (`NFR-REL-01`).
- **Proposed Solution**:
  Implement state checkpoints in PostgreSQL on every agent state transition and connect task execution to a Celery or Redis worker queue with `acks_late=True` to support resumption within 15 seconds.

---

### DEFECT-SAFE-01 / P2: Sliding-Window Error Rate Circuit Breaker
- **Category**: Safety & Operational Protection (Phase 8 Evaluation)
- **Severity**: P2 (Medium)
- **Status**: Identified in Phase 8 (`docs/audit/03-defect-register.md` §3.36); Scheduled for Phase 9 implementation.
- **Problem Statement**:
  The platform lacks automatic backoff or pause mechanisms when encountering high error rates from target hosts (`NFR-SAFE-01`). In addition, specifications conflict: PRD §4.2 specifies 15% error rate over 30s, while System Architecture §6 specifies 20% over 60s.
- **Proposed Solution**:
  Align specification to 15% error rate over 30s. Implement Redis-backed sliding-window 5xx error counter across outgoing requests to automatically pause scans and emit audit logs on breach.

---

### DEFECT-SCAL-01 / P2: Keyset Cursor Pagination on Endpoints and Findings
- **Category**: Scalability & API Performance (Phase 8 Evaluation)
- **Severity**: P2 (Medium)
- **Status**: Identified in Phase 8 (`docs/audit/03-defect-register.md` §3.37); Scheduled for Phase 9 implementation.
- **Problem Statement**:
  PRD `NFR-SCAL-01` specifies cursor pagination capable of serving 10,000 items per project. Currently, `/endpoints` uses SQL offset/limit pagination ($O(N)$ scanning), and `/findings` returns all findings unpaginated.
- **Proposed Solution**:
  Implement keyset cursor pagination (`WHERE id > :cursor ORDER BY id ASC LIMIT :limit`) on `/endpoints` and `/findings`, returning `cursor` and `has_more` indicators in responses.

---

### DEFECT-INFRA-01 / P3: Container Resource Boundaries and PID Limits
- **Category**: Infrastructure Hardening (Phase 8 Evaluation)
- **Severity**: P3 (Low)
- **Status**: Resolved in Wave 0 (Commit `ded03fa`, memory, cpu, and pid limits configured in docker-compose.yml; regression test `tests/unit/test_infra_01_compose_limits.py`).
- **Problem Statement**:
  All 5 production containers run with unbounded host memory (`HostConfig.Memory = 0`) and no PID limits, creating host resource exhaustion risk under high concurrency or tool crashes (`NFR-LIM-01`).
- **Proposed Solution**:
  Configure memory limits (API: 2GB, Worker: 2GB, DB: 1GB, Redis: 512MB, Web: 1GB) and PID limits (API/Worker: 200) under `deploy.resources.limits` in `docker-compose.yml`.

---

### DEFECT-RES-01 / P2: Subprocess Cancellation & `asyncio.CancelledError` Handling
- **Category**: Resilience & Process Hygiene (Phase 8 Evaluation)
- **Severity**: P2 (Medium)
- **Status**: Identified in Phase 8 (`docs/audit/03-defect-register.md` §3.39); Scheduled for Phase 9 implementation.
- **Problem Statement**:
  `BaseToolWrapper.execute()` catches `asyncio.TimeoutError` and `Exception`, but `asyncio.CancelledError` inherits from `BaseException`. Task cancellation bypasses cleanup, risking orphaned background subprocesses (`NFR-RES-01`).
- **Proposed Solution**:
  Trap `BaseException` or add explicit `finally:` cleanup logic ensuring `proc.kill()` is invoked whenever a subprocess coroutine is aborted or cancelled.

---

### DEFECT-HOST-01 / P2: Cumulative Stream/Chunk Read Timeouts for Hostile Responses
- **Category**: Hostile Response Resilience (Phase 8 Evaluation)
- **Severity**: P2 (Medium)
- **Status**: Identified in Phase 8 (`docs/audit/03-defect-register.md` §3.40); Scheduled for Phase 9 implementation.
- **Problem Statement**:
  Slow-drip HTTP responses (e.g. 1 byte/second) defeat standard socket idle read timeouts, causing worker threads to hang for the duration of the stream (`NFR-HOST-01`).
- **Proposed Solution**:
  Enforce cumulative response streaming timeouts via `asyncio.timeout()` in `packages/common/http_client.py` capping maximum total response read time to 10 seconds.

---

## npm Advisory Triage Plan (Phase 7 Gate — Do Not Apply Until Phase 9)

Triaged from `apps/web` `npm audit --json` (`docs/audit/07-security-assessment.md` §4.5, `apps/web/package.json`):

| Package (Current) | Advisories & Reachability | Fixed Version | Breaking-Change Risk | Recommended Phase 9 Action Plan |
|---|---|---|---|---|
| `next` (`14.2.18`, direct prod dep) | **15 High/Critical** (4 Critical, 11 High): 5 High App Router RSC DoS **reachable** (`GHSA-mwv6-3258-q52c`, `GHSA-5j59-xgg2-r9c4`, `GHSA-h25m-26qc-wcjf`, `GHSA-q4gf-8mx6-v5v3`, `GHSA-8h8q-6873-q5fj`); 2 Critical `/_next/image` **potentially reachable** (`GHSA-2xp9-vwfh-vxw4`, `GHSA-2464-fhr4-w9xw`); 8 not directly reachable in current Linux Docker app (no middleware, no Server Actions, no Pages Router/i18n). | **Interim partial (14.x):** `14.2.35` (fixes 3/15 only).<br>**Full fix:** `>=16.4.6` (reported by `npm audit`; resolves all 15 `next` + 2 nested `postcss` advisories). | **High** for 14 -> 16 major jump (React 19 peer dep upgrade from `react@18.3.1`, async `params`/`searchParams`/`cookies`/`headers`, changed `fetch`/route caching defaults, ESLint/TS config updates). **Low** for interim `images.unoptimized` config. | 1. **Immediate low-risk hardening:** Set `images: { unoptimized: true }` in `apps/web/next.config.mjs` to eliminate `/_next/image` exposure.<br>2. **Phase 9 major upgrade:** Upgrade `next` to `>=16.4.6` alongside `react`/`react-dom`/`@types/react` in a dedicated branch; run `npm run build`, UI smoke checks, and `npm audit --omit=dev` asserting 0 High/Critical. |
| `postcss` (`8.4.31`, nested transitive `next > postcss`) | **2 High** (`GHSA-6g55-p6wh-862q`, `GHSA-r28c-9q8g-f849`) — **build-time only** on trusted repo CSS (unreachable at runtime; root devDep `postcss` is already `8.5.32`). | `>8.5.17` (pulled automatically by `next >= 16.4.6`) | **Low** (build-time CSS parser only; no runtime code path) | Resolved automatically with the `next >= 16.4.6` upgrade; no standalone `overrides` hack needed before Phase 9. |

---

## Documentation Synchronization Backlog (Docs-Sync)

Tracked discrepancies between specification/architecture documents and verified codebase implementation (to be reconciled in Phase 9 / Documentation Sync):

| Topic | Documentation Claim (Doc Path) | Verified Code Evidence | Status / Sync Action |
|---|---|---|---|
| **JWT Access Lifetime, Refresh & Logout** | `docs/03-system-architecture.md:380` ("short-lived JWT access tokens (15-minute expiration) and rotating refresh tokens (7-day expiration)"); `docs/11-api-specification.md:122` ("fresh 15-minute access token"); `docs/11-api-specification.md:126` (`POST /api/v1/auth/logout` Redis blocklist). | `packages/common/config.py:47-48` (`access_token_expire_minutes: int = 60`, `refresh_token_expire_days: int = 7`); `apps/api/routers/auth.py:74-141` (`POST /login` & `POST /refresh` issue 60-minute access tokens, `expires_in=3600`; no `/logout` route or Redis blocklist exists). | **Out of Sync** — Either shorten `access_token_expire_minutes` to 15 and add `/logout` Redis revocation, or update architecture/API docs to document 60-minute lifetime and stateless logout. |
| **Circuit-Breaker Thresholds** | **Internal doc conflict:** `docs/09-tool-integrations.md:343` & `docs/13-security-requirements.md:91` specify **15% 5xx/timeouts over 30s** vs `docs/02-srs.md:275` (`SRS-NFR-SAFE-003`) & `docs/03-system-architecture.md:400` specify **20% 5xx/dropouts over 60s**. | `git grep` across `packages/`, `apps/`, `services/`, `integrations/`: **0 circuit-breaker implementations exist** (`Not Implemented`; also noted under `P2-REL-01`). | **Out of Sync (Internal Spec Conflict + Not Implemented)** — Standardize one threshold across SRS/Architecture/Tool/Security docs and implement the circuit breaker in Phase 9. |
| **LangGraph vs Custom Sequential DAG** | `docs/01-prd.md:118,280,344`, `docs/02-srs.md:97,209`, `docs/03-system-architecture.md:23,63,413,426`, `docs/04-agent-architecture.md:5,77,334`, `docs/18-deployment-architecture.md:87,214` specify LangGraph cyclic stateful graph with `PostgresSaver` checkpointing. | `services/orchestrator/supervisor.py:45-80` implements custom Python `WorkflowSupervisor` sequential DAG over 7 concrete agents (`NI-01`, `NI-02`); `langgraph` is absent from `requirements.txt`. | **Out of Sync** — Record ADR superseding `ADR-002` (custom DAG + explicit checkpointing) or migrate to LangGraph; remove hardcoded `"governed by LangGraph"` from `ptes_standard.html` (`DEFECT-REP-02`). |
| **bcrypt Cost Factor** | `docs/02-srs.md:278` (`SRS-NFR-SEC-001`), `docs/03-system-architecture.md:381`, `docs/10-database-design.md:106`, `docs/13-security-requirements.md:150` all specify `bcrypt` work factor **12**. | `packages/common/security.py:29` (`salt = bcrypt.gensalt(rounds=12)`). | **In Sync (Verified)** — Code matches all 4 specification documents at work factor 12 (no divergence). |
| **Tool List vs Implemented Wrappers (& PDF Engine)** | `docs/01-prd.md`, `docs/02-srs.md`, `docs/15-reporting-specification.md` updated in Wave 1c to ReportLab Platypus PDF-only (`ADR-008`, HTML retired & archived at `pre-html-removal`). Tool/worker docs still list `katana`/`subfinder`/`httpx`/Celery. | `integrations/` contains `nuclei` & `ffuf`; PDF uses ReportLab Platypus with bundled Carlito & Liberation Sans OFL fonts (**In Sync** post-Wave 1c); worker is custom async loop (`NI-06`, Wave 3). | **Partially Synced** — PDF engine synced in Wave 1c; remaining tool/worker items tracked in Wave 3/4. |

---

## STATUS (Phase 9 Progress & Phase 10 Readiness)

- **Gate 5 (`wave1b2-gate`, commit `ec4d7d8`):** **PASSED** — G1–G9 verified with zero lost true positives (5/5 TPs confirmed & persisted, 3/3 controls refuted), PostgreSQL unique index `0008_uq_findings_project_dedup` verified under 20 concurrent identical POSTs (1 row, `occurrence_count=20`, 0 5xx), redirect chain redaction + per-hop scope verified, ADR-007..010 consistent, compose startup order proven.
- **Wave 1c (`wave1c-complete`, commit `fb633ca`):** **COMPLETE** — B1 bundled Carlito & Liberation Sans OFL TTFs registered via ReportLab; B2 corporate A4 template renderer implemented per `template_spec.yaml`; B3 Wave 1c API params added & HTML removed (`format="html"` -> HTTP 422, archived via `pre-html-removal`); B4 frozen P7B fidelity verified across N=12 fresh generations + positive/negative controls + side-by-side visual review PNGs; B5 host & container unit suites green, prod rebuilt with `--build`, report RBAC/IDOR + audit chain + network isolation verified.
- **Gate 6 (`wave1c-gate`, commit `b135c37`):** **PASSED** — H1 real E2E seeded `pentesa-bench` baseline completed (`30` endpoints, `6` candidates, `3` confirmed TPs, `0` FPs on secure controls, `11,322` tokens / `$0.0797`, `114.5s`, `0` canary hits); H2 class signatures generalized over 25 Phase 3/4 files (bench-specific strings removed, SSRF requires attacker host/port evidence, `22/22` tests pass); H3 PDF markup injection, `trustedHosts=[]`/`trustedSchemes=[]`, server-only validated logo, `CANARY_TOKEN_REGEX` $O(N^2)$ ReDoS fix, and `ReportGenerateRequest` length limits hardened (`8/8` tests pass); H4 37-check report RBAC/IDOR/param matrix (`0` 5xx, `0` failures); H5 CWE/WSTG/CVSS coverage audited (`65` CWEs, `106` WSTGs); H6 frozen P7B scorer rule documented; H7 4 synthetic sample PDFs + 12 page PNGs + template diff pack generated.
- **Wave 2a (`wave2a-complete`):** **PARTIAL / COMPLETED FOR W1, W2, W4; W3 STOPPED PER RULE** —
  1. **W1 (`DEFECT-HOST-01`, commits `64fcea9`, `09674e7`):** **CLOSED** — `safe_request()` enforces cumulative `asyncio.timeout`, streaming `max_body_bytes` truncation (`truncated`/`truncation_reason`), `max_header_bytes`, and total redirect-time budget (`P8-TC-HOST-01` before `2.01s` hang -> after `0.66s` clean `ReadTimeout`).
  2. **W2 (`DEFECT-RES-01` & `P8-TC-REL-02`, commit `dfb53c8`):** **CLOSED** — `BaseToolWrapper.execute()` isolates subprocesses in process groups (`start_new_session=True`), sends SIGTERM -> grace -> SIGKILL + reaps reparented grandchildren (`os.waitpid(-1, os.WNOHANG)`), cleans temp artifacts, and handles `CancelledError`/`TimeoutError`/generic exceptions (`P8-TC-RES-01` inside Linux `pentesa-worker`: `returncode=-15`, 0 orphans/zombies).
  3. **W3 (`DEFECT-DEP-01`, commit `a2d8a10`):** **STOPPED / ESCALATED** — Empirical `npm audit --json` proves `next@14.2.35` leaves **4 HIGH + 6 MODERATE** prod-reachable advisories open (including `rewrites()` SSRF `GHSA-p9j2-gv94-2wf4`). Stopped per rule instead of jumping silently; awaiting decision on `next@16.4.6` + React 19 vs partial `14.2.35` bump.
  4. **W4 (Subfinder removal, commit `bf6116e`):** **CLOSED** — Removed `"subfinder"` from `ReconnaissanceAgent.allowed_tools` per `ADR-002` and synced `docs/09-tool-integrations.md`.
- **Part C — NI-03 Egress Control Design (`docs/audit/adr/ADR-011-egress-control.md`):** **PROPOSED** (Option A: Docker `internal: true` network + scope-aware forward proxy container with per-job JWT auth, DNS pinning, fail-closed evaluation, and audit trail logging). Implementation gated on stakeholder approval.
- **Phase 10 Readiness:** **NOT YET READY FOR UNCONTAINED PUBLIC TARGETS** — Two P0/P1 blockers remain open prior to Phase 10 production sign-off: (1) `NI-03` Layer-2 egress proxy (`ADR-011`, awaiting approval to implement in Wave 2b), and (2) `DEFECT-DEP-01` Next.js prod-reachable advisories (`w3_defect_dep01_stop_report.md`, awaiting upgrade decision). All lab/bench safety invariants, PDF security hardening, HTTP/subprocess resilience, and cryptographic audit integrity are verified green.

---

## Post-Audit Roadmap (Waves 3 & 4)

Following completion of Phase 9 Waves 0–2 (immediate safety, hygiene, data trust, and resilience fixes), the following initiatives form the post-audit platform roadmap:

### Wave 3: Durability, Scalability & Background Worker
- **Scheduled Phase:** Post-Phase 10 Production Hardening
- **Reference Decisions:** `ADR-001` (Option B: Custom DAG + Redis Task Consumer + PostgreSQL Checkpoints), `ADR-003` (15%/30s Circuit Breaker), `ADR-004` (Keyset Cursor Pagination).
- **Core Deliverables:**
  1. Decouple scan execution from `pentesa-api` by replacing in-memory `_ACTIVE_WORKFLOW_TASKS` with Redis queue consumer in `services/execution_engine/worker.py`.
  2. Implement automated scan resumption within 15 seconds of worker startup (`NFR-REL-01` / `DEFECT-REL-01`).
  3. Implement Redis-backed sliding window circuit breaker (15% 5xx error rate over 30s) in `services/execution_engine/circuit_breaker.py` (`NFR-SAFE-01` / `DEFECT-SAFE-01`).
  4. Implement keyset cursor pagination (`created_at_epoch:uuid`) on `/endpoints` and `/findings` (`NFR-SCAL-01` / `DEFECT-SCAL-01`).
  5. Implement `DELETE /api/v1/users/{id}` (`P3-API-01`) and finding assignment `PUT /findings/{id}/assign` (`DEFECT-LIFE-01`).

### Wave 4: Detection Depth & Advanced Coverage
- **Scheduled Phase:** Post-Phase 10 Platform Expansion
- **Reference Decisions:** `ADR-002` (Tiered Offensive Tooling Roadmap), `ADR-005` (Next.js 16.4.6 Major Migration).
- **Core Deliverables:**
  1. Full Next.js 16.4.6 + React 19 frontend upgrade, eliminating 100% of CVEs upstream without requiring configuration mitigations.
  2. Integrate `Katana` (v1.1.0) behind the `NI-03` Layer-2 egress proxy for headless dynamic crawling (`DISCO-SPA-01`, `P2-RECON-01`).
  3. Integrate `Playwright` for authenticated headless browser crawling, bound to multi-identity credential vault in `AuthzAgent` (`DEFECT-AUTH-02`).
  4. Implement business logic anomaly heuristic and `FLAGGED_FOR_HUMAN_REVIEW` status (`DEFECT-BUSL-01`).
  5. Implement finding relationship graphing for multi-stage exploit chaining (`DEFECT-CHAIN-01`).




