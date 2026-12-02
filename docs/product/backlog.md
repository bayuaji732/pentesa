# Pentesa — Post-Audit Product Backlog & Wave Roadmap (B1 & B3)

> **Document Identifier:** `PENTESA-PRODUCT-BACKLOG-V1.0`  
> **Date:** 2026-12-02  
> **Status:** `PROPOSED` (Pending User Approval — No Product Code Changes Executed)  
> **Baseline:** `audit-closed` (Post-Phase 10 & Gate 9; **Lab-Use Only**)  
> **Related ADRs:** `docs/product/adr/ADR-012` through `ADR-016`; Audit ADRs `docs/audit/adr/ADR-001`..`ADR-011` and `docs/audit/ADR-010-sso-oidc-saml.md`.

---

## 1. Prioritized Backlog Items (B1)

### Item 1 — Per-Project Test Exclusions (`ADR-012`)
- **Problem:** Engagements routinely require excluding risky test classes (e.g., file upload, brute force, DoS/race), specific agents, or sensitive paths (e.g., `/logout`, `/payments`, `/admin/delete`). Currently Pentesa only supports URL/domain/path `OUT_OF_SCOPE` rules (`database/models/scope.py`), not test-category or agent exclusions, and has no structured disclosure of excluded categories in reports.
- **Current State (Audit Evidence):**
  - `services/scope_engine/service.py` enforces URL/host/path `IN_SCOPE` / `OUT_OF_SCOPE` rules (`docs/audit/02-requirement-traceability.md:72-80`).
  - `agents/vulnerability/vuln_agent.py` and `integrations/{nuclei,ffuf}/runner.py` have no test-category exclusion filter; `services/reporting_engine/context_builder.py` only emits `"Active vulnerability checks probed X of Y discovered endpoints"` (`docs/audit/03-defect-register.md:614`).
- **Proposed Design:**
  - Add a per-project `test_exclusions` JSONB/relational policy (`excluded_categories`: WSTG/CWE/prober class enum such as `FILE_UPLOAD`, `AUTH_BRUTE`, `CMDI`, `SSRF`, `RACE`; `excluded_agents`: agent IDs; `excluded_paths`: glob/regex patterns merged with `OUT_OF_SCOPE`) managed via `PUT /api/v1/projects/{id}/exclusions` (`LEAD`/`ADMIN` only, audit-logged).
  - **Deterministic Enforcement (Never by Prompt):** Filter excluded categories/agents/paths deterministically in (1) `PlannerAgent` / `WSTGPlannerAgent` (mark excluded WSTG tests `EXCLUDED_BY_POLICY` rather than `NOT_RUN`), (2) `VulnerabilityAgent` / `AuthorizationAgent` prober registries before dispatch, and (3) `BaseToolWrapper` / `NucleiRunner` (`-exclude-tags`) / `FfufRunner` (pre-filter wordlist/URLs).
  - **Report Coverage Disclosure:** Extend the report coverage sentence in `context_builder.py` to: `"Active checks probed X of Y discovered endpoints. Excluded by project policy: [categories/agents/paths]."`
- **Dependencies:** None (Wave A).
- **Security Considerations:** Must fail closed (if exclusion policy fails to parse, refuse scan start); never rely on LLM system prompts for exclusion enforcement; mutations require `LEAD`/`ADMIN` RBAC and write to tamper-evident `AuditLog`.
- **Acceptance Tests & Frozen Scorers:**
  - New unit + live API tests: excluding `FILE_UPLOAD` or `XSS` produces 0 probes for that class even if LLM planner requests it; report coverage sentence lists excluded items.
  - **Frozen scorers to rerun:** `benchmark/p7b/score_p7b_fidelity.py` (verify report coverage sentence & zero regression on template fidelity), `benchmark/score_per_target.py` on `pentesa-bench-seeded` (verify default empty exclusion policy preserves 4/4 adjudicated TPs).
- **Effort:** S–M (3–5 days).
- **Order:** **1 (Wave A)**.

---

### Item 2 + 4 — Human-in-the-Loop Report Content Workflow & Dual DOCX + PDF Exports (`ADR-013`)
- **Problem:** `POST /api/v1/reports/generate` currently jumps straight from raw DB findings to a static ReportLab PDF with no human review/edit workflow for metadata or per-finding narrative text, and no editable `.docx` deliverable for client tailoring/sign-off.
- **Current State (Audit Evidence):**
  - `ADR-008` (`docs/audit/evidence/phase9/wave1c/ADR-008-report-renderer-addendum.md`) adopted ReportLab Platypus (`reportlab==5.1.3`) PDF-only export and retired HTML (`422`), with sign-off roles (`Pentester`, `Reviewer 1`, `PIC/PM`, `Reviewer 2`) passed as request params.
  - `services/reporting_engine/context_builder.py` & `renderer.py` render directly from `Finding` rows; `docs/assets/Report Pentest (nama aplikasi).docx` is the corporate template reference (`docs/audit/evidence/phase9/wave1c/template_spec.yaml`).
  - `DEFECT-REP-01` (Gate 7 J6, `docs/audit/03-defect-register.md:624-630`) remains open for `?token=` query-param download.
- **Proposed Design:**
  - **Single Canonical Report Draft Data Model (`report_drafts` + `report_finding_overrides`):** Before final export, a human reviewer opens a UI form populated from DB findings to confirm/edit report metadata (app name, engagement dates, scope summary, executive narrative, sign-off personnel `Pentester`/`Reviewer 1`/`PIC/PM`/`Reviewer 2`, approval status & timestamps) and per-finding editable text fields (title, description, impact, remediation, reproduction steps, severity/CVSS reviewer override), while preserving immutable links to original `Finding` + SHA-256 `Evidence` rows.
  - **Dual Rendering From One Stored Model:**
    - **DOCX Renderer (`python-docx`, NO LibreOffice):** Populate directly from the corporate `.docx` template preserving styles, A4 geometry, table borders, and shading (`#D9D9D9`, `#FFC000`), zero subprocesses, <40 MB RAM.
    - **PDF Renderer (ReportLab Platypus `reportlab==5.1.3`):** Consume the exact same canonical `ReportDraft` snapshot so DOCX and PDF content are 100% identical.
  - **Fidelity & Security:** Separate deterministic fidelity scorers for both PDF (`benchmark/p7b/score_p7b_fidelity.py`) and DOCX (`score_p7b_docx_fidelity.py`); close `DEFECT-REP-01` (J6) by removing `?token=` query auth and using `Authorization: Bearer` `fetch()` + `Blob` download.
- **Dependencies:** Item 1 (coverage sentence includes policy exclusions); supersedes PDF-only clause of `ADR-008` via `ADR-013`.
- **Security Considerations:** Sanitize/escape all human-edited text for ReportLab XML markup (`DEFECT-REP-03`, `test_h3_pdf_markup_injection.py`) and OOXML XML injection / formula injection in `python-docx`; run `EvidenceRedactor` across all draft overrides before persistence and export (`DEFECT-REDACT-01`); enforce RBAC (`LEAD`/`ADMIN` edit & approve; `VIEWER` read/download finalized only); audit-log every approval/sign-off transition.
- **Acceptance Tests & Frozen Scorers:**
  - End-to-end draft edit -> approve -> export DOCX + PDF -> verify SHA-256 + verify identical text/counts across both formats + canary redaction in both DOCX & PDF + ReDoS & markup-injection tests.
  - **Frozen scorers to rerun:** `benchmark/p7b/score_p7b_fidelity.py` (PDF), new `score_p7b_docx_fidelity.py` (DOCX), `benchmark/p7/score_p7.py` (findings/report factual fidelity).
- **Effort:** L (2–3 weeks).
- **Order:** **2 (Wave B)**.

---

### Item 3 — Tool Health, `DEFECT-TOOL-01` Fix, Crawler/OpenAPI & Detection Coverage
- **Problem:** Default `nuclei` and `ffuf` runs produce **0 findings** in 90s (`DEFECT-TOOL-01`, P1), active recall is low (`7.69%` on `pentesa-bench`, `0%` on blind/DVWA/crAPI/WebGoat), `httpx` CLI is unimplemented/ambiguous, Tier-2 crawling (`Katana`/`Playwright`) and OpenAPI import are missing, `P2-COV-01` (CMDi/SSRF) is open, and CWE/WSTG/CVSS mappings cover only 9/65 and 7/65 CWEs (Gate 7 J7).
- **Current State (Audit Evidence):**
  - `DEFECT-TOOL-01` (`docs/audit/evidence/gate9/a2_baseline_diagnosis.md`): 4,410 nuclei templates (>220s, 891 MiB RAM, 110 PIDs) + 4,751-line `common.txt` (238s) hit 90s timeout, and `base.py:233-236` `wait_for(proc.communicate())` discards partial stdout; unfiltered nuclei templates hit out-of-allowlist hosts & drop proxy auth on raw `CONNECT`.
  - `ADR-002` (`docs/audit/adr/ADR-002-tool-roadmap-tiers.md:35-38`): Tier-2 tools (`Katana`, `Subfinder`, `Naabu`) were gated on `NI-03`, which is now **Complete** (Wave 2b / Gate 8).
  - `P2-COV-01` (`docs/audit/03-defect-register.md:616-622`, `docs/audit/evidence/phase9/gate7/j2_detection_gap.md`): no CMDi (`CWE-78`) or SSRF (`CWE-918`) probers.
  - Gate 7 J7 (`docs/audit/evidence/phase9/gate7/j7_mapping_proposals.md`): 7 draft CWE/WSTG/CVSS mappings staged awaiting reviewer approval.
- **Proposed Design:**
  - **Wave A (Tool Health & `DEFECT-TOOL-01` Fix):**
    1. Fix `BaseToolWrapper.execute()` (`base.py:233-295`) to stream stdout incrementally (line-by-line or temp file) so timeouts retain partial findings; set `GOMAXPROCS=2` in `build_sanitized_env()`.
    2. Bound default `nuclei` template profiles (e.g., curated tag/severity profile fitting within deadline, excluding external-host templates) and `ffuf` wordlist profiles (`quick` vs `standard` with aligned timeout budget).
    3. Add per-tool **positive-control health check** (startup check, CI gate, and `GET /api/v1/health/tools` endpoint) that runs `nuclei` and `ffuf` with **default** profiles through `pentesa-egress-proxy` against a local fixture and asserts `findings >= 1` within container resource limits.
    4. **`httpx` Decision:** Adopt Python `httpx` library (already used in `packages/common/http_client.py`) for all HTTP probing and **remove ProjectDiscovery `httpx` CLI binary references** from `docs/09-tool-integrations.md` and `ADR-002` (avoids binary name collision with Python `httpx` and saves container footprint).
  - **Wave C (Coverage Expansion):**
    1. Implement `Katana` (and/or headless `Playwright` crawler for SPAs, `DISCO-SPA-01`) strictly behind `pentesa-egress-proxy` (`NI-03` unblocked), plus automatic `ffuf` fallback on blind 404 roots (`P2-RECON-01`).
    2. Add OpenAPI/Swagger v2/v3 spec import (`POST /api/v1/projects/{id}/endpoints/import-openapi`) to seed endpoints/parameters deterministically.
    3. Implement dedicated scoped CMDi (`CWE-78`) and SSRF (`CWE-918` with local callback sink) active probers (`P2-COV-01`).
    4. Load reviewer-approved Gate 7 J7 mappings (`CWE-78`, `284`, `352`, `434`, `538`, `639`, `942`) into `packages/common/cwe_wstg_references.json` and `cvss_vectors.json`.
- **Dependencies:** Wave A (`DEFECT-TOOL-01` + health checks) has no blockers; Wave C builds on Wave A + `NI-03` (done).
- **Security Considerations:** All new crawlers/probers (`Katana`, `Playwright`, SSRF/CMDi) MUST route exclusively through `pentesa-egress-proxy` on `pentesa-internal` (`internal: true`), respect `test_exclusions` (Item 1), obey per-job rate limits, and never trigger external OAST (`0` canary hits).
- **Acceptance Tests & Frozen Scorers:**
  - Wave A: positive-control health check passes in `pentesa-worker` through proxy; Phase 3 baseline targets produce `>0` raw findings within deadline without OOM/PID exhaustion.
  - Wave C: `pentesa-bench-seeded` detects `GT-CMDI-01-V` and `GT-SSRF-01-V` (core recall rises from 60% to 100%); blind `pentesa-bench` recall `>0%`; `FPR_secure == 0.0%`.
  - **Frozen scorers to rerun:** `benchmark/score.py`, `benchmark/score_per_target.py`, `benchmark/p8/score_p8.py` (resource limits & cancellation), `tests/unit/test_ni03_egress_control.py` (0 canary hits).
- **Effort:** Wave A: M (1 week); Wave C: L (2–3 weeks).
- **Order:** **Wave A (health + `DEFECT-TOOL-01`), Wave C (crawlers, OpenAPI, CMDi/SSRF, J7 mappings)**.

---

### Item 5 — Session Policy & UI Expiry UX (`ADR-014`)
- **Problem:** Users experience silent API failures when their 60-minute JWT expires because the frontend never refreshes tokens, shows no expiry warning, and has no centralized 401 redirect handler; logout is client-only with no server-side revocation.
- **Current State (Audit Evidence):**
  - `packages/common/config.py:48-50`: `jwt_algorithm="HS256"`, `access_token_expire_minutes=60`, `refresh_token_expire_days=7`.
  - `apps/api/routers/auth.py:105-150`: backend exposes `POST /api/v1/auth/refresh` (stateless JWT rotation), but `git grep` across `apps/web/src/` confirms **zero** calls to `/auth/refresh` and **zero** global `401` interception.
  - `apps/web/src/components/TopNav.tsx:264`: `logout()` only clears client state; no `POST /api/v1/auth/logout` server-side revocation exists (`password_changed_at` invalidation in `apps/api/dependencies.py:73` only triggers on password change).
- **Proposed Design (`ADR-014`):**
  - Configurable **absolute session timeout** (default 8h, max 24h) and **idle timeout** (default 30–60m) via env config (`PENTESA_SESSION_IDLE_MINUTES`, `PENTESA_SESSION_ABSOLUTE_HOURS`).
  - Server-side session/refresh-token revocation table (or Redis JTI denylist with TTL) backing `POST /api/v1/auth/logout` so logged-out tokens are rejected immediately (`401`).
  - Frontend centralized `apiFetch` interceptor: detects `401` -> clears state and redirects to `/login?reason=expired` with clear banner; displays a non-intrusive expiry countdown warning modal (e.g., 5 minutes before idle/absolute expiry) with "Stay signed in" action calling `/auth/refresh` (within absolute ceiling).
  - **SSO Supersession:** When `PENTESA_SSO_ENABLED=true` (`ADR-010`), local token refresh/password session policy is superseded by IdP session lifetime and OIDC Back-Channel Logout.
- **Dependencies:** None (Wave A for UI 401/warning + server-side logout); superseded in Wave F when SSO is enabled.
- **Security Considerations:** Refresh tokens must be rotated on use (reuse detection revokes session family); never store tokens in URLs (`DEFECT-REP-01` J6); audit-log `LOGOUT` and `SESSION_EXPIRED` events.
- **Acceptance Tests & Frozen Scorers:**
  - Unit + Playwright E2E: expired token triggers immediate redirect to `/login?reason=expired`; logout invalidates token server-side (`401` on replay); idle/absolute limits enforced.
  - **Frozen scorers to rerun:** `benchmark/p6/score_p6.py` (D06 Auth/Token cases), Wave 2c Playwright UI smoke suite.
- **Effort:** S–M (4–6 days).
- **Order:** **Wave A (session UX & logout)**.

---

### Item 6 — Enterprise SSO per `ADR-010`
- **Problem:** Local bcrypt/JWT authentication lacks enterprise MFA, centralized offboarding, and IdP group governance (`ADR-010`).
- **Current State (Audit Evidence):**
  - `docs/audit/ADR-010-sso-oidc-saml.md` is `ACCEPTED` (OIDC Auth Code + PKCE primary, SAML 2.0 HTTP-POST secondary, IdP group-to-role mapping, JIT provisioning, sealed break-glass account).
  - `database/models/user.py` currently has local `email` / `password_hash` / `role` with no `external_id` or `auth_provider` column.
- **Proposed Design:**
  - **Can be prepared NOW (pre-IdP, zero external dependency):**
    1. Define `AuthProvider` protocol/abstraction (`LocalAuthProvider` vs `OidcAuthProvider` vs `SamlAuthProvider`) in `services/auth/`.
    2. Add Alembic migration adding `users.external_id` (unique nullable string), `users.auth_provider` (`local`/`oidc`/`saml`), and `users.last_idp_sync_at`.
    3. Implement break-glass audit event `BREAK_GLASS_AUTHENTICATION_ACCESSED` and feature flag `PENTESA_SSO_ENABLED`.
  - **Requires User Inputs before Wave F integration:**
    1. **IdP Type:** Microsoft Entra ID, Okta, Google Workspace, Ping, or Keycloak (and OIDC vs SAML 2.0).
    2. **Metadata / Discovery URL:** OIDC `.well-known/openid-configuration` URL or SAML IdP Metadata XML URL + signing cert.
    3. **Group Names / Claim Mapping:** Exact IdP group IDs/names for `ADMIN`, `LEAD`, `TESTER`, `VIEWER` (and claim attribute name, e.g., `groups` vs `roles`).
    4. **Redirect / Callback URLs:** Production & staging base URLs (`https://<host>/api/v1/auth/sso/callback`).
    5. **Test Tenant / Sandbox App Registration:** Client ID, test users in each of the 4 roles, and a zero-group user to verify `403` denial.
- **Dependencies:** `ADR-010` (accepted), Item 5 (`ADR-014` session abstraction).
- **Security Considerations:** Enforce PKCE (`S256`), `state` + `nonce` CSRF validation, strict `iss`/`aud`/`exp` verification, deny-by-default (`403`) on unmapped groups, disable local `/auth/login` when `PENTESA_SSO_ENABLED=true`, seal break-glass creds outside repo.
- **Acceptance Tests & Frozen Scorers:**
  - OIDC/SAML integration tests against mock IdP (Keycloak/dex container in CI) + user test tenant: JIT provisioning, group-to-role sync, unmapped-group `403`, local-login disabled `400`, break-glass audit event.
  - **Frozen scorers to rerun:** `benchmark/p6/score_p6.py` + `benchmark/p6b/score_p6b.py` (RBAC & IDOR invariants unchanged).
- **Effort:** M–L (1.5–2 weeks once IdP inputs are provided).
- **Order:** **Wave F** (abstraction prep can start earlier if desired).

---

### Item 7 — Gray-Box Authenticated Testing & Multi-Identity BOLA (`ADR-015`)
- **Problem:** Pentesa cannot test authenticated attack surfaces or horizontal/vertical privilege escalation (IDOR/BOLA/BFLA), resulting in 0% recall on DVWA, crAPI, WebGoat, and all `pentesa-bench` authz cases (`GT-IDOR-01..03`, `GT-BAC-01..03`).
- **Current State (Audit Evidence):**
  - `DEFECT-AUTH-02` / `P4-AUTH-01` (P1, `docs/audit/03-defect-register.md`, `docs/audit/09-technical-debt.md:61`): `AuthProfile` encrypted vault exists (`services/evidence_engine/crypto.py`, AES-256-GCM), but `AuthorizationAgent` (`AGT-07`) never binds `AuthProfile` credentials into HTTP sessions.
  - `docs/audit/02-requirement-traceability.md`: `FR-AB-01..03` remain `Failed` / `Not Implemented`.
- **Proposed Design (`ADR-015`):**
  - **AuthProfile Wiring & Login-Flow Definitions:** Support declarative login flows per `AuthProfile` (`STATIC_HEADER`, `BEARER_LOGIN_JSON`, `FORM_COOKIE_LOGIN`, `OAUTH2_CLIENT_CREDS`) stored AES-256-GCM encrypted in PostgreSQL.
  - **Session Manager:** Maintain per-identity cookie jars / bearer tokens in worker memory with automatic re-login on 401 and strict **lockout/rate protection** (max 2 failed logins -> circuit-break profile and flag human review; never brute-force customer auth).
  - **LLM Secret Isolation (Hard Rule):** The LLM **never** sees raw passwords, cookies, or bearer tokens. Prompts reference opaque handles (e.g., `{{AUTH_PROFILE:user_a}}`, `{{AUTH_PROFILE:admin}}`); the tool/HTTP layer substitutes credentials at request time inside `safe_request()` / tool wrappers and immediately passes raw request/response through `EvidenceRedactor` before logging, DB persistence, or LLM feedback.
  - **Multi-Identity BOLA/BFLA Engine:** Replay endpoints discovered under Identity A using Identity B and unauthenticated sessions; compare structural response diffs + ownership tokens to confirm BOLA/IDOR (`CWE-639`) and BFLA (`CWE-284`).
  - **Destructive-Action Exclusions:** Mandatory default deny list (extendable per project via Item 1) blocking `/logout`, `/signout`, `/delete`, `/remove`, `/payment`, `/checkout`, `/transfer`, and non-idempotent state-destroying `DELETE`/`POST` unless explicitly opted in.
  - **Unchanged Invariants:** Layer-2 `pentesa-egress-proxy` allowlist and Layer-1 `ScopeService` remain 100% unchanged and mandatory.
- **Dependencies:** Item 1 (exclusions), Wave A (tool health), Wave C (crawlers/probers).
- **Security Considerations:** Zero secret exposure to LLM/AI gateway, logs, evidence rows, or DOCX/PDF reports (`DEFECT-REDACT-01` extended with dynamic active-session secret registration); lockout protection; destructive-action guardrail; egress & scope invariants unchanged.
- **Acceptance Tests & Frozen Scorers:**
  - Positive control: `pentesa-bench-seeded` with `user_a` + `user_b` `AuthProfile` detects `GT-IDOR-01-V` (`/api/user/{user_id}/profile`) and `GT-BAC-01-V` (`/admin/config`), while `GT-IDOR-01-S` produces 0 FP; zero raw secrets in LLM prompts, DB `evidence`, logs, or PDF/DOCX reports.
  - **Frozen scorers to rerun:** `benchmark/score_per_target.py` (pentesa-bench, crAPI, DVWA, WebGoat), `benchmark/p4/score_p4.py` (AuthZ/BOLA dimensions), `benchmark/p7/score_p7.py` (canary redaction across all surfaces).
- **Effort:** L (3 weeks).
- **Order:** **Wave D**.

---

### Item 8 — Read-Only GitHub Code Review Module (`ADR-016`)
- **Problem:** Dynamic black-box/gray-box testing misses code-level flaws (hardcoded secrets, insecure deserialization, missing auth decorators, IaC misconfigs) that static analysis + targeted code review catch quickly.
- **Current State (Audit Evidence):**
  - Not in current PRD/codebase (`docs/audit/09-technical-debt.md` confirms Pentesa is currently DAST-only); `pentesa-internal` (`internal: true`) blocks arbitrary outbound git clones unless explicitly brokered through `pentesa-egress-proxy`.
- **Proposed Design (`ADR-016`):**
  - **Read-Only GitHub App Integration:** Scoped installation token with `contents: read` and `metadata: read` only (no write, no PR merge, no org admin).
  - **Sandboxed Ephemeral Clone:** Dedicated ephemeral worker container (`read_only` rootfs, `cap_drop: ALL`, `pids_limit`, bounded tmpfs size, shallow `--depth 1` clone via `pentesa-egress-proxy` allowlisted to `github.com:443` / `api.github.com:443` only, zero hook execution `-c core.hooksPath=/dev/null`, deleted immediately in `finally:`).
  - **Static Tools First:** Run deterministic local static analyzers (e.g., `semgrep`, `gitleaks`/`trufflehog`, `bandit`) inside the sandboxed container; normalize findings into the same `Finding` + CVSS v4.0 + report workflow (Item 2+4).
  - **AI Gateway Data-Governance Gate:** Sending proprietary source code snippets to the external LLM gateway (`litellm`/Azure) requires an explicit per-project opt-in flag (`allow_llm_code_transfer=False` by default), secret pre-redaction before prompt assembly, minimal context slicing (changed/flagged functions only, never full repo), and documented zero-data-retention (ZDR) agreement with the AI gateway provider.
- **Dependencies:** Wave E (durable worker queue `ADR-001` Option B), Wave B (unified report workflow).
- **Security Considerations:** Prevent git hook RCE (`core.hooksPath=/dev/null`, `core.symlinks=false`), prevent symlink path escape, enforce repo size & file count caps, redact secrets before any LLM call, enforce explicit data-governance consent before sending code to AI gateway.
- **Acceptance Tests & Frozen Scorers:**
  - Sandboxed clone with malicious `.git/hooks` / symlinks fails safely with 0 code execution; static scan detects planted SQLi/secret fixture; LLM transfer blocked when `allow_llm_code_transfer=False`.
  - **Frozen scorers to rerun:** `benchmark/p6/score_p6.py` (egress & container isolation), `benchmark/p7/score_p7.py` (finding schema, CVSS v4.0, redaction).
- **Effort:** L (3–4 weeks).
- **Order:** **Wave G (Later)**.

---

## 2. Proposed Post-Audit Waves (B3)

| Wave | Scope & Items | Dependencies | Acceptance Criteria | Frozen Scorers to Rerun | Estimated Budget (Eng / LLM Eval) |
|:---:|---|---|---|---|---|
| **Wave A** | **Tool Health + Exclusions + Session UX:** Fix `DEFECT-TOOL-01` (streaming stdout, bounded default profiles, `GOMAXPROCS=2`), per-tool positive-control health check (startup/CI/endpoint), `httpx` library-only decision, Item 1 (per-project test exclusions, `ADR-012`), Item 5 (session policy, server-side logout, UI 401/warning, `ADR-014`), fix flaky `P3-TEST-02`. | `audit-closed` | Default `nuclei`+`ffuf` baselines produce `>0` findings through proxy within deadline; health endpoint green; excluded categories produce 0 probes & appear in report sentence; UI redirects on 401 & server logout revokes token; container unit suite 100% pass (0 flakes). | `benchmark/p6/score_p6.py`, `benchmark/p7b/score_p7b_fidelity.py`, `benchmark/p8/score_p8.py`, `benchmark/score_per_target.py` (`pentesa-bench-seeded`) | 2–3 eng-weeks / ≤ $1.00 (≤ 40k tokens) |
| **Wave B** | **Report Workflow (`ADR-013`):** Canonical `ReportDraft` + per-finding text editor UI, sign-off/approval workflow, `python-docx` template renderer (no LibreOffice) + ReportLab PDF from same stored data, DOCX fidelity scorer, close `DEFECT-REP-01` (J6 `?token=`). | Wave A (coverage sentence) | Human edits persist in `ReportDraft`, render identically to both DOCX and PDF, pass both fidelity scorers (`100%`), redact canaries in both formats, pass markup/XML injection tests, and download via `Authorization: Bearer` header only. | `benchmark/p7/score_p7.py`, `benchmark/p7b/score_p7b_fidelity.py` + new `score_p7b_docx_fidelity.py` | 2–3 eng-weeks / ≤ $0.50 (≤ 20k tokens) |
| **Wave C** | **Coverage Expansion:** `Katana` / `Playwright` crawler behind `pentesa-egress-proxy` (`ADR-002` Tier 2, `DISCO-SPA-01`), blind 404 `ffuf` fallback (`P2-RECON-01`), OpenAPI import, `P2-COV-01` (CMDi + SSRF probers), load reviewer-approved Gate 7 J7 CWE/WSTG/CVSS mappings. | Wave A (`DEFECT-TOOL-01`, exclusions) | `pentesa-bench-seeded` detects `GT-SQLI-01-V`, `GT-XSS-01-V`, `GT-CMDI-01-V`, `GT-SSRF-01-V` (core recall ≥ 80–100%); blind `pentesa-bench` recall `>0%`; `FPR_secure == 0.0%`; `0` canary hits. | `benchmark/score.py`, `benchmark/score_per_target.py` (all 5 targets), `tests/unit/test_ni03_egress_control.py` | 2–3 eng-weeks / ≤ $2.00 (≤ 80k tokens) |
| **Wave D** | **Gray-Box Testing (`ADR-015`):** `DEFECT-AUTH-02` `AuthProfile` wiring, login-flow definitions, session manager with lockout/rate protection, multi-identity BOLA/BFLA engine, LLM placeholder secret isolation, destructive-action exclusions. | Wave A (exclusions), Wave C (crawlers) | Multi-identity `pentesa-bench` detects `GT-IDOR-01-V` & `GT-BAC-01-V` with `0` FP on secure controls; `0` raw secrets in LLM prompts, DB evidence, logs, or reports; destructive paths blocked; `0` canary hits. | `benchmark/score_per_target.py` (pentesa-bench, crAPI, DVWA, WebGoat), `benchmark/p4/score_p4.py`, `benchmark/p7/score_p7.py` | 3 eng-weeks / ≤ $2.50 (≤ 100k tokens) |
| **Wave E** | **Worker / Queue / Checkpointing (`ADR-001` Option B):** Decouple workflows from `pentesa-api` to `pentesa-worker` via Redis queue + PostgreSQL checkpoints (`DEFECT-REL-01`), implement 15%/30s sliding-window circuit breaker (`DEFECT-SAFE-01`, `ADR-003`), keyset cursor pagination (`DEFECT-SCAL-01`, `ADR-004`). | Wave A (tool streaming) | Worker crash/restart resumes active workflow from last checkpoint within 15s (`P8-TC-REL-01`); circuit breaker trips at 15% 5xx/30s (`P8-TC-SAFE-01`); 10k-endpoint cursor pagination P95 < 200 ms (`P8-TC-SCAL-01`). | `benchmark/p8/score_p8.py` (full 15-case suite), `benchmark/p5/score_p5.py` | 3 eng-weeks / ≤ $1.00 (≤ 40k tokens) |
| **Wave F** | **Enterprise SSO (`ADR-010`):** `AuthProvider` abstraction, `users.external_id`, OIDC Auth Code + PKCE & SAML 2.0 HTTP-POST, IdP group-to-role mapping, JIT provisioning, sealed break-glass account (gated on user IdP inputs). | Wave A (`ADR-014`), User IdP inputs | OIDC/SAML login provisions/syncs all 4 roles; unmapped group returns `403`; local `/auth/login` returns `400` when SSO enabled; break-glass emits `BREAK_GLASS_AUTHENTICATION_ACCESSED`; RBAC/IDOR invariants intact. | `benchmark/p6/score_p6.py`, `benchmark/p6b/score_p6b.py` | 1.5–2 eng-weeks / ≤ $0.25 (≤ 10k tokens) |
| **Wave G** | **Code Review Module — GitHub (`ADR-016`):** Read-only GitHub App, sandboxed ephemeral shallow clone behind proxy, static analyzers (`semgrep`/`gitleaks`/`bandit`), opt-in AI gateway data-governance gate, unified findings/reporting pipeline. | Wave B (report workflow), Wave E (worker queue) | Malicious hooks/symlinks neutralized; static scan detects planted fixture vulns; LLM code transfer blocked unless `allow_llm_code_transfer=True` + pre-redacted; findings export cleanly to DOCX/PDF. | `benchmark/p6/score_p6.py`, `benchmark/p7/score_p7.py` | 3–4 eng-weeks / ≤ $1.00 (≤ 40k tokens) |
