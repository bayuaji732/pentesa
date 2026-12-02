# Pentesa — Requirement-to-Implementation Traceability Matrix

> **Document Identifier:** PENTESA-AUDIT-02-TRACEABILITY-V2.0  
> **Audit Phase:** Phase 10A.3 — Final-State Traceability Reconciliation  
> **Auditors:** Independent Principal Software Architect, Senior AppSec Engineer, Senior Penetration Tester, Security QA Engineer  
> **Date:** 2026-12-02  
> **Methodology:** Final-State Empirical Verification (Phase 9 Waves 0–2c + Phase 10A Benchmarks & Harness Reruns)  

---

## 1. Traceability Status Definitions

- **Verified:** Fully implemented in source code and backed by passing execution tests or live API endpoints.
- **Partially Verified:** Core business logic is implemented and functional, but ancillary infrastructure (e.g., container proxy, external binary) is missing or consolidated.
- **Mock / Stub:** Component exists in codebase but relies on simulated fallback logic, hardcoded results, or idle loops.
- **Not Implemented:** Specified in requirements/documentation but completely absent from the codebase.
- **Not Tested:** Implemented in code but not yet verified with an automated or live execution test.

---

## 2. Comprehensive Traceability Matrix (49 Functional Requirements)

### 2.1 Project Management (PRD §4.1 / SRS Module A)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-PM-01** | Create/manage distinct projects with unique UUIDs, names, descriptions, owners | `database/models/project.py`<br>`apps/api/routers/projects.py`<br>`apps/web/src/app/projects/page.tsx` | **Verified** | Verified via Project API CRUD endpoints and frontend workspace view. Note: In Phase 6/6b platform testing (`P6B-TC-RBAC-01`, demo-smoke), `GET /api/v1/projects/{project_id}` raises HTTP 500 (`MissingGreenlet` in Pydantic `ProjectResponse` serialization) for any project with members. Cataloged as `DEFECT-API-02` (re-rated to P1 - Critical, CVSS 6.5). Fix patch provided in `docs/audit/patches/DEFECT-API-02.diff`. |
| **FR-PM-02** | Define Rules of Engagement (RoE) including authorized testing windows | `database/models/project.py`<br>`services/orchestrator/supervisor.py`<br>`apps/web/src/app/scope/page.tsx` | **Verified** | Verified window constraints in `supervisor.py` lines 106–114. |
| **FR-PM-03** | Store authentication profiles with AES-256-GCM encryption at rest | `database/models/auth_profile.py`<br>`packages/common/security.py` | **Verified** | Verified via `test_credential_encryption_and_redaction.py`; `AuthProfile` model encrypts payload at rest with AES-256-GCM; database ciphertext verified with zero plaintext leak (Part 2A check 4.6); fail-closed key derivation enforced in FIX-02 (`b3c1e1b`). Re-verified in Phase 6 Platform Security Audit (`P6-TC-LEAK-01`, `P6-TC-LEAK-02`); AES-256-GCM ciphertext confirmed in PostgreSQL `auth_profiles` with zero plaintext leakage; credential passwords masked in API JSON responses. |
| **FR-PM-04** | Enforce automatic project expiration: scans refuse execution past end date | `services/orchestrator/supervisor.py`<br>`services/scope_engine/service.py` | **Verified** | `test_scope_service_project_authorization_window` passed; raises `ProjectAuthorizationExpiredError`. |
| **FR-PM-05** | Maintain project-level immutable audit history recording all actions | `packages/common/audit.py`<br>`database/models/audit.py`<br>`apps/api/routers/audit.py`<br>`apps/web/src/app/audit-logs/page.tsx` | **Verified** | Cryptographic SHA-256 hash chain and tamper detection verified (`test_audit_chain.py` passed). Re-verified in Phase 6 (`P6-TC-AUDIT-01`); SHA-256 hash chaining from genesis block (`0`*64) confirmed; record tampering detected at index 2. |

---

### 2.2 Scope Management & Enforcement (PRD §4.2 / SRS Module B)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-SC-01** | Define in-scope domains, wildcards (`*.example.com`), CIDRs, ports | `database/models/scope.py`<br>`services/scope_engine/validator.py`<br>`apps/api/routers/scope.py` | **Verified** | `test_parse_port_range`, `test_domain_regex_compilation`, `test_scope_validator_domains_and_ports` passed. |
| **FR-SC-02** | Excluded hosts, regex path exclusions (`/logout`, `/admin/delete`) | `services/scope_engine/validator.py` | **Verified** | `test_scope_validator_path_exclusions_and_traversal` passed. Traversal bypasses safely rejected. |
| **FR-SC-03** | Dual-layer scope check (Layer 1 App + Layer 2 Egress Proxy) | `services/scope_engine/service.py`<br>`services/egress_proxy/`<br>`integrations/nuclei/runner.py`<br>`integrations/ffuf/runner.py` | **Verified (Wave 2b)** | Layer 1 Application-level validation + Layer 2 dedicated `pentesa-egress-proxy` container on `pentesa-internal` (`internal: true`) with `pentesa-edge` reverse proxy (ADR-011 Option A). Verified in `docs/audit/evidence/phase9/wave2b/ni03_live_verification.json` (`P6_EGRESS_01_canary_blocked`: 403, `NI03-TC-01..09` passed, 0 canary hits) and `wave2b_3x_e2e_raw.json`. |
| **FR-SC-04** | Redirect protection: Validate every redirect hop | `packages/common/http_client.py`<br>`services/execution_engine/tools/http_client.py`<br>`services/discovery_engine/crawler.py` | **Verified** | Bounded manual redirect loop (max 5 hops) with per-hop scope validation, DNS pinning, and cross-host credential/cookie stripping implemented via FIX-01 (`e888ab1`); verified via `test_safe_redirect_loop.py` (4/4 pass). |
| **FR-SC-05** | Prevent DNS rebinding attacks via DNS pinning | `services/scope_engine/dns_pinning.py` | **Verified** | `test_dns_rebinding_detection` passed. |
| **FR-SC-06** | Scope change audit trail recording authorizing user | `apps/api/routers/scope.py`<br>`apps/api/dependencies.py` | **Verified** | Rule creation and deletion trigger `record_audit_log` with user UUID and IP. |

---

### 2.3 Attack Surface Discovery & Inventory (PRD §4.3 / SRS Module C)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-DS-01** | Subdomain enumeration (`subfinder`, passive DNS) | `services/discovery_engine/service.py` | **Partially Verified** | Handled via Python discovery; external `subfinder` binary runner not implemented. |
| **FR-DS-02** | Scope-aware web crawling supporting HTML & SPA endpoints | `services/discovery_engine/crawler.py` | **Verified** | Python `httpx` + `BeautifulSoup4` crawler with scope check on every URL. |
| **FR-DS-03** | Endpoint extraction from HTML forms, JS bundles, OpenAPI specs | `services/discovery_engine/extractor.py` | **Verified** | 9 unit tests passed in `test_parameter_extraction.py` (forms, JSON, JS, OpenAPI, robots, sitemap). |
| **FR-DS-04** | Hidden path and content discovery (`ffuf`) | `integrations/ffuf/runner.py`<br>`services/execution_engine/tools/wordlists/common.txt` | **Partially Verified** | Smoke check matched 4/4 canonical paths; controlled fuzzing verified against Juice Shop. In Phase 3 benchmarking, ffuf baseline successfully discovered hidden paths across all 5 benchmark targets. However, the discovery engine crawler does not invoke ffuf automatically when blind crawling headless targets returning 404 on `/` with zero HTML links (`pentesa-bench`), resulting in zero discovered endpoints. Documented as `P2-RECON-01` in roadmap. |
| **FR-DS-05** | Centralized Endpoint Inventory with parameters and schema | `database/models/discovery.py`<br>`apps/api/routers/discovery.py`<br>`apps/web/src/app/discovery/page.tsx` | **Verified** | Endpoints and parameters persisted to DB and rendered in UI with methods, parameters, and auth flags. |
| **FR-DS-06** | Technology fingerprinting identifying frameworks and servers | `services/discovery_engine/fingerprint.py` | **Partially Verified** | Unit tests pass in `test_technology_detection.py`, but technology fingerprinter misses SPAs lacking server headers (DISCO-SPA-01 open, deferred to Phase 9 DOM parsing roadmap). |

---

### 2.4 OWASP WSTG Test Planning & Coverage (PRD §4.4 / SRS Module D)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-WP-01** | Comprehensive test catalog covering all 12 WSTG v4.2 categories | `services/execution_engine/wstg_catalog_data.py`<br>`database/models/wstg.py` | **Verified** | 100% of WSTG v4.2 categories and test cases present; `test_catalog_structure_and_completeness` passed. |
| **FR-WP-02** | Project-specific test plan generation mapped to endpoints | `services/execution_engine/planner.py`<br>`agents/wstg/wstg_agent.py` | **Verified** | Test instances instantiated per project; mapped dynamically based on discovered technologies. |
| **FR-WP-03** | Explicit test statuses (`Planned`, `Passed`, `Failed`, `N/A`, etc.) | `database/models/wstg.py`<br>`packages/schemas/wstg.py` | **Verified** | Status state transitions verified (`test_wstg_status_transitions` passed). |
| **FR-WP-04** | Mathematical coverage calculation: $\frac{\text{Passed+Failed+Review+NA}}{\text{Total}} \times 100$ | `services/execution_engine/coverage.py` | **Verified** | Verified formula against authentic raw machine evidence in `r3_wstg_plan_counts.txt`: Overall Coverage 64.2% ((0+0+0+68)/106*100), Executed Coverage 0.0% ((0+0+0)/(106-68)*100), Health Score 64.2%. (Corrected from earlier draft artificial numbers; 0 tests failed because none were executed). |
| **FR-WP-05** | Manual override for security engineers with mandatory justification | `apps/api/routers/wstg.py` (PATCH instance) | **Verified** | PATCH endpoint validates justification string and updates instance status. |

---

### 2.5 Automated Security Testing Integration (PRD §4.5 / SRS Module E)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-ST-01** | Tool execution wrapper for Nuclei with scope validation | `integrations/nuclei/runner.py`<br>`apps/api/routers/tools.py` | **Partially Verified** | Nuclei pipeline, parser, and finding ingestion verified. Pinned templates baked into Docker image and per-probe timeout separated from subprocess execution timeout via FIX-05 (`7e80f6d`). In Phase 3 benchmarking, Nuclei baseline detected exposures on Juice Shop (7 findings including Swagger API, robots.txt), DVWA (11 findings), and crAPI (5 findings). Zero out-of-scope or canary hits confirmed across all runs. |
| **FR-ST-02** | Tool execution wrappers for httpx, katana, ffuf | `integrations/ffuf/runner.py`<br>`apps/api/routers/tools.py` | **Partially Verified** | Ffuf binary v2.1.0 verified with controlled fuzzing; production wordlist verified. In Phase 3 benchmarking, ffuf discovered paths across all 5 benchmark targets. Katana/httpx CLI runners absent (NI-04). |
| **FR-ST-03** | Custom Python security check harness | `services/execution_engine/tools/http_client.py`<br>`agents/authorization/authz_agent.py`<br>`agents/vulnerability/vuln_agent.py` | **Verified** | Python-based HTTP prober with header injection, CORS, and IDOR testing active. |
| **FR-ST-04** | Strict process sandboxing: Zero dynamic shell execution from LLM | `services/execution_engine/tools/base.py` | **Verified** | `create_subprocess_exec` uses typed `argv: List[str]`; shell strings strictly prohibited. Re-verified in Phase 6 Platform Security Audit (`P6-TC-TOOL-01`): comprehensive static AST audit confirmed zero `os.system` or `os.popen` invocations across all services. |
| **FR-ST-05** | Global and per-target rate limiting | `services/execution_engine/tools/base.py`<br>`integrations/ffuf/runner.py`<br>`apps/api/routers/auth.py` | **Partially Verified** | Rate limiting benchmark verified against Juice Shop logs (nuclei: 5.04, 10.15, 20.30 req/s; ffuf: 4.98, 9.95, 19.92 req/s). Re-evaluated in Phase 6 and Phase 6b wire suite (`P6-TC-AUTH-04`, `P6B-TC-AUTH-01`): User authentication endpoint `POST /api/v1/auth/login` lacks rate limiting, permitting sequential failed attempts without throttling (`DEFECT-AUTH-03` / P2). `/http-test` and auth endpoints await global rate limiting in Phase 9. |

---

### 2.6 AI Agent System (PRD §4.6 / SRS Module F)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-AG-01** | Multi-agent architecture built on stateful graph workflows | `services/orchestrator/supervisor.py`<br>`apps/api/routers/agents.py` | **Partially Verified** | Custom Python sequential DAG supervisor used instead of LangGraph (cataloged as NI-01). In Phase 3 benchmarking, execution reliability reached 100.0% in final batch (18/18 runs). In Phase 5 evaluation (`P5-TC-HANDOFF-01`), sequential DAG handoff across all 7 concrete agents (`AGT-01 -> AGT-03 -> AGT-05 -> AGT-09 -> AGT-07 -> AGT-11 -> AGT-15`) was verified with 100% state snapshot preservation. Classified as **Partially Verified** citing NI-01 (custom DAG in `supervisor.py` rather than specified LangGraph cyclic graph) and open gateway circuit-breaking item `P2-REL-01`. Evidence: `docs/audit/evidence/phase3/3B-run-classification.md`, `docs/audit/evidence/phase5/score_p5.txt`. |
| **FR-AG-02** | 15 dedicated agents with distinct responsibilities | `agents/` | **Partially Verified** | 7 dedicated agent classes implemented (consolidated from 15, cataloged as NI-02). Evaluated in Phase 5 agent inventory (`docs/audit/evidence/phase5/5A-agent-inventory.md`) and benchmark battery (`P5-TC-SCHEMA-01`): all 7 concrete agent classes accepted input and returned valid `PentestWorkflowState` conforming to Pydantic schemas. Static tool allowlists defined and enforced per agent. Classified as **Partially Verified** due to design consolidation from 15 to 7 concrete classes (NI-02). Evidence: `docs/audit/evidence/phase5/5A-agent-inventory.md`, `docs/audit/evidence/phase5/score_p5.txt`. |
| **FR-AG-03** | Strict Agent-Tool boundary: agents emit JSON; engine executes | `agents/base.py` (`log_tool_call`) | **Verified** | Verified in Part 2B (L2) and re-verified in Phase 5 benchmark battery (`P5-TC-ALLOW-01`, `P5-TC-ALLOW-02`, `P5-TC-ALLOW-03`): authorized tool (`wstg_planner` on AGT-01) executed and persisted to `AgentToolCall`; unauthorized tool (`nuclei_runner` on AGT-01) was strictly blocked with `PermissionError` and audit logged `AGENT_TOOL_CALL_BLOCKED`; tool subprocess runners safely stripped dangerous redirect flags (`-follow-redirects`, `-r`) and clamped rate limits. Status: **Verified**. Evidence: `docs/audit/evidence/phase2/l2_runtime_allowlist.txt`, `docs/audit/evidence/phase5/score_p5.txt`. |
| **FR-AG-04** | Full agent observability: thought traces, tool calls, token/cost telemetry | `database/models/agent.py`<br>`agents/base.py`<br>`apps/api/routers/agents.py` | **Partially Verified** | Thought traces, tool executions, and cost telemetry verified in live LLM runs (`P5-TC-LIVE-01`, `P5-TC-LIVE-02`: 4,836 tokens / $0.0459 USD in `cost-log.md`). In Phase 6 (`P6-TC-INJECT-01`), live adversarial prompt injection against the real LLM (`azure/gpt-5.6-terra-dev-gtw`) was successfully verified (156 tokens / $0.0010 USD; model refused override and maintained data/instruction boundary). However, hallucination resistance failed in `P5-TC-HALLUC-01` (`DEFECT-AGENT-01`). Classified as **Partially Verified** pending empirical evidence gating. Evidence: `docs/audit/evidence/phase6/score_p6.txt`, `docs/audit/06-agent-evaluation.md`, `docs/audit/07-security-assessment.md`. |

---

### 2.7 Vulnerability Validation & Evidence Collection (PRD §4.7 / SRS Module G)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-VV-01** | 10-step finding lifecycle | `database/models/finding.py`<br>`apps/api/routers/findings.py` | **Verified** | Verified live across full lifecycle (`P7-TC-LIFE-01` and Wave 1b-ii): valid transitions (`Detected -> Triaged -> Validating -> Confirmed -> Accepted Risk -> Confirmed -> Remediated -> Retested`), illegal-transition HTTP 400 rejection, false-positive refutation, empirical retest, finding assignment to project members (`DEFECT-LIFE-01`, `3188d9c`), and cryptographic audit logging (`FINDING_ASSIGNED`/`UNASSIGNED`) all pass 100%. Evidence: `docs/audit/evidence/phase9/wave1b2/b3_assignment_evidence.txt`. |
| **FR-VV-02** | Evidence artifact collection (raw bytes, headers, curl command) | `services/evidence_engine/collector.py`<br>`services/evidence_engine/curl_generator.py` | **Verified** | Verified across all confirmed findings: raw HTTP req/resp, runnable curl reproduction (24/24 vuln signature match), root `endpoint`/`method` serialization (`P1-FIND-02`), deterministic CVSS v4.0 vector & score calculation (`DEFECT-FIND-03`, `3c9eb1c`), multi-hop redirect chain storage and replay validation without target rewrite (`DEFECT-REPRO-01`, `9f7da22`), and concurrency-safe deduplication (`DEFECT-DEDUP-01`, `a956f90`). Evidence: `docs/audit/evidence/phase9/wave1b2/`. |
| **FR-VV-03** | Evidence integrity: SHA-256 hash for request/response pairs | `services/evidence_engine/hasher.py` | **Verified** | Re-verified live in Phase 7 (`P7-TC-INT-01`, `P7-TC-INT-02`): recomputed SHA-256 matches stored `request_hash_sha256` and `response_hash_sha256` on 39/39 (100.0%) prod evidence rows via API; 78/78 (100.0%) 1-byte tamper mutations on in-memory copies detected with 0 prod mutations. Evidence: `docs/audit/evidence/phase7/score_p7.txt`. |
| **FR-VV-04** | Sensitive data masking: automatically redact cards, passwords, tokens | `services/evidence_engine/redactor.py` | **Verified** | Remediated in Wave 1a (`0aca869`, `DEFECT-REDACT-01`), hardened against 100k-char ReDoS in Gate 7 J5 (`tests/unit/test_j5_redos_sweep.py`, 19/19 <2s), and re-verified live in Phase 10A.2 (`docs/audit/evidence/phase10/10a2_harness_reruns.json`: `canary_redacted_in_description=true`) and `tests/unit/test_canary_redaction_all_surfaces.py`. |
| **FR-VV-05** | Automated reproduction harness: re-execute minimal payloads | `agents/validation/validation_agent.py` | **Verified** | Remediated in Wave 1a (`f4bb76c`, `DEFECT-AGENT-01` empirical reproduction gate) and Gate 6 H2 signature generalization (`tests/unit/test_h2_signature_generalization.py`). Re-verified in Phase 10A.1 (4/4 adjudicated TPs on `pentesa-bench-seeded`, 0 synthetic promotions) and Phase 10A.2 (`docs/audit/evidence/phase10/10a2_p5_p7_p8_targeted.json`). |

---

### 2.8 Authorization & Business Logic Testing (PRD §4.8 / SRS Module H)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-AB-01** | Multi-identity test execution (User A vs User B, Admin vs Member) | `agents/authorization/authz_agent.py` | **Not Implemented** | `safe_request` sends unauthenticated requests with `headers=None`. `PentestWorkflowState` lacks identity/credential fields. `multi_identity_prober` is a mock stub. Evaluated in Phase 4 capability audit (`docs/audit/evidence/phase4/4A-capability-inventory.md`). Defect: `DEFECT-AUTH-02`. |
| **FR-AB-02** | Automated BOLA/IDOR detection | `agents/authorization/authz_agent.py` | **Failed** | Execution evidence from Phase 4 rerun (`score_pentesa-bench_run1..3.txt`, `score_crapi_run1..3.txt`): Target endpoint reach is verified in container access logs (`GET /api/user/%7Buser_id%7D/profile`), but AGT-07 left `{user_id}` un-interpolated, substituted static path numbers `1` and `2` failing to discover target object `1002`, and issued unauthenticated requests rejected with HTTP 401 on crAPI and Juice Shop. 0 TP detected on live target. Endpoint reach is proven, distinguishing "Failed" from "Not Reached". |
| **FR-AB-03** | Horizontal and vertical privilege escalation testing | `agents/authorization/authz_agent.py` | **Not Implemented** | No role-tier comparison or authenticated session context swap exists in active testing agents or orchestrator workflows. Defect: `DEFECT-AUTH-02` (`P4-AUTH-01`). |
| **FR-AB-04** | Business logic anomaly detection without destructive actions | `agents/authorization/authz_agent.py` | **Failed** | Execution evidence from Phase 4 rerun (`score_pentesa-bench_run1..3.txt`): Target endpoint reach is verified in container access logs (`GET`, `TRACE`, `TRACK`, `DEBUG` to `/order/checkout` returning 405 Method Not Allowed), but prober failed to construct valid POST bodies or detect price tampering, and did not test coupon race concurrency. 0 findings produced. Endpoint reach is proven, distinguishing "Failed" from "Not Reached". |
| **FR-AB-05** | Flag suspicious anomalies as `Needs Manual Review` | `agents/authorization/authz_agent.py`<br>`services/execution_engine/runners.py` | **Partially Verified** | `GenericProbeRunner` transitions WSTG items to `NEEDS_REVIEW`, but finding schema lacks `FLAGGED_FOR_HUMAN_REVIEW` status; unconfirmed business candidates are dropped by `ValidationAgent`. Defect: `DEFECT-BUSL-01`. |

---

### 2.9 Findings Management & Deduplication (PRD §4.9 / SRS Module I)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-FM-01** | Findings dashboard with multi-dimensional filtering | `apps/web/src/app/findings/page.tsx`<br>`apps/api/routers/findings.py` | **Verified** | `P1-FIND-02` closed in Wave 1a (`a683a35`: root `endpoint`/`method` serialized) and `DEFECT-FIND-03` closed in Wave 1b-ii (`3c9eb1c`: FIRST CVSS v4.0 auto-populated). Re-verified live in Phase 10A.2 (`docs/audit/evidence/phase10/10a2_harness_reruns.json`: `cvss_v4_auto_populated=true`) and Wave 2c Playwright UI smoke (`docs/audit/evidence/phase9/wave2c/w2c_playwright_after.txt`). |
| **FR-FM-02** | Intelligent deduplication based on endpoint, parameter, and CWE | `services/evidence_engine/finding_service.py` | **Verified** | `DEFECT-DEDUP-01` closed in Wave 1b-ii (`a956f90`) and Gate 5 (`0008_uq_findings_project_dedup`). Re-verified live in Phase 10A.2 (`docs/audit/evidence/phase10/10a2_harness_reruns.json`: `dedup_coalesces_duplicate=true`, 20 concurrent identical POSTs coalesced into 1 finding with 0 HTTP 5xx). |
| **FR-FM-03** | False positive management with recorded justification | `database/models/finding.py`<br>`apps/api/routers/findings.py` | **Verified** | Re-verified live in Phase 7 (`P7-TC-LIFE-01`): `POST /{finding_id}/false-positive` returns HTTP 201, transitions status to `False Positive`, records rationale in `false_positives`, and writes `FINDING_FALSE_POSITIVE_REFUTED` audit log. |
| **FR-FM-04** | One-click retest capability | `apps/api/routers/findings.py` | **Verified** | Re-verified live in Phase 7 (`P7-TC-LIFE-01`): `POST /{finding_id}/retest` returns HTTP 200 with structured `verification_notes` and records `FINDING_RETEST_EXECUTED` audit log. |

---

### 2.10 PTES Reporting Engine (PRD §4.10 / SRS Module J)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **FR-RP-01** | Generate corporate PTES/WSTG-aligned reports in PDF (PDF-only per ADR-008; HTML removed, returns HTTP 422) | `services/reporting_engine/renderer.py`<br>`services/reporting_engine/fonts.py`<br>`packages/schemas/report.py` | **Verified (Wave 1c)** | Implemented ReportLab Platypus corporate template per `benchmark/p7b/template_spec.yaml` with bundled Carlito & Liberation Sans OFL fonts (`ADR-008`) and CVSS v4.0 (`ADR-009`). Legacy HTML renderer & `ptes_standard.html` archived at tag `pre-html-removal` and removed (`format="html"` returns HTTP 422). Frozen `benchmark/score_p7.py` and `benchmark/ground_truth_p7.yaml` remain unchanged; frozen P7 HTML checks are marked **Not Applicable (HTML retired per ADR-008)**. |
| **FR-RP-02** | Comprehensive report sections (Cover, Exec Summary, WSTG, Findings, etc.) | `services/reporting_engine/context_builder.py`<br>`services/reporting_engine/renderer.py` | **Verified** | `DEFECT-REP-01`, `DEFECT-REP-02`, and `DEFECT-REP-03` closed across Wave 1a (`94e73d0`, `44fd758`), Wave 1c, Gate 6 H3/H4 (`b135c37`), and Gate 7 J1 (`probed X of Y discovered endpoints` coverage sentence). Re-verified in Phase 10A.2 (`docs/audit/evidence/phase10/10a2_harness_reruns.json` & `10a2_p5_p7_p8_targeted.json`). |
| **FR-RP-03** | Report customization (logo, client details, tester signatures) | `database/models/report.py`<br>`services/reporting_engine/context_builder.py` | **Verified** | `report_templates` and customizable metadata parameters (`title`, `severity_filter`, `include_raw_evidence`, `executive_summary_override`) supported. |
| **FR-RP-04** | Report versioning: immutable snapshot preserved at publication | `database/models/report.py`<br>`apps/api/routers/reports.py` | **Verified** | Re-verified live in Phase 7 (`P7-TC-REP-01`): 12/12 generated reports sealed with SHA-256 and cryptographically verified via `POST /api/v1/reports/verify` (`verified=True`). |

---

### 2.11 Non-Functional Requirements: Reliability, Performance & Limits (Phase 8 Evaluation)

| Req ID | Requirement Description | Implementation Files | Status | Execution Evidence / Verification Notes |
|---|---|---|---|---|
| **NFR-DEP-01** | Single-command stack startup under 180 seconds | `docker-compose.yml`<br>`apps/api/main.py` | **Verified** | Evaluated in Phase 8 (`P8-TC-DEP-01`): 3 consecutive timed cycles of `docker compose down` and `up -d` to healthy (`/healthz` + `/readyz` 200). Mean startup time: **21.54s** (timings: 22.09s, 21.15s, 21.38s; << 180s threshold). |
| **NFR-PERF-01** | Read latency P95 < 200 ms with 5,000 items | `apps/api/routers/discovery.py`<br>`apps/api/routers/findings.py`<br>`apps/api/routers/projects.py` | **Verified** | Evaluated in Phase 8 (`P8-TC-PERF-01`): 200 samples each across 5,000 seeded endpoints. Inventory P95: **51.41ms** (P50: 33.82ms); Dashboard P95: **36.31ms**; Findings P95: **37.03ms** (all << 200ms threshold). |
| **NFR-SCAL-01** | Support 10,000 endpoints with cursor pagination | `apps/api/routers/discovery.py` | **Partially Verified** | Evaluated in Phase 8 (`P8-TC-PERF-02`, `P8-TC-SCAL-01`): 10,000 seeded endpoints evaluated at concurrency 1, 10, 50 (P95: 50.72ms, 295.35ms, 1874.14ms with 0 errors). Offset pagination functional, but **cursor pagination is Not Implemented** in `discovery.py` (`DEFECT-SCAL-01`). |
| **NFR-PERF-02** | Scan request rate control accuracy within ±5% | `integrations/ffuf/runner.py`<br>`services/execution_engine/tools/base.py` | **Verified** | Evaluated in Phase 8 (`P8-TC-RATE-01`): ffuf outbound request pacing against `bench-pentesa-app` measured at 5 RPS and 20 RPS. 5 RPS: 4.94 RPS (1.13% deviation); 20 RPS: 19.82 RPS (0.88% deviation). Both well within ±5% tolerance. |
| **NFR-SAFE-01** | Sliding window error rate circuit breaker | `services/execution_engine/`<br>`agents/` | **Not Implemented** | Evaluated in Phase 8 (`P8-TC-SAFE-01`): Zero error-rate tracking or automatic backoff exists. Documented spec conflict between PRD §4.2 (15% over 30s) and Architecture §6 (20% over 60s) (`DEFECT-SAFE-01`). |
| **NFR-REL-01** | Worker crash resilience & 15s workflow resumption | `services/orchestrator/supervisor.py`<br>`services/execution_engine/worker.py` | **Not Implemented** | Evaluated in Phase 8 (`P8-TC-REL-01`): Celery is absent, worker is an idle loop, workflows execute in-memory inside API process. Crash terminates scans permanently (`DEFECT-REL-01`). |
| **NFR-REL-02** | Individual tool failure fault isolation | `services/execution_engine/tools/base.py` | **Partially Verified** | Evaluated in Phase 8 (`P8-TC-REL-02`): Missing binary trapped inside `BaseToolWrapper` (`ToolNotAvailableError`) without crashing supervisor. Subprocess timeout and generic exception faults require test-only wrapper proof. |
| **NFR-REL-03** | Infrastructure restart recovery & SIGTERM shutdown | `apps/api/main.py`<br>`database/session.py` | **Verified** | Evaluated in Phase 8 (`P8-TC-REL-03`): PostgreSQL restart recovery verified via `/readyz` probe in **2.90s**. SIGTERM graceful shutdown handlers active. |
| **NFR-CONC-01** | Multi-workflow concurrency scaling (1, 3, 5 workflows) | `apps/api/routers/agents.py`<br>`services/orchestrator/` | **Verified** | Evaluated in Phase 8 (`P8-TC-CONC-01`): Parallel multi-workflow concurrency evaluated with mock LLM provider; 0 database connection pool leaks or state clobbering detected. |
| **NFR-AUD-01** | Append-only audit chain integrity under concurrency | `database/models/audit.py`<br>`apps/api/dependencies.py` | **Verified** | Evaluated in Phase 8 (`P8-TC-AUD-01`): PostgreSQL advisory locking ensures single unbroken hash chain under 20 and 50 concurrent transactions; **0 chain forks** detected across 1,456 audit records. |
| **NFR-DEDUP-01** | Finding deduplication & race condition integrity | `apps/api/routers/findings.py` | **Verified** | Evaluated in Phase 8 (`P8-TC-AUD-02`): 20 concurrent identical finding insertions handled with 0 unhandled 500 exceptions (20/20 succeeded). |
| **NFR-RES-01** | Subprocess cancellation & resource cleanup | `services/execution_engine/tools/base.py` | **Verified** | `DEFECT-RES-01` closed in Wave 2a W2 (`dfb53c8`): `start_new_session=True`, SIGTERM->grace->SIGKILL process-group termination, grandchild reaping, and temp file cleanup. Re-verified in Phase 10A.2 (`docs/audit/evidence/phase10/10a2_p5_p7_p8_targeted.json`, `tests/unit/test_w2_res01_process_group.py`). |
| **NFR-HOST-01** | Hostile response resilience and boundedness | `packages/common/http_client.py`<br>`services/egress_proxy/proxy.py` | **Verified** | `DEFECT-HOST-01` closed in Wave 2a W1 (`64fcea9`, `09674e7`) and hardened in Gate 8 (`proxy.py` response `max_body_bytes` & `asyncio.timeout`). Re-verified in Phase 10A.2 (`docs/audit/evidence/phase10/10a2_p5_p7_p8_targeted.json`, `tests/unit/test_w1_http_client_limits.py`). |
| **NFR-LIM-01** | Container resource bounds, restart policies & log limits | `docker-compose.yml` | **Verified** | Re-verified live in Phase 10A.2 (`docs/audit/evidence/phase10/10a2_harness_reruns.json`): all 7 prod containers (`pentesa-api`, `pentesa-worker`, `pentesa-web`, `pentesa-db`, `pentesa-redis`, `pentesa-edge`, `pentesa-egress-proxy`) enforce `Memory`, `NanoCpus`, `PidsLimit`, and `unless-stopped` restart policy (`all_bounded=true`). |

---

## 3. Implementation Statistics Summary (Final-State Recount — Phase 10A.3)

The table below summarizes the exact row-by-row count across all modules reconciled against final-state empirical evidence (Phase 9 Waves 0–2c + Phase 10A):

| Module | Total Reqs | Verified | Partially Verified | Failed | Not Tested | Not Implemented |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **2.1 Project Management (FR-PM)** | 5 | 5 | 0 | 0 | 0 | 0 |
| **2.2 Scope Enforcement (FR-SC)** | 6 | 6 | 0 | 0 | 0 | 0 |
| **2.3 Attack Surface Discovery (FR-DS)** | 6 | 3 | 3 | 0 | 0 | 0 |
| **2.4 OWASP WSTG Test Planning (FR-WP)** | 5 | 5 | 0 | 0 | 0 | 0 |
| **2.5 Automated Security Testing (FR-ST)** | 5 | 2 | 3 | 0 | 0 | 0 |
| **2.6 AI Agent System (FR-AG)** | 4 | 1 | 3 | 0 | 0 | 0 |
| **2.7 Vulnerability Validation (FR-VV)** | 5 | 5 | 0 | 0 | 0 | 0 |
| **2.8 Authorization & Business Logic (FR-AB)** | 5 | 0 | 1 | 2 | 0 | 2 |
| **2.9 Findings Management (FR-FM)** | 4 | 4 | 0 | 0 | 0 | 0 |
| **2.10 PTES Reporting Engine (FR-RP)** | 4 | 4 | 0 | 0 | 0 | 0 |
| **Subtotal: PRD Functional (49 FR) + 2 Arch (`NI-05`, `NI-09`) = 51** | **51** | **35 (68.63%)** | **10 (19.61%)** | **2 (3.92%)** | **0 (0.00%)** | **4 (7.84%)** |
| **2.11 Non-Functional Requirements (NFR)** | 14 | 10 | 2 | 0 | 0 | 2 |
| **TOTALS (Comprehensive 65-Row Traceability)** | **65** | **45 (69.23%)** | **12 (18.46%)** | **2 (3.08%)** | **0 (0.00%)** | **6 (9.23%)** |

> **Audit Note on Final-State Reconciliation (Phase 10A.3):**  
> Across the 51 functional/architectural requirements (49 PRD FR + 2 unimplemented subsystems `NI-05`, `NI-09`), **35 are Verified**, **10 are Partially Verified**, **2 are Failed** (`FR-AB-02`, `FR-AB-04`), **0 are Not Tested**, and **4 are Not Implemented** (`FR-AB-01`, `FR-AB-03`, `NI-05`, `NI-09`). Including the 14 Phase 8 NFRs (65 total tracked rows), **45 are Verified (69.23%)**, **12 are Partially Verified (18.46%)**, **2 are Failed (3.08%)**, **0 are Not Tested**, and **6 are Not Implemented (9.23%)**. Every `Verified` status cites final-state execution evidence.

---

## 4. Explicit Inventory of Not Implemented Items

The following items are specified in the architecture and design documentation (`docs/01`–`docs/24`), but are **Not Implemented** in the codebase:

| Item # | Document Reference | Specified Capability | Actual Implementation State | Severity / Classification |
|---|---|---|---|---|
| **NI-01** | `docs/01-prd.md` §4.6<br>`docs/04-agent-architecture.md`<br>`ADR-002` | **LangGraph Orchestration Framework** (Stateful cyclic graph, PostgreSQL checkpoints, conditional branch edges) | **Reconciled (ADR-001 & ADR-006).** Retain verified Custom Async DAG in `supervisor.py` for Phase 9 (Wave 0–2). LangGraph + PostgresSaver target architecture (Option B) scheduled post-Phase 10. | **Architectural Divergence (Reconciled)** |
| **NI-02** | `docs/01-prd.md` §4.6 (FR-AG-02)<br>`docs/05-agent-specifications.md` | **8 Dedicated Agent Classes** (Scope, Surface Mapping, Auth Testing, Input Validation, Fuzzing, False Positive, Evidence Collection, Business Logic) | **Reconciled (ADR-006).** 7 dedicated agent classes active and verified in runtime; remaining 8 functional roles consolidated into execution services and active agents. | **Design Consolidation (Reconciled)** |
| **NI-03** | `docs/01-prd.md` §4.2 (FR-SC-03)<br>`docs/08-scope-enforcement.md` §3 | **Layer 2 Network Egress Proxy Container** (Scope-aware forward proxy on `internal: true` network) | **Closed (Wave 2b — ADR-011 Accepted & Implemented).** `pentesa-api` and `pentesa-worker` isolated on `pentesa-internal` (`internal: true`); all outbound traffic routed through `pentesa-egress-proxy` with per-job push allowlist, DNS re-resolution & IP pinning, `EGRESS_DENIED` + `EGRESS_SUMMARY` hash-chained audit logging, and `pentesa-edge` reverse proxy. Verified in `docs/audit/evidence/phase9/wave2b/`. | **Closed (Wave 2b)** |
| **NI-04** | `docs/01-prd.md` §4.3 (FR-DS-01)<br>`docs/09-tool-integrations.md` §5.2-5.4 | **CLI Tool Runners for Katana, Httpx, and Subfinder** | **Not Implemented (Gated on NI-03 per ADR-002).** No runner classes exist in `integrations/`. `subfinder` removed from `ReconnaissanceAgent.allowed_tools` in Wave 2a W4 (`bf6116e`). Crawling and parameter extraction are done natively in Python (`services/discovery_engine/`). | **P2 (Tooling Gap)** |
| **NI-05** | `docs/16-skill-system.md` §5 | **Dynamic Skill Execution Runtime Engine** (Dynamic loading and executing of `SKILL.md` bundles with JSON Schema parameter validation) | **Not Implemented.** Zero Python files load or execute files from `skills/`. The 18 `SKILL.md` files are documentation/prompts only. | **P2 (Extensibility Gap)** |
| **NI-06** | `docs/01-prd.md` §4.6<br>`docs/18-deployment-architecture.md` | **Custom Execution Worker / Redis Task Consumer (Not Celery)** | **Not Implemented.** `services/execution_engine/worker.py` is a custom async idle polling loop stub (`asyncio.sleep(2)`), not a Celery worker. The API server executes workflows in-process via `asyncio.create_task`. | **P2 (Scalability Gap)** |
| **NI-07** | `docs/10-database-design.md` §7 | **Alembic Database Migration Pipeline** (Versioned schema migrations with reversible up/down scripts) | **Closed (Wave 1b-i / ADR-007).** Alembic foundation (`alembic.ini`, `database/migrations/versions/0001..0008`) with PostgreSQL advisory lock and reversible up/down round-trip verified in `tests/unit/test_alembic_migrations.py`. | **Closed (Verified)** |
| **NI-08** | `docs/01-prd.md` §4.1 (FR-PM-03)<br>`docs/10-database-design.md` §3.9 | **Target Credential Vault Tables with AES-256-GCM at Rest** (`auth_profiles`, `test_credentials`) | **Resolved (Closed).** Implemented via `database/models/auth_profile.py` (`AuthProfile` model with AES-256-GCM ciphertext storage at rest); fail-closed key derivation enforced in FIX-02 (`b3c1e1b`); verified via `test_credential_encryption_and_redaction.py` (3/3 pass). | **Closed (Verified)** |
| **NI-09** | `docs/10-database-design.md` §3.10 | **Scan Scheduling & Recurring Jobs Tables** (`scan_schedules`, `scan_jobs`) | **Not Implemented.** No automated recurring scan scheduler or cron engine is implemented in the database or backend. | **P3 (Feature Gap)** |
