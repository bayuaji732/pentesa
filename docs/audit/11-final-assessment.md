# Pentesa — Phase 10 Final Audit Assessment

> **Document Identifier:** `PENTESA-AUDIT-11-FINAL-ASSESSMENT-V1.1`  
> **Audit Phase:** Phase 10 — Final Assessment & Gate 9 Closure (Post-Remediation Waves 0–2c)  
> **Date:** 2026-12-02  
> **Evaluated Baseline:** `main` post-`wave2c-complete` (`5188d3b`) + Phase 10 (`docs/audit/evidence/phase10/`) + Gate 9 Closure (`docs/audit/evidence/gate9/`)  
> **Authorized Vocabulary:** `Verified`, `Partially Verified`, `Failed`, `Not Implemented`, `Not Tested`  
> **Status Semantics Notice:** Throughout this assessment and `02-requirement-traceability.md`, **`Verified` means requirement behavior was empirically verified — NOT detection effectiveness.** High requirement-behavior verification (69.23%) coexists with low active vulnerability recall (7.69% on 26 `pentesa-bench` GT cases; 33.33% on Juice Shop; 0% on DVWA/crAPI/WebGoat) and `DEFECT-TOOL-01` (0 findings on default 90s `nuclei`/`ffuf` baselines).

> [!IMPORTANT]
> **DEPLOYMENT CLASSIFICATION — LAB-USE ONLY:**  
> **Pentesa is currently suitable for controlled, isolated laboratory use only. Production readiness is NOT claimed.** Key production blockers remain open in the post-audit roadmap: silent zero-finding regression on default 90 s `nuclei`/`ffuf` tool runs (`DEFECT-TOOL-01`, P1), in-memory workflow execution without crash resumption (`DEFECT-REL-01`, P1), absence of multi-identity authenticated BOLA/IDOR testing (`DEFECT-AUTH-02`, P1), absence of a sliding-window 5xx circuit breaker (`DEFECT-SAFE-01`, P2), absence of keyset cursor pagination (`DEFECT-SCAL-01`, P2), and unimplemented Enterprise SSO (`ADR-010`).

---

## 1. The 12-Item Final Assessment

### 1.1 Overall Implementation Maturity — **Partially Verified**
From the final-state numbers, Pentesa has progressed from an early prototype with 3 P0 safety defects (`NI-03`, `SEC-RED-01`, `SEC-KEY-01`) to a **lab-only** security testing platform with **0 open P0 defects**, **4 open/mitigated P1 defects** (`DEFECT-TOOL-01`, `DEFECT-AUTH-02`, `DEFECT-REL-01`, `SEC-LEAK-02` mitigated via Option A private-remote retention), and **11 open P2 defects**. Across 65 tracked traceability rows (49 PRD FR + 14 NFR + 2 Arch Subsystems), **45 (69.23%) are `Verified`** (requirement behavior only, not detection effectiveness), **12 (18.46%) are `Partially Verified`**, **2 (3.08%) are `Failed`**, **0 are `Not Tested`**, and **6 (9.23%) are `Not Implemented`** (`docs/audit/02-requirement-traceability.md:163-185`). Containerized unit tests recorded **347 passed, 1 failed under load (`test_ni03_rate_accuracy_5_and_20_rps`, registered as `P3-TEST-02`); isolated rerun 5 passed** (`10e_container_unit_suite.txt:80`, `10e_container_ni03_rerun.txt:11`). All **21/21** audit evidence manifests (`435/435` files) pass SHA-256 verification. Active detection remains narrow (adapted recall **7.69%** on `pentesa-bench-seeded` `N=2`, **33.33%** on `juiceshop` `N=2`, **0.0%** on blind `pentesa-bench` `N=2` / `dvwa` `N=2` / `crapi` `N=2` / `webgoat` `N=1`; unadapted `score.py` **0 TP** across all 11 runs).

### 1.2 Functional Completeness — **Partially Verified**
- **51 Functional/Architectural Requirements (49 PRD FR + `NI-05`, `NI-09`):** **35 Verified (68.63%)**, **10 Partially Verified (19.61%)**, **2 Failed (3.92%)**, **0 Not Tested**, **4 Not Implemented (7.84%)**.
- Core project management, dual-layer scope enforcement, WSTG planning, empirical vulnerability validation, CVSS v4.0 findings management, deduplication, assignment, and corporate PDF reporting are **Verified**.
- Multi-identity authorization testing (`FR-AB-01..03`), business-logic anomaly testing (`FR-AB-04`), dynamic skill runtime (`NI-05`), and recurring scan scheduling (`NI-09`) remain **Failed** or **Not Implemented**.

### 1.3 Security Posture — **Partially Verified**
- **All P0 defects closed:** `SEC-RED-01` (redirect scope loop), `SEC-KEY-01` (fail-closed AES key), `SEC-LEAK-01` (secrets rotated & retired), and `NI-03` (Layer-2/3 `pentesa-egress-proxy` + `pentesa-edge` + `pentesa-internal` `internal: true`, `ADR-011`).
- **Frontend & Dependency Hardening:** Upgraded `apps/web` to `next@15.5.24` + `react@19.1.0` (`wave2c-complete`); `/api` routed through `pentesa-edge`; **0 prod-reachable HIGH/CRITICAL advisories** (`docs/audit/evidence/phase9/wave2c/wave2c_report.md`).
- **Auth & Audit Hardening:** `DEFECT-AUD-02` (`ON DELETE RESTRICT` + `hash_version=2`), `SEC-PWD-02` (`change-password` invalidating old JWTs), `DEFECT-API-02` (project-member read 200), `DEFECT-REP-03` (PDF markup injection & 100k-char ReDoS sweep 19/19 <2s).
- **Remaining Security Gaps:** `SEC-LEAK-02` historical commit `55c0a09` purge decision pending (`final-purge-plan.md`), `ADR-010` Enterprise SSO not yet implemented, and `?token=` query-parameter report download (`DEFECT-REP-01` P3, Gate 7 J6).

### 1.4 Pentest Effectiveness — **Partially Verified**
Measured fresh on the final stack through `pentesa-egress-proxy` (`docs/audit/evidence/phase10/e2e/p10_e2e_summary.json`, `p10_scored_adapted_matrix.json`, `docs/audit/evidence/gate9/a4_benchmark_honesty.md`; 11/11 completed runs before clean hard budget abort at 82,862 tokens / \$0.6556 prior to `webgoat` Run 2):

| Target Configuration | `N` (Runs) | Unadapted `score.py` TP / FP / FN | Phase 3 (Adapted) TP / FP / FN | Final (Phase 10 Adapted) TP / FP / FN | Final Strict Adapted Prec / Recall | Final Adjudicated Prec | `FPR_secure` | Mean Tokens / Run |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **`pentesa-bench-seeded`** | **2** *(2/3)* | 0 / 4 / 45 | 1 / 1 / 25 | **2 / 2\* / 24** | 50.0% / 7.69% (60.0% on 5 core) | **100.0% (4/4)**\* | **0.0%** | 12,286 |
| **`pentesa-bench` (blind)** | **2** *(2/3)* | 0 / 0 / 45 | 0 / 0 / 26 | **0 / 0 / 26** | 0.0% / 0.0% | N/A | **0.0%** | 5,956 |
| **`juiceshop`** | **2** *(2/3)* | 0 / 1 / 45 | 1 / 1 / 2 | **1 / 0 / 2** | **100.0%** / 33.33% | **100.0% (1/1)** | N/A (0 controls) | 6,933 |
| **`dvwa`** | **2** *(2/3)* | 0 / 0 / 45 | 0 / 1 / 6 | **0 / 0 / 6** | 0.0% / 0.0% | N/A | **0.0%** | 5,718 |
| **`crapi`** | **2** *(2/3)* | 0 / 2 / 45 | 0 / 2 / 8 | **0 / 2 / 8** | 0.0% / 0.0% | 0.0% (2 unlisted info/misconfig) | N/A (0 controls) | 7,626 |
| **`webgoat`** | **1** *(1/3; budget abort)* | 0 / 0 / 45 | 0 / 0 / 2 | **0 / 0 / 2** | 0.0% / 0.0% | N/A | N/A (0 controls) | 5,805 |

*\*On `pentesa-bench-seeded`, every run deterministically confirmed 4 real exploitable vulnerabilities: `GT-SQLI-01-V` (`/sqli/search`), `GT-XSS-01-V` (`/xss/reflect`), plus Reflected XSS on `/ssti/render` (`GT-SSTI-01-V`) and `/ssti/secure` (genuine Reflected XSS documented in Gate 7 J3 addendum). Zero secure controls produced false positives (`FPR_secure = 0.0%`).*  
*Unadapted `benchmark/score.py` yields `0 TP` across all 11 runs because `check_runner` findings persist `endpoint_id=None` (so root `endpoint` serializes as `null`) and lack `target`/`category` fields (`docs/audit/evidence/gate9/a4_benchmark_honesty.md`).*  
*Third-party targets were explicitly allowlisted per job in `pentesa-egress-proxy`: `bench-pentesa-app:8080`, `bench-juiceshop:3000`, `bench-dvwa:80`, `bench-crapi-web:80`, `bench-webgoat:8080`. Canary hits: **0**.*

### 1.5 Detection Accuracy — **Partially Verified**
- **Precision improved substantially:** `juiceshop` strict-adapted precision rose from **50.0% -> 100.0%** (0 FP); `dvwa` eliminated its Phase 3 FP (`1 -> 0`); `pentesa-bench-seeded` reached **100.0% adjudicated precision (4/4)** with **0.0% secure-control FP rate** across all runs.
- **Deterministic probing fixed (`DEFECT-VULN-01`):** Run-to-run nondeterminism from unordered DB queries + silent `[:12]` truncation is eliminated; Run 1 and Run 2 produced identical finding sets on every repeated target.
- **Recall remains low** (7.69% on 26 `pentesa-bench` GT cases; 60.0% = 3/5 on core bench cases; 33.33% on Juice Shop; 0% on DVWA/crAPI/WebGoat) due to `P2-COV-01` (missing CMDi/SSRF probes), `DEFECT-AUTH-02` (unauthenticated AGT-07), `P2-RECON-01` (blind crawler 404 fallback), and `DEFECT-BUSL-01`.

### 1.6 Reproduction Reliability — **Verified**
- `DEFECT-AGENT-01` empirical reproduction gate (`f4bb76c`) + Gate 6 H2 signature generalization + `DEFECT-REPRO-01` redirect-chain preservation (`9f7da22`) eliminated synthetic 404 promotions (`tests/unit/test_validation_agent_empirical_gate.py`, `test_h2_signature_generalization.py`, `test_evidence_repro_replay.py`).

### 1.7 WSTG Coverage — **Partially Verified**
- WSTG v4.2 catalog (106 tests across 12 categories) and mathematical coverage engine are **Verified** (`FR-WP-01..05`).
- Actual executed active-probe catalog coverage in Phase 10A.1 remained bounded by Tier-1 probe classes (24.53% target catalog coverage on `pentesa-bench`, 2.83% `juiceshop`, 5.66% `dvwa`, 7.55% `crapi`, 1.89% `webgoat`).

### 1.8 Agent Reliability — **Partially Verified**
- **Final 10A.1 Batch Reliability:** **11/11 (100.0%)** completed with **0 crashes / 0 `INFRA_FAILURE`** through `pentesa-egress-proxy` (`p10_e2e_summary.json`).
- **Targeted P5 Plumbing Suite:** **31/31 passed** (`10a2_p5_p7_p8_targeted.json`).
- Remains **Partially Verified** because workflows run in-process without crash resumption (`DEFECT-REL-01`) and without a 5xx sliding-window circuit breaker (`DEFECT-SAFE-01`).

### 1.9 Evidence Quality — **Verified**
- `FindingResponse` populates root `endpoint`, `method`, `affected_parameter`, and FIRST CVSS v4.0 (`cvss_score`, `cvss_vector`, `ESTIMATED`/`REVIEWED`).
- SHA-256 request/response integrity, custom canary secret redaction across API & PDF (`DEFECT-REDACT-01`), ingestion-time concurrency-safe deduplication (`20/20` concurrent POSTs -> 1 finding, 0 5xx), finding assignment (`DEFECT-LIFE-01`), and neutral zero-finding ReportLab PDF reports (`reportlab==5.1.3`, HTML retired 422) are all **Verified** (`10a2_harness_reruns.json`, `10a2_p5_p7_p8_targeted.json`: 34/34 passed).

### 1.10 Critical Security & Functional Gaps — **0 Open P0; 4 Open/Mitigated P1 Items**
- **Open P0 Gaps:** **0** (`NI-03`, `SEC-RED-01`, `SEC-KEY-01`, `SEC-LEAK-01` all closed).
- **Open P1 Tooling Regression:** **`DEFECT-TOOL-01`** — Default `nuclei` (4,410 templates @ 20 rps -> >220s, 891 MiB RAM / 110 PIDs) and `ffuf` (4,751 lines @ 20 rps -> 238s) baselines deterministically timeout at 90s (`exit_code=124`), and `asyncio.wait_for(proc.communicate())` (`services/execution_engine/tools/base.py:233-236`) discards all buffered partial stdout on timeout, yielding **0 findings across all 5 targets** (`docs/audit/evidence/gate9/a2_baseline_diagnosis.md`). Fix scheduled in Backlog Wave A.
- **Open P1 Functional/Auth Gap:** `DEFECT-AUTH-02` (multi-identity credential vault wiring in `AGT-07`).
- **Open P1 Reliability Gap:** `DEFECT-REL-01` (in-memory workflow execution without PostgreSQL checkpoint resumption, `ADR-001` Option B).
- **Mitigated P1 (Option A Approved):** `SEC-LEAK-02` (commit `55c0a09` retained in git history under Option A; `benchmark-admin` deactivated; user makes remote private).

### 1.11 Technical Debt — **Documented (`docs/audit/09-technical-debt.md`)**
- Full technical debt register and Implemented vs. Planned matrix documented in `docs/audit/09-technical-debt.md`.
- **Phase 10 Operational Finding:** Under `docker-compose.yml` `pids_limit: 200` on `pentesa-api`, running Go `nuclei` concurrently with another heavy Python workflow hit `runtime: failed to create new OS thread (have 192 already; errno=11)`. Recommend setting `GOMAXPROCS=2` in `NucleiRunner.build_sanitized_env()` or decoupling tool execution to `pentesa-worker` in Wave 3 (`ADR-001`).

### 1.12 Prioritized Remediation Roadmap (Post-Audit)
1. **Wave 3 — Reliability, Scale & Authenticated Detection:** `DEFECT-REL-01` (Redis/Celery worker decoupling + PostgreSQL checkpoints per `ADR-001`), `DEFECT-AUTH-02` (multi-identity credential vault binding in `AGT-07`), `DEFECT-SAFE-01` (15%/30s circuit breaker per `ADR-003`), `DEFECT-SCAL-01` (keyset cursor pagination per `ADR-004`), `P2-COV-01` (CMDi & SSRF probes), `P2-RECON-01` (headless 404 ffuf fallback).
2. **Enterprise Hardening (SSO):** `ADR-010` OIDC + SAML 2.0 with IdP group-to-role mapping and sealed break-glass account.
3. **Security Reviewer Mapping Approval:** Review and load Gate 7 J7 draft entries (`docs/audit/evidence/phase9/gate7/j7_mapping_proposals.md`) into `cwe_wstg_references.json` and `cvss_vectors.json`.
4. **Wave 4 — Tooling & Advanced Capabilities:** Tier-2 tools (`katana`, `httpx`, `subfinder` per `ADR-002`, now unblocked by `NI-03`), `DEFECT-BUSL-01`, `DEFECT-CHAIN-01`, `DISCO-SPA-01`, `NI-05`, `NI-09`, `DEFECT-REP-01` P3 (header-based report download), and test harness debt (`P2-TEST-01`, `P3-TEST-01`).

---

## 2. Test Results vs. Assumptions

| Category | Verified by Direct Final-State Execution | Assumptions / Unexecuted Scope |
|---|---|---|
| **Multi-Agent Benchmark (10A.1)** | 11/11 live runs across all 6 target configs through `pentesa-egress-proxy` (2x `pentesa-bench-seeded`, 2x `pentesa-bench`, 2x `juiceshop`, 2x `dvwa`, 2x `crapi`, 1x `webgoat`), scored by frozen `score.py` & `score_per_target.py`. | Runs 12–18 were not executed due to the Phase 10 hard abort ceiling (82,862 / 90,000 tokens); Run 3 determinism is inferred from identical Run 1 & Run 2 results + Gate 7/Wave 2b 3x seeded runs. |
| **Egress & Edge Controls** | Live fail-closed proxy-down test, concurrent job isolation, exact AI-gateway IP pinning, `pentesa-edge` 200-req latency (P95 15.71 ms), all 7 container resource limits (`all_bounded=true`). | Tested on single-host Docker Compose; multi-node Kubernetes network policies are outside current deployment scope. |
| **Security & Findings Harnesses (10A.2 — Targeted Subsets Only)** | **Targeted subsets only** (`docs/audit/evidence/gate9/a3_phase10_relabel_and_suite.md`): P6/P6b **7/30** P6 wire checks (6/7 passed) + 37 unit tests; P7 **7/12** cases via 11 live checks (8/11 passed) + 34 unit tests; P8 **5/15** cases via 3 live checks + 14 unit tests; P5 31 targeted unit tests. Containerized unit suite (10E): **347 passed, 1 failed under load (`test_ni03_rate_accuracy_5_and_20_rps`, `P3-TEST-02`); isolated rerun 5 passed**. | Full P6/P6b (70-case `P6B-TC-INJECT-01`, 76x5 RBAC), full P7 (24x live replay, LLM groundedness), and full P8 (cold startup, 10k-endpoint scale, 5-workflow concurrency) were **not** re-run in Phase 10; `P6-TC-AUTH-04` is superseded by `ADR-010`. |
| **Offline Dependency Advisories** | `npm audit` executed live for `apps/web` (`wave2c_report.md`: 0 prod-reachable HIGH/CRITICAL). | Python `reportlab==5.1.3` and container OS package advisories were **not verified online (offline)**. |

---

## 3. Open Defect Summary (Final State)

| Priority | Open Defect IDs | Count | Summary |
|:---:|---|:---:|---|
| **P0** | *(None)* | **0** | All P0 defects closed (`NI-03`, `SEC-RED-01`, `SEC-KEY-01`, `SEC-LEAK-01`). |
| **P1** | `DEFECT-TOOL-01`, `DEFECT-AUTH-02`, `DEFECT-REL-01`, `SEC-LEAK-02` *(mitigated; Option A approved)* | **4** | Default tool 0-finding regression (Wave A), multi-identity AGT-07, durable worker checkpointing, historical commit Option A. |
| **P2** | `DEFECT-BUSL-01`, `DEFECT-CHAIN-01`, `DEFECT-SAFE-01`, `DEFECT-SCAL-01`, `DISCO-SPA-01`, `P2-COV-01`, `P2-RECON-01`, `P2-TEST-01`, `NI-04`, `NI-05`, `NI-06` | **11** | Detection/coverage, circuit breaker, keyset pagination, Tier-2 tools, harness debt. |
| **P3** | `P3-API-01`, `DEFECT-DEP-02`, `P3-TEST-01`, `P3-TEST-02`, `DEFECT-REP-01` *(J6 `?token=`)*, `NI-09` *(Note: `COMP-STALE-01` & `P3-INFRA-02` closed by Gate 9 A6 purge)* | **6** | Flaky NI-03 rate test (`P3-TEST-02`), build-time `postcss`, header-based report download, scheduling. |
| **Superseded** | `DEFECT-AUTH-03`, `DEFECT-AUTH-04` | **2** | Superseded by Enterprise SSO (`ADR-010`). |
