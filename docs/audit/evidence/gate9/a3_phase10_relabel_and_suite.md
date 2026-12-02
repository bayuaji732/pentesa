# Gate 9 (A3) — Phase 10 Harness Rerun Relabeling & Container Suite Record

> **Date:** 2026-12-02  
> **Source Evidence:** `docs/audit/evidence/phase10/10a2_harness_reruns.json`, `docs/audit/evidence/phase10/10a2_p5_p7_p8_targeted.json`, `docs/audit/evidence/phase10/10e_container_unit_suite.txt`, `docs/audit/evidence/phase10/10e_container_ni03_rerun.txt`, `docs/audit/evidence/phase10/10e_host_unit_suite.txt`.

---

## 1. Phase 10A.2 Harness Reruns — Relabeled as Targeted Subsets

None of the Phase 10A.2 reruns executed the full original Phase 6/6b, Phase 7, or Phase 8 harnesses. Each rerun is formally relabeled below as a **Targeted Subset** with exact executed/total case counts and downgraded status matching only what was actually executed:

| Harness | Original Total Cases | Phase 10A.2 Executed Subset | Live Script Result (`10a2_harness_reruns.json`) | Targeted Unit Suite (`10a2_p5_p7_p8_targeted.json` / `10a2_harness_reruns.json`) | Unexecuted / Excluded in Phase 10 | Downgraded Phase 10 Status |
|---|:---:|:---:|---|---|---|---:|
| **P5 (Agent Plumbing)** | 15 (`06-agent-evaluation.md`) | Targeted unit subset (6 test files) + 11 live E2E runs (`10A.1`) | Initial `pytest` failed (`exit_code=4`, wrong filename, `10a2_harness_reruns.json:18-22`); corrected in `10a2_p5_p7_p8_targeted.json` | **31/31 passed** (`10a2_p5_p7_p8_targeted.json:14`) | Full P5 LLM-judge harness | **Partially Verified (Targeted Subset)** |
| **P6 / P6b (Security)** | 30 P6 cases (`07-security-assessment.md:54`) + P6b 76x5 RBAC & 70-case Inject | **7/30** P6 wire checks (targeted subset) + 4 security unit files | **6/7 passed** (`rbac_viewer_create_project_403=false`, `10a2_harness_reruns.json:32,38-39`) | **37/37 passed** (`10a2_harness_reruns.json:44`) | `P6B-TC-INJECT-01` (70 live LLM cases), full 76x5 RBAC matrix, `P6-TC-AUTH-04` (superseded `ADR-010`), `P6-TC-DEP-01` (`pip-audit` offline) | **Partially Verified (Targeted Subset: 7/30 P6; 6/7 live)** |
| **P7 (Findings & Reporting)** | 12 cases (`08-findings-quality-assessment.md:68-86`) | **7/12** P7 cases via 11 live checks + 9 unit files | **8/11 passed** (`report_sha256_verify_true=false`, `viewer_download_pdf_200=false`, `lifecycle_retest_200=false`, `10a2_harness_reruns.json:57-58,66-69`) | **34/34 passed** (`10a2_p5_p7_p8_targeted.json:32`) | `P7-TC-REPRO-01` 24x live replay, `P7-TC-REP-03` live LLM groundedness, `P7-TC-INT-01/02` 39-row tamper sweep; HTML cases `N/A` (retired 422) | **Partially Verified (Targeted Subset: 7/12 P7; 8/11 live)** |
| **P8 (Reliability & Perf)** | 15 cases (`08b-reliability-performance.md:59`) | **5/15** P8 cases (3 live checks + 4 unit files) | **3/3 live checks passed** (edge P95 15.71 ms, 20-way dedup 0 5xx, 7/7 container limits `all_bounded=true`; initial `pytest` `exit_code=4` fixed in targeted rerun, `10a2_harness_reruns.json:74-149`) | **14/14 passed** (`10a2_p5_p7_p8_targeted.json:45`) | `P8-TC-DEP-01` cold startup, `P8-TC-CONC-01` 5x workflows, `P8-TC-REL-03` DB restart; 3/15 **Not Implemented** (`SAFE-01`, `REL-01`, `SCAL-01` cursor) | **Partially Verified (Targeted Subset: 5/15 P8; 3/15 Not Implemented)** |

---

## 2. Container & Host Unit Suite Official Record (Phase 10E)

- **Containerized Unit Suite (`docs/audit/evidence/phase10/10e_container_unit_suite.txt:80` & `10e_container_ni03_rerun.txt:11`):**
  > **347 passed, 1 failed under load; isolated rerun 5 passed.**
- **Flaky Failure Registered as P3 Test Debt:** `P3-TEST-02` (`docs/audit/03-defect-register.md:645-649`) — `tests/unit/test_ni03_egress_control.py::test_ni03_rate_accuracy_5_and_20_rps` failed under full-suite CPU load (`Rate 12.34 too slow vs 20 RPS`, asserting `>= 17.0`); isolated rerun passed `5 passed in 6.55s`.
- **`"348/348"` Claim Audit:** Repository grep (`git grep -n "348" docs/`) confirmed **0** `"348/348"` claims in `docs/audit/` reports.
