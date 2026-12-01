# G5: Baselines Reconciliation (Phase 7 vs Wave 1a vs Wave 1b-i vs Wave 1b-ii)

## 1. Authoritative Reconciliation Table (Every Metric with `n` and `path:line`)

| Phase / Snapshot | Evidence File (`path:line`) | Sample Size (`n`) | Strict Completeness | Joined Completeness | CVSS Coverage | Reconciliation Note |
|---|---|---:|---:|---:|---:|---|
| **Phase 7 Original Baseline** (`demo-known-good` pre-Wave 0) | `docs/audit/08-findings-quality-assessment.md:42-44,52` | **n = 39** (28 prod projects) | **46.7%** (7/15) | **60.0%** (9–10/15) | **0/39 (0.0%)** | Pre-`P1-FIND-02` and pre-`DEFECT-FIND-03`. `endpoint`, `method`, `target`, `parameter`, `cvss_score`, `cvss_vector` all absent. |
| **Wave 1a Post-`P1-FIND-02` Re-run** (commit `9fead5b9`) | `docs/audit/evidence/phase7/p7_test_results.json:20-32,82` | **n = 2** (`Phase3-Bench-pentesa-bench-seeded-Run1`) | **60.0%** (9/15) | **73.3%** (11/15) | **0/2 (0.0%)** | Post-ENV RULES v2 cleanup removed 37 legacy demo rows; `P1-FIND-02` added root `endpoint` & `method` (+2/15 = +13.3pp on both strict & joined). *(Note: prose string on line 20 erroneously kept `(7/15)` while `strict_mean_completeness_pct=60.0`, `endpoint_present_count=2`, `method_present_count=2`.)* |
| **Claimed "Wave 1b-i Baseline"** (`b5_p7_metric_deltas.md`) | `docs/audit/evidence/phase9/wave1b2/b5_p7_metric_deltas.md:7-8` | **NOT FOUND** (no raw `score_p7.py` file) | **46.7%** (copied from Phase 7 n=39) | **85.0%** (**NOT FOUND** — ungrounded) | **0.0%** | **ERRONEOUS MIX:** `b5_p7_metric_deltas.md:7-8` copied Phase 7's `46.7%` (n=39) alongside an unverified `85.0%` joined figure that has no backing evidence file. Superseded by this reconciliation. |
| **Current `pentesa-prod` DB (Post-Wave 1b-ii)** | `docs/audit/evidence/phase9/gate5/g6_cvss_audit.txt:17-24` | **n = 4** (2 findings × 2 bench projects) | **Recomputed on n=4** (see below) | **Recomputed on n=4** (see below) | **4/4 (100.0%)** | Prod currently holds 4 confirmed findings (`CWE-89` on `/sqli/search` and `CWE-79` on `/ssti/render` across `Phase3-Bench-pentesa-bench-seeded-Run1` and `Phase3-Bench-pentesa-bench-Run1`). All 4 have CVSS v4.0 vectors, scores, and `dedup_signature`. |

## 2. Why `n = 4` in Production Today & Small-Sample Disclosure

- In Phase 7 (`n = 39`), `pentesa-prod` contained 37 legacy demo/benchmark findings across 28 projects. Under ENV RULES v2, legacy demo data was purged, leaving `Phase3-Bench-pentesa-bench-seeded-Run1` (`n = 2`) and later `Phase3-Bench-pentesa-bench-Run1` (`n = 2`), totaling **`n = 4`** findings in `pentesa-prod`.
- `n = 4` (2 distinct `(endpoint, parameter, CWE)` tuples repeated across 2 projects) is too small to make broad statistical claims about recall or false-positive rate; therefore, **every metric reports its exact `n`** and Gate 5 G1/G2 executes one fresh seeded `pentesa-bench` acceptance run (8 candidates covering 6 distinct endpoints) with raw DB + gateway evidence saved.
