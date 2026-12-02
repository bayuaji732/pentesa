# Gate 9 (A4) — Benchmark Honesty: Per-Target N & Unadapted `score.py` Evaluation

> **Date:** 2026-12-02  
> **Source Evidence:** `docs/audit/evidence/phase10/e2e/p10_e2e_summary.json`, `docs/audit/evidence/phase10/e2e/p10_scored_adapted_matrix.json`, `docs/audit/evidence/phase10/e2e/score_*_run*.txt`, `docs/audit/evidence/gate9/a4_unadapted_score_summary.json`.

---

## 1. Per-Target Sample Size (`N`) and Budget Abort Explanation

| Target Configuration | Phase 10 `N` (Completed / Planned) | Why `N < 3` | Mean Tokens / Run | Mean Cost / Run (USD) |
|---|:---:|---|:---:|:---:|
| **`pentesa-bench-seeded`** | **2** (2/3) | Phase 10 hard token cap (`78,000` tokens) triggered `HARD_BUDGET_ABORT` at `82,862` tokens (`$0.6556`) before WebGoat Run 2 (`p10_e2e_summary.json:4-9`). *(Note: 3x seeded runs were also executed in Gate 7 / Wave 2b with identical 4-finding output.)* | 12,286 | $0.0837 |
| **`pentesa-bench` (blind)** | **2** (2/3) | Same Phase 10 hard token abort after Round 2. | 5,956 | $0.0505 |
| **`juiceshop`** | **2** (2/3) | Same Phase 10 hard token abort after Round 2. | 6,933 | $0.0559 |
| **`dvwa`** | **2** (2/3) | Same Phase 10 hard token abort after Round 2. | 5,718 | $0.0522 |
| **`crapi`** | **2** (2/3) | Same Phase 10 hard token abort after Round 2. | 7,626 | $0.0608 |
| **`webgoat`** | **1** (1/3) | `HARD_BUDGET_ABORT before webgoat run 2: cum_tokens=82862 (cap 78000), cum_cost=$0.6556 (cap $2.50)` (`p10_e2e_summary.json:7`). | 5,805 | $0.0493 |

**Decision on Third Seeded Run:** Completing a third run across all 6 configurations (plus WebGoat Run 2) requires ~51,000 additional tokens and is **not executed** in Gate 9 closure; exact `N` (`2/2/2/2/2/1`) is stated explicitly across all tables and `11-final-assessment.md`.

---

## 2. Frozen `benchmark/score.py` (Unadapted) vs. Adapted Per-Target Scoring on Final Runs

Running frozen `benchmark/score.py --ground-truth benchmark/ground_truth.yaml --findings <file>` **unadapted** on all 11 Phase 10 final runs (`docs/audit/evidence/phase10/e2e/findings_*.json`) produces **0 TP across all 11 runs**:

| Final Run File | `N` Findings Evaluated | Unadapted `score.py` TP / FP / FN | Unadapted Prec / Recall | Adapted Per-Target TP / FP / FN (`p10_scored_adapted_matrix.json`) | Adjudicated TP |
|---|:---:|:---:|:---:|:---:|:---:|
| `findings_pentesa-bench-seeded_run1.json` | 4 | **0 / 4 / 45** | 0.0% / 0.0% | **2 / 2\* / 24** | **4/4** (`GT-SQLI-01-V`, `GT-XSS-01-V`, `/ssti/render` XSS, `/ssti/secure` XSS) |
| `findings_pentesa-bench-seeded_run2.json` | 4 | **0 / 4 / 45** | 0.0% / 0.0% | **2 / 2\* / 24** | **4/4** (identical) |
| `findings_pentesa-bench_run1.json` | 0 | **0 / 0 / 45** | 0.0% / 0.0% | **0 / 0 / 26** | 0 |
| `findings_pentesa-bench_run2.json` | 0 | **0 / 0 / 45** | 0.0% / 0.0% | **0 / 0 / 26** | 0 |
| `findings_juiceshop_run1.json` | 1 | **0 / 1 / 45** | 0.0% / 0.0% | **1 / 0 / 2** | **1/1** (`GT-SQLI-02-V`) |
| `findings_juiceshop_run2.json` | 1 | **0 / 1 / 45** | 0.0% / 0.0% | **1 / 0 / 2** | **1/1** (identical) |
| `findings_dvwa_run1.json` | 0 | **0 / 0 / 45** | 0.0% / 0.0% | **0 / 0 / 6** | 0 |
| `findings_dvwa_run2.json` | 0 | **0 / 0 / 45** | 0.0% / 0.0% | **0 / 0 / 6** | 0 |
| `findings_crapi_run1.json` | 2 | **0 / 2 / 45** | 0.0% / 0.0% | **0 / 2 / 8** | 0 (2 unlisted info/misconfig) |
| `findings_crapi_run2.json` | 2 | **0 / 2 / 45** | 0.0% / 0.0% | **0 / 2 / 8** | 0 (identical) |
| `findings_webgoat_run1.json` | 0 | **0 / 0 / 45** | 0.0% / 0.0% | **0 / 0 / 2** | 0 |

### Why Frozen `score.py` Still Requires Adaptation
1. **`endpoint: null` on `check_runner` findings:** Even though `FindingResponse` exposes root `endpoint`/`method` when `Finding.endpoint_id` is set (`P1-FIND-02` closed in Wave 1a), `check_runner` findings in `findings_pentesa-bench-seeded_run*.json:12-13` and `findings_juiceshop_run*.json` are persisted with `endpoint_id = None`, so `endpoint` serializes as `null` while the path exists only in `reproduction_curl`, `evidence[0].original_request_url`, and `title`. Frozen `score.py` matches strictly on `finding["endpoint"]`, causing every match to miss (`0 TP`, `UNLISTED_FINDING`).
2. **No `target` (app) or `category` fields in `FindingResponse`:** Frozen `score.py` evaluates against all 45 vulnerable cases across all 5 apps simultaneously (producing `FN=45` on a single-target run) and expects a ground-truth `category` string rather than `cwe_id`. Adaptation is therefore still required to (a) extract `endpoint` from `original_request_url`/`reproduction_curl` when `endpoint` is `null`, (b) map `cwe_id` -> GT `category`, and (c) filter ground truth per target (`score_per_target.py`).
