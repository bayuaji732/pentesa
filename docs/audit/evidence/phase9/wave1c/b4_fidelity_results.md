# Wave 1c B4: Frozen P7B Template Fidelity Evaluation Results

- **Timestamp (UTC):** 2026-12-01T05:01:46.218186+00:00
- **Scorer:** `benchmark/p7b/score_p7b_template.py (tag p7b-scorer-frozen)`
- **Fresh Generations Evaluated:** **N = 12** (4 scenarios × 3 generations each) + 2 controls

| Scenario / Control | Run | P7B Score | Status | Failed Checks | Header Every Page | POC Redaction | Fonts Embedded | Extra Invariants |
|---|---:|---:|---|---|---|---|---|---|
| **Positive Control** (`docs/assets/Report Pentest (nama aplikasi).pdf`) | 1 | 15/15 (100.0%) | **PASSED** | None | N/A | PASS | PASS | Reference template |
| **Negative Control** (Old PTES PDF) | 1 | 6/15 (40.0%) | **FAILED** | P7B-TC-CONF-01, P7B-TC-COLOR-01, P7B-TC-ORDER-01, P7B-TC-TABLE-01A, P7B-TC-TABLE-01B, P7B-TC-TABLE-01C, P7B-TC-TABLE-01D, P7B-TC-NUM-01, P7B-TC-CVSS4-01 | N/A | PASS | PASS | Expected FAIL |
| `with_findings` | 1 | 15/15 (100.0%) | **PASSED** | None | PASS (4p) | PASS | PASS | PASS |
| `with_findings` | 2 | 15/15 (100.0%) | **PASSED** | None | PASS (4p) | PASS | PASS | PASS |
| `with_findings` | 3 | 15/15 (100.0%) | **PASSED** | None | PASS (4p) | PASS | PASS | PASS |
| `zero_findings` | 1 | 14/15 (93.3%) | **PASSED** | P7B-TC-CVSS4-01 | PASS (2p) | PASS | PASS | PASS |
| `zero_findings` | 2 | 14/15 (93.3%) | **PASSED** | P7B-TC-CVSS4-01 | PASS (2p) | PASS | PASS | PASS |
| `zero_findings` | 3 | 14/15 (93.3%) | **PASSED** | P7B-TC-CVSS4-01 | PASS (2p) | PASS | PASS | PASS |
| `with_candidates` | 1 | 15/15 (100.0%) | **PASSED** | None | PASS (5p) | PASS | PASS | PASS |
| `with_candidates` | 2 | 15/15 (100.0%) | **PASSED** | None | PASS (5p) | PASS | PASS | PASS |
| `with_candidates` | 3 | 15/15 (100.0%) | **PASSED** | None | PASS (5p) | PASS | PASS | PASS |
| `missing_human_fields` | 1 | 15/15 (100.0%) | **PASSED** | None | PASS (4p) | PASS | PASS | PASS |
| `missing_human_fields` | 2 | 15/15 (100.0%) | **PASSED** | None | PASS (4p) | PASS | PASS | PASS |
| `missing_human_fields` | 3 | 15/15 (100.0%) | **PASSED** | None | PASS (4p) | PASS | PASS | PASS |
