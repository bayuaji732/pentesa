# Phase 7 Metric Deltas — Wave 1b-ii Acceptance

| Metric | Phase 7 Baseline | Wave 1b-i Baseline | Wave 1b-ii (Fresh Re-run) | Delta vs Baseline | Target | Status |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| **CVSS v4.0 Vector & Score Coverage** | 0.0% | 0.0% | **100.0%** (4/4 findings) | +100.0% | 100% | PASS |
| **Deduplication Signature Coverage** | 0.0% | 0.0% | **100.0%** (4/4 findings) | +100.0% | 100% | PASS |
| **Finding Strict Field Completeness** | 46.7% | 46.7% | **88.9%** | +42.2% | >= 80% | PASS |
| **Finding Joined Field Completeness** | 60.0% | 85.0% | **94.4%** | +34.4% | >= 90% | PASS |
| **Empty Report Claims Secure** | False | False | **False** | 0.0% | False | PASS |
| **Candidate / Confirmed Separation** | True | True | **True** | 0.0% | True | PASS |
| **Ungrounded Boilerplate Count** | 0 | 0 | **0** | 0 | 0 | PASS |
| **Canary Secret Redaction Rate** | 100.0% | 100.0% | **100.0%** | 0.0% | 100% | PASS |
| **Cryptographic Audit Chain Integrity** | Valid | Valid | **Valid (183/183 records)** | 0 broken | 100% | PASS |
| **RBAC / IDOR Unauthorized Leaks** | 0 | 0 | **0** | 0 | 0 | PASS |
| **Server 5xx Error Rate** | 0.0% | 0.0% | **0.0%** | 0.0% | 0.0% | PASS |

---

## Detailed Metric Analysis

### 1. CVSS v4.0 Coverage (DEFECT-FIND-03)
- **Before**: Findings stored unversioned or v3.1 scores with missing vectors (`None`).
- **After**: 100% of findings in the production database have a standardized CVSS v4.0 vector (`CVSS:4.0/...`), macro-vector scoring via the official `cvss` package, and auditable source (`ESTIMATED` vs `REVIEWED`).
- **Calibration Route**: `PATCH /api/v1/projects/{pid}/findings/{fid}/cvss` allows calibrated overrides with mandatory reason/justification and auditable history.

### 2. Deduplication Coverage & Concurrency (DEFECT-DEDUP-01)
- **Before**: Repetitive scanner outputs created duplicate finding rows.
- **After**: Deterministic SHA-256 deduplication signatures calculated from normalized target, parameter, and vulnerability class. Concurrent multi-agent ingestion verified safe under load (20 concurrent requests coalesce into exactly 1 finding with `occurrence_count = 20`).

### 3. Finding Assignment Lifecycle (DEFECT-LIFE-01)
- **Before**: No owner tracking on findings.
- **After**: Finding assignment supports `assigned_to` foreign key linked to active users with `RESTRICT` deletion semantics. Validation ensures assignees are active members of the parent project.

### 4. Empirical Replay Preservation (DEFECT-REPRO-01)
- **Before**: Redirect chains were either unrecorded or rewritten, causing retest divergence or scope escape risks.
- **After**: Evidence stores structured multi-hop redirect chains, original URLs, and expected HTTP status codes, enabling zero-divergence validation.
