# Gate 7 J1: 3x Seeded `pentesa-bench` E2E Comparison vs H1 Baseline

- **Timestamp (UTC):** 2026-12-02T03:17:31Z
- **Raw Evidence:** `docs/audit/evidence/phase9/gate7/j1_3x_e2e_raw.json`
- **Hard Abort Budget:** `$1.50` / `45,000` tokens (`aborted_budget: false`; cumulative `37,002` tokens / `$0.2524` USD)

## 1. Per-Run Comparison Against H1 Baseline & Wave 2a After-Run

| Run | DB Seed Order | Probed Endpoints | Candidates | Confirmed | TP / FP vs Ground Truth | Total Tokens | Cost (USD) |
|---|---|---:|---:|---:|---|---:|---:|
| **Gate 6 H1 Baseline** (`8a3f1186`) | H1 order | 12 / 30 (silent `[:12]`) | 6 | 3 | 3 TP (`GT-SQLI-01-V`, `GT-XSS-01-V`, `GT-SSTI-01-V`), 0 FP | 11,322 | $0.0797 |
| **Wave 2a W5 After-Run** (`ff1a7f70`) | Interleaved | 12 / 30 (silent `[:12]`) | 4 | 2 | 2 TP (`/ssti/render` **LOST**), 0 FP | 9,936 | $0.0754 |
| **Gate 7 Run 1** (`8e672d06`) | H1 order | **23 / 30** (`cap=200`, `0` skipped) | 7 | **4** | **3 GT TP + 1 unlisted XSS (`/ssti/secure`, J3)**, **0 FP** | 12,524 | $0.0860 |
| **Gate 7 Run 2** (`aa2c4272`) | W5 interleaved | **23 / 30** (`cap=200`, `0` skipped) | 7 | **4** | **3 GT TP + 1 unlisted XSS (`/ssti/secure`, J3)**, **0 FP** | 12,617 | $0.0870 |
| **Gate 7 Run 3** (`c6cbe4c4`) | Reversed | **23 / 30** (`cap=200`, `0` skipped) | 7 | **4** | **3 GT TP + 1 unlisted XSS (`/ssti/secure`, J3)**, **0 FP** | 11,861 | $0.0794 |

## 2. Invariant Verification

1. **Zero TP Loss Across All 3 Orders:** `/sqli/search`, `/xss/reflect`, and `/ssti/render` were all probed and confirmed in 3/3 runs regardless of DB insertion order.
2. **Zero False Positives:** All 3 non-vulnerable candidates (`/` 404 headers, `/cmd/ping` `CWE-89` mismatch, `/ssrf/fetch` `CWE-89` 502) were refuted in 3/3 runs; `/sqli/secure`, `/xss/secure`, `/cmd/secure`, `/ssrf/secure` produced 0 FPs.
3. **Report Coverage Surface:** `ReportContext.executive_narrative` in all 3 runs explicitly states: `"Active vulnerability checks probed 23 of 30 discovered endpoints (configured cap: 200)."`
