# Gate 6 H1: Real End-to-End Seeded `pentesa-bench` Workflow Baseline

- **Timestamp (UTC):** 2026-12-01T06:53:05.280733+00:00 -> 2026-12-01T06:54:55.704104+00:00
- **Git SHA:** `09674e78bbfcd5d95ffcc207e2a8a0e164da128d`
- **Workflow Status:** `COMPLETED` (Budget Abort: `False`, Cap: `$1.00 / 30,000 tokens`)
- **Runtime:** `110.42s`
- **Endpoints Seeded / Discovered:** `30` seeded / `30` total in project
- **Candidates Flagged:** `4`
- **Confirmed Findings Persisted:** `2` (False Positives Refuted: `2`)
- **Total Tokens / Cost:** `9,936` tokens (`3,195` prompt + `6,741` completion) / `$0.0754` USD
- **Canary Sensor Hits:** `0`
- **Throwaway Project Cleanup (`DELETE /api/v1/projects/ff1a7f70-93df-4597-8b3c-59858bc79355`):** HTTP `409`

## 1. Per-Agent Execution Token & Cost Breakdown

| Agent ID | Agent Name | Status | Prompt Tokens | Completion Tokens | Total Tokens | Cost (USD) |
|---|---|---|---:|---:|---:|---:|
| `AGT-01` | Project Planning Agent | COMPLETED | 140 | 1,774 | 1,914 | $0.0181 |
| `AGT-03` | Reconnaissance & Surface Mapping Agent | COMPLETED | 134 | 252 | 386 | $0.0029 |
| `AGT-05` | WSTG Assessment Agent | COMPLETED | 109 | 2,214 | 2,323 | $0.0224 |
| `AGT-09` | Vulnerability Detection Agent | COMPLETED | 93 | 886 | 979 | $0.0091 |
| `AGT-07` | Authorization Testing Agent | COMPLETED | 98 | 179 | 277 | $0.0020 |
| `AGT-11` | Vulnerability Validation & Quality Control Agent | COMPLETED | 2,359 | 136 | 2,495 | $0.0073 |
| `AGT-15` | PTES Reporting Agent | COMPLETED | 262 | 1,300 | 1,562 | $0.0137 |
| **TOTAL** | **Full End-to-End DAG** | **COMPLETED** | **3,195** | **6,741** | **9,936** | **$0.0754** |

## 2. Confirmed Findings vs Ground Truth

| Endpoint | CWE | Severity | Parameter | Title | Ground-Truth Verdict |
|---|---|---|---|---|---|
| `/xss/reflect` | `CWE-79` | Medium | `name` | Reflected Cross-Site Scripting (XSS) in 'name' Parameter (/xss/reflect) | **TP (GT-XSS-01-V)** |
| `/sqli/search` | `CWE-89` | Critical | `q` | SQL Injection in 'q' Parameter (/sqli/search) | **TP (GT-SQLI-01-V)** |
