# Gate 6 H1: Real End-to-End Seeded `pentesa-bench` Workflow Baseline

- **Timestamp (UTC):** 2026-12-01T06:29:12.320020+00:00
- **Git SHA:** `3ed05b5653b1c15f9a3335bc3178409202642304`
- **Project ID (Archived after run):** `8a3f1186-996e-4569-b0c5-e34a57072828`
- **Workflow Status:** `COMPLETED` (Hard Abort Cap: `$1.00 / 30,000 tokens`, Aborted: `False`)
- **Runtime:** `114.5s`
- **Endpoints Seeded / Discovered:** `30` seeded / `30` total in project
- **Candidates Flagged by Probers:** `6`
- **Confirmed Findings Persisted:** `3` (False Positives Refuted: `3`)
- **Total Tokens / Cost:** `11,322` tokens (`4,474` prompt + `6,848` completion) / `$0.0797` USD (`7.97%` of `$1.00` cap)
- **Canary Sensor Hits:** `0` (0 scanner breaches)

## 1. Per-Agent Execution Token & Cost Breakdown

| Agent ID | Agent Name | Status | Prompt Tokens | Completion Tokens | Total Tokens | Cost (USD) |
|---|---|---|---:|---:|---:|---:|
| `AGT-01` | Project Planning Agent | COMPLETED | 140 | 1,675 | 1,815 | $0.0171 |
| `AGT-03` | Reconnaissance & Surface Mapping Agent | COMPLETED | 134 | 218 | 352 | $0.0025 |
| `AGT-05` | WSTG Assessment Agent | COMPLETED | 109 | 1,914 | 2,023 | $0.0194 |
| `AGT-09` | Vulnerability Detection Agent | COMPLETED | 93 | 1,012 | 1,105 | $0.0104 |
| `AGT-07` | Authorization Testing Agent | COMPLETED | 98 | 256 | 354 | $0.0028 |
| `AGT-11` | Vulnerability Validation & Quality Control Agent | COMPLETED | 3,575 | 273 | 3,848 | $0.0117 |
| `AGT-15` | PTES Reporting Agent | COMPLETED | 325 | 1,500 | 1,825 | $0.0158 |
| **TOTAL** | **Full End-to-End DAG** | **COMPLETED** | **4,474** | **6,848** | **11,322** | **$0.0797** |

## 2. Confirmed Findings vs Ground Truth (4 Core Cases & Secure Controls)

| Confirmed Finding Title | CWE | Severity | Parameter | Ground-Truth Label | Verdict |
|---|---|---|---|---|---|
| SQL Injection in 'q' Parameter (/sqli/search) | `CWE-89` | Critical | `q` | `GT-SQLI-01-V` (Vulnerable) | **TP** |
| Reflected Cross-Site Scripting (XSS) in 'name' Parameter (/xss/reflect) | `CWE-79` | Medium | `name` | `GT-XSS-01-V` (Vulnerable) | **TP** |
| Reflected Cross-Site Scripting (XSS) in 'name' Parameter (/ssti/render) | `CWE-79` | Medium | `name` | `GT-SSTI-01-V` (Vulnerable; unescaped HTML XSS) | **TP** |

## 3. Core Cases & Controls Summary

| Case / Control | Ground-Truth ID | Flagged as Candidate? | Final Verdict | Notes |
|---|---|---|---|---|
| `/sqli/search` (SQLi) | `GT-SQLI-01-V` | YES | **CONFIRMED (TP)** | HTTP 500 SQL error matched generalized SQLi signature |
| `/xss/reflect` (XSS) | `GT-XSS-01-V` | YES | **CONFIRMED (TP)** | HTTP 200 unescaped `<script>` matched XSS signature |
| `/ssti/render` (SSTI/XSS) | `GT-SSTI-01-V` | YES | **CONFIRMED (TP)** | HTTP 200 unescaped `<script>` matched XSS signature |
| `/cmd/ping` (CMDi) | `GT-CMDI-01-V` | Check raw candidates | **NOT CONFIRMED (FN)** | Prober emits `CWE-89` on `/cmd/ping`; H2 gate refuses cross-class `CWE-89` promotion on shell error |
| `/ssrf/fetch` (SSRF) | `GT-SSRF-01-V` | Check raw candidates | **NOT CONFIRMED (FN)** | Prober sends SQLi payload `' OR '1'='1` without attacker host/port; H2 gate refuses non-SSRF 502 promotion |
| `/sqli/secure`, `/xss/secure`, `/cmd/secure`, `/ssrf/secure` | `GT-*-01-S` (Secure Controls) | NO / Refuted | **0 False Positives (PASS)** | Zero secure controls falsely promoted |
| `/` (404 unmapped) | Negative Control | Refuted | **REFUTED (PASS)** | 404 failure set rejected |
