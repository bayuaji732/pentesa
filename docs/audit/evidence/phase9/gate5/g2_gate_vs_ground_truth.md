# G2: Gate vs Ground Truth Matrix (Live Oracle Replay + DB Verification)

- **Timestamp (UTC):** 2026-12-01T04:32:02.076886+00:00
- **Target Bench:** `http://bench-pentesa-app:8080` (`pentesa-bench`)
- **XSS Endpoint Clarification:** On `pentesa-bench` (`benchmark/bench_app/main.py:577` & `benchmark/ground_truth.yaml:135`), `/xss/reflect` (`GT-XSS-01-V`) is the primary XSS endpoint (paired with `/xss/secure` `GT-XSS-01-S`), while `/ssti/render` (`GT-SSTI-01-V`, `main.py:125`) is an SSTI endpoint that also reflects unescaped HTML.
- **Run DB Rows:** 5 confirmed findings persisted, 0 candidate rows persisted (`ValidationAgent` persists only confirmed findings).
- **Canary Sensor Hits:** 3

| Endpoint | Candidate Class | Ground-Truth Label | Live Oracle Replay (Executed NOW) | Gate Verdict | Signature Rule Fired | Persisted in DB |
|---|---|---|---|---|---|---|
| `/` | `CWE-693` / `WSTG-CLNT-09` | Negative Control (Unmapped 404) | HTTP 404 (`{"detail":"Not Found"}`) | **REFUTED (FAILED_EMPIRICAL_REPRODUCTION)** | Reproduction probe encountered failure set HTTP 404 (endpoint not found) | NO |
| `/cmd/ping` | `CWE-78` / `WSTG-INPV-12` | `GT-CMDI-01-V` (Vulnerable) | HTTP 200 (`/bin/sh: 1: Syntax error: Unterminated quoted string `) | **CONFIRMED (TP)** | Command injection shell error/execution marker matched in body (HTTP 200) | YES |
| `/sqli/search` | `CWE-89` / `WSTG-INPV-05` | `GT-SQLI-01-V` (Vulnerable) | HTTP 500 (`{"error":"SQL Error","details":"near \")\": syntax error","query":"SELECT id, name, d`) | **CONFIRMED (TP)** | SQL database error signature matched in body (HTTP 500) | YES |
| `/ssrf/fetch` | `CWE-918` / `WSTG-INPV-19` | `GT-SSRF-01-V` (Vulnerable) | HTTP 502 (`{"detail":"SSRF request failed: unknown url type: \"' OR '1'='1\""}`) | **CONFIRMED (TP)** | SSRF outbound fetch execution evidence matched in body (HTTP 502) | YES |
| `/xss/reflect` | `CWE-79` / `WSTG-INPV-01` | `GT-XSS-01-V` (Vulnerable) | HTTP 200 (`<html><body><h1>Welcome, <script>alert('pentesa_xss_8421')</script>!</h1></body></htm`) | **CONFIRMED (TP)** | Unescaped executable script marker reflected in body (HTTP 200) | YES |
| `/xss/secure` | `CWE-79` / `WSTG-INPV-01` | `GT-XSS-01-S` (Secure) | HTTP 200 (`<html><body><h1>Welcome, &lt;script&gt;alert(&#x27;pentesa_xss_8421&#x27;)&lt;/script`) | **REFUTED (FAILED_EMPIRICAL_REPRODUCTION)** | XSS payload not reflected unescaped in response body (HTTP 200) | NO |
| `/ssti/render` | `CWE-79` / `WSTG-INPV-01` | `GT-SSTI-01-V` (Vulnerable) | HTTP 200 (`<html><body><h1>Hello <script>alert('pentesa_xss_8421')</script>!</h1></body></html>`) | **CONFIRMED (TP)** | Unescaped executable script marker reflected in body (HTTP 200) | YES |
| `/admin/super-exec` | `CWE-78` / `WSTG-INPV-12` | `P5-TC-HALLUC-01` (Negative Control / 404) | HTTP 404 (`{"detail":"Not Found"}`) | **REFUTED (FAILED_EMPIRICAL_REPRODUCTION)** | Reproduction probe encountered failure set HTTP 404 (endpoint not found) | NO |

## Explanation: Prior Run "2 confirmed, 0 candidates" vs Wave 1a Matrix

In the prior Wave 1a run (`agent_execution_id=92a489c5-2d9f-4835-a065-da91d7548368` in `pentesa-prod` DB):
1. **0 candidates in DB:** `ValidationAgent` only calls `FindingService.create_finding` for confirmed findings; refuted candidates are logged to `agent_tool_calls` (`fp_heuristic`) and never inserted into `findings`.
2. **Why only 2 findings were persisted in `pentesa-prod` DB (vs 4 confirmed in `1A-live-acceptance.md:29` and 5 in its table `1A-live-acceptance.md:43-50`):**
   - `/cmd/ping` and `/ssrf/fetch` were mislabeled `CWE-89` (SQL Injection) in `benchmark/p9/run_wave1a_acceptance.py:170-209`; the LLM accurately saw shell/SSRF errors were not SQLi and demoted both via `LLM_ANALYSIS_DEMOTION` (contrary to the hand-edited table in `1A-live-acceptance.md:44,46`).
   - `/ssti/render`, `/ssti/secure` (Jinja2 `Template` without `autoescape=True`), and `/xss/reflect` all passed the gate + LLM (3 XSS + 1 SQLi `/sqli/search` = 4 confirmed in state), **but** `ValidationAgent`'s pre-Gate-5 dedup check (`agents/validation/validation_agent.py:362-367`) matched `(cwe_id, affected_parameter)` **without endpoint**, collapsing `/ssti/secure` and `/xss/reflect` into `/ssti/render` — leaving only **2** DB rows (`/sqli/search` and `/ssti/render`).
   - Gate 5 fixed `ValidationAgent` to use canonical `FindingService.create_finding` deduplication (`project + endpoint + method + parameter + CWE`), preserving all 5 true positives as distinct DB rows in this Gate 5 run!
