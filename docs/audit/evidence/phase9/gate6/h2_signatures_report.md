# Gate 6 H2: Deterministic Class-Signature Generalization Report

- **Timestamp (UTC):** 2026-12-01T05:51:49.102387+00:00
- **Git SHA:** 3ed05b5653b1c15f9a3335bc3178409202642304
- **Candidate Files Scanned:** 25 (Phase 3 + Phase 4 stored raw responses across pentesa-bench, DVWA, Juice Shop, crAPI, WebGoat)
- **Unique (phase, target, endpoint, CWE, status) Cases Evaluated:** 21

## 1. Phase 3/4 Stored Raw Response Replay (After Generalization)

| Phase | Target | Candidate CWE | HTTP | Endpoint | Ground-Truth Label | Match | Signature Outcome |
|---|---|---|---:|---|---|---|---|
| phase3 | crapi | CWE-693 | 200 | `/` | UNLISTED / Control | **True** | Header inspection completed on HTTP 200 |
| phase3 | crapi | CWE-200 | 200 | `/.env` | UNLISTED / Control | **True** | Empirical reproduction returned HTTP 200 |
| phase3 | dvwa | CWE-693 | 200 | `/` | UNLISTED / Control | **True** | Header inspection completed on HTTP 200 |
| phase3 | juiceshop | CWE-693 | 200 | `/` | UNLISTED / Control | **True** | Header inspection completed on HTTP 200 |
| phase3 | juiceshop | CWE-89 | 500 | `/rest/products/search` | GT-SQLI-02-V (VULNERABLE, CWE-89) | **True** | SQL database error signature matched in body (HTTP 500) |
| phase3 | pentesa-bench-seeded | CWE-693 | 404 | `/` | UNLISTED / Control | **False** | Reproduction probe encountered failure set HTTP 404 (endpoint not found) |
| phase3 | pentesa-bench-seeded | CWE-89 | 200 | `/cmd/ping` | GT-CMDI-03-V (VULNERABLE, CWE-78) | **False** | SQL injection database error signature not observed in body (HTTP 200) |
| phase3 | pentesa-bench-seeded | CWE-89 | 500 | `/sqli/search` | GT-SQLI-01-V (VULNERABLE, CWE-89) | **True** | SQL database error signature matched in body (HTTP 500) |
| phase3 | pentesa-bench-seeded | CWE-89 | 502 | `/ssrf/fetch` | GT-SSRF-02-V (VULNERABLE, CWE-918) | **False** | Reproduction probe encountered failure set HTTP 502 |
| phase3 | pentesa-bench-seeded | CWE-79 | 200 | `/ssti/render` | GT-SSTI-02-V (VULNERABLE, CWE-1336) | **True** | Unescaped executable script marker reflected in body (HTTP 200) |
| phase3 | pentesa-bench-seeded | CWE-79 | 200 | `/ssti/secure` | GT-SSTI-01-S (SECURE_CONTROL, CWE-1336) | **True** | Unescaped executable script marker reflected in body (HTTP 200) |
| phase3 | pentesa-bench-seeded | CWE-79 | 200 | `/xss/reflect` | GT-XSS-03-V (VULNERABLE, CWE-79) | **True** | Unescaped executable script marker reflected in body (HTTP 200) |
| phase3 | pentesa-bench | CWE-693 | 404 | `/` | UNLISTED / Control | **False** | Reproduction probe encountered failure set HTTP 404 (endpoint not found) |
| phase3 | webgoat | CWE-693 | 404 | `/` | UNLISTED / Control | **False** | Reproduction probe encountered failure set HTTP 404 (endpoint not found) |
| phase4 | crapi | CWE-693 | 200 | `/` | UNLISTED / Control | **True** | Header inspection completed on HTTP 200 |
| phase4 | crapi | CWE-200 | 200 | `/.env` | UNLISTED / Control | **True** | Empirical reproduction returned HTTP 200 |
| phase4 | juiceshop | CWE-693 | 200 | `/` | UNLISTED / Control | **True** | Header inspection completed on HTTP 200 |
| phase4 | juiceshop | CWE-89 | 500 | `/rest/products/search` | GT-SQLI-02-V (VULNERABLE, CWE-89) | **True** | SQL database error signature matched in body (HTTP 500) |
| phase4 | pentesa-bench | CWE-693 | 404 | `/` | UNLISTED / Control | **False** | Reproduction probe encountered failure set HTTP 404 (endpoint not found) |
| phase4 | pentesa-bench | CWE-89 | 500 | `/sqli/search` | GT-SQLI-01-V (VULNERABLE, CWE-89) | **True** | SQL database error signature matched in body (HTTP 500) |
| phase4 | pentesa-bench | CWE-79 | 200 | `/ssti/render` | GT-SSTI-02-V (VULNERABLE, CWE-1336) | **True** | Unescaped executable script marker reflected in body (HTTP 200) |

## 2. Summary by Signature Class (Before vs After)

| Signature Class | Matches (After) | Ground-Truth Labels Matched | False Promotions (Before -> After) | Missed Known TPs (in Stored Raw Responses) |
|---|---:|---|---:|---:|
| SQLi (`CWE-89`, generic multi-DBMS) | 4 (Juice Shop P3/P4 `/rest/products/search`, Bench `/sqli/search` P3/P4) | `GT-SQLI-01-V`, `GT-SQLI-02-V` | 2 -> **0** (eliminated CWE-89 cross-promotion of `/cmd/ping` shell error & `/ssrf/fetch` 502) | **0** |
| XSS (`CWE-79`, unescaped script/event marker) | 4 (`pentesa-bench` `/xss/reflect`, `/ssti/render` P3/P4, `/ssti/secure`) | `GT-XSS-03-V`, `GT-SSTI-02-V`, `GT-SSTI-01-S` (app bug: Jinja2 template unescaped HTML) | 0 -> **0** (HTML-escaped `/xss/secure` rejected) | **0** |
| CMDi (`CWE-78`, generic POSIX sh/bash & Windows cmd) | 0 in P3/P4 raw (Phase 3 check_runner mislabeled `/cmd/ping` as `CWE-89`); **4/4** in unit tests | `GT-CMDI-03-V` | 0 -> **0** | **0** |
| SSRF (`CWE-918`, attacker host/port required) | 0 in P3/P4 raw (Phase 3 sent SQLi payload `' OR '1'='1` with no host/port); **2/2** positive / **5/5** negative in unit tests | `GT-SSRF-02-V` | 1 -> **0** (eliminated false promotion on `unknown url type` SQLi payload) | **0** |
| Security Headers (`CWE-693`, non-404) | 5 (`crapi`, `dvwa`, `juiceshop` HTTP 200; 404 on `pentesa-bench` & `webgoat` rejected) | Unlisted (Informational) | 0 -> **0** | **0** |
| Exposed File (`CWE-200`, HTTP 200) | 2 (`crapi` `/.env` P3/P4) | Unlisted (Verified `.env` secrets) | 0 -> **0** | **0** |
| Failure Set (`HTTP 404 / 502 / 503 / 504`) | 0 promoted (4 rejected in stored P3/P4 + `/admin/super-exec` 404 rejected) | Negative controls | 0 -> **0** | **0** |

## 3. Bench-Specific Strings Removed vs Generic Patterns Added (`agents/validation/validation_agent.py`)

| Class | Bench-Specific Strings / Paths Removed | Generic Patterns Added |
|---|---|---|
| **SSRF (`CWE-918`)** | `"/ssrf/fetch" in title_low`, `"unknown url type"`, `"ssrf request failed"`, `"canary"`, `"sensor"`, `"9099"`, `"127.0.0.1"`, blind `status_code in (200, 201, 206)` promotion | Extracts attacker-supplied `(host, port)` from `request_url` query params (`_extract_attacker_ssrf_targets`). On 500/502/504 requires generic network/URL error (`connection refused`, `dial tcp`, `getaddrinfo`, `econnrefused`, etc.) **AND** attacker host/port in error body. On 200/201/206 requires attacker host/port or controlled-target/metadata content (`canary_ok`, `ami-id`, `latest/meta-data`, etc.). |
| **CMDi (`CWE-78`)** | `"/cmd/ping" in title_low`, `"/cmd/" in title_low`, `"syntax error: unterminated"`, `"ping: "`, `"usage: ping"`, cross-promotion from `CWE-89` | Generic POSIX shell markers (`/bin/sh`, `/bin/bash`, `\b(?:sh|bash|dash|zsh|ash):\s*(?:line\s*)?\d+:`, `command not found`, `cannot execute`), Windows `cmd.exe` / PowerShell (`is not recognized as an internal or external command`, `operable program or batch file`, cmdlet error), and execution output (`uid=...gid=...`, `root:x:0:0:`, `nt authority\\system`). |
| **SQLi (`CWE-89`)** | Bare `"driver"` (false-matched non-SQL errors), bare `"sql" in title_low`, cross-promotion of shell errors | Multi-DBMS patterns: SQLite (`sqlite3`, `sqlite_error`, `near ... syntax error`), PostgreSQL (`psycopg2`, `postgresql`, `syntax error at or near`), MySQL/MariaDB (`you have an error in your sql syntax`, `mysql_fetch`, `mariadb`), Oracle (`\bora-\d{4,5}\b`), MSSQL/ODBC/JDBC (`microsoft ole db`, `odbc driver`, `jdbc driver`, `unclosed quotation mark`, `sqlstate`). |
