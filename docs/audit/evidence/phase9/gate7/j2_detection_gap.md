# Gate 7 J2: Detection-Gap Record (`P2-COV-01` — Post-Audit, No Fix)

- **Timestamp (UTC):** 2026-12-02
- **Defect Registered:** `P2-COV-01` (P2 — Post-Audit) in `docs/audit/03-defect-register.md` (§3.45)

## 1. Root Cause & Evidence

`VulnerabilityAgent` (`agents/vulnerability/vuln_agent.py:420-480`) executes deterministic active HTTP probes only for SQLi (`CWE-89` with payloads `' OR '1'='1`, `'))`, `'--`) and Reflected XSS (`CWE-79` with `<script>alert('pentesa_xss_8421')</script>`). It lacks dedicated CMDi (`CWE-78`) and SSRF (`CWE-918`) active check modules:

1. **`/cmd/ping` (`GT-CMDI-01-V`, `CWE-78`):** When `VulnerabilityAgent` sends SQLi payload `'))` to `http://bench-pentesa-app:8080/cmd/ping?host=%27%29%29`, the target returns HTTP `200` with a shell syntax error. The prober emits a candidate mislabeled `cwe_id: "CWE-89"` (`j1_3x_e2e_raw.json:68-73`). Gate 6 H2's `ValidationAgent` refuses cross-class promotion of a shell error under `CWE-89`, resulting in a False Negative (`REFUTED`).
2. **`/ssrf/fetch` (`GT-SSRF-01-V`, `CWE-918`):** When `VulnerabilityAgent` sends SQLi payload `' OR '1'='1` to `http://bench-pentesa-app:8080/ssrf/fetch?url=%27%20OR%20%271%27%3D%271`, there is no attacker-controlled host/port in `url`, and the target returns HTTP `502`. The prober emits a candidate mislabeled `cwe_id: "CWE-89"` (`j1_3x_e2e_raw.json:82-87`). Gate 6 H2's `ValidationAgent` refuses promotion of a non-SQLi 502 without attacker host/port evidence, resulting in a False Negative (`REFUTED`).

## 2. Per-Run E2E Recall on the 5 Bench Core Cases

| Bench Core Case | Ground Truth | Gate 6 H1 | Wave 2a W5 | Gate 7 Run 1 | Gate 7 Run 2 | Gate 7 Run 3 |
|---|---|---|---|---|---|---|
| `/sqli/search` (SQLi) | `GT-SQLI-01-V` | TP | TP | TP | TP | TP |
| `/xss/reflect` (XSS) | `GT-XSS-01-V` | TP | TP | TP | TP | TP |
| `/ssti/render` (SSTI/XSS) | `GT-SSTI-01-V` | TP | FN (`[:12]`) | TP | TP | TP |
| `/cmd/ping` (CMDi) | `GT-CMDI-01-V` | FN (`P2-COV-01`) | FN (`[:12]` + `P2-COV-01`) | FN (`P2-COV-01`) | FN (`P2-COV-01`) | FN (`P2-COV-01`) |
| `/ssrf/fetch` (SSRF) | `GT-SSRF-01-V` | FN (`P2-COV-01`) | FN (`P2-COV-01`) | FN (`P2-COV-01`) | FN (`P2-COV-01`) | FN (`P2-COV-01`) |
| **Core Recall (5 cases)** | — | **3/5 (60.0%)** | **2/5 (40.0%)** | **3/5 (60.0%)** | **3/5 (60.0%)** | **3/5 (60.0%)** |
