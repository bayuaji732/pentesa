# Gate 7 J7: Draft CWE/WSTG & CVSS v4.0 Mapping Proposals (Docs Only — NOT Loaded Into Product)

- **Timestamp (UTC):** 2026-12-02
- **Status:** **DRAFT ONLY — DO NOT LOAD INTO `packages/common/*.json` UNTIL SECURITY-REVIEWER APPROVAL**
- **Methodology:** Computed the union of CWE and WSTG classes emitted in practice across 61 Phase 3–9 findings/candidates evidence JSON files (`docs/audit/evidence/phase3..9`) and all active/passive prober & agent code (`agents/`, `services/execution_engine/runners.py`, `services/evidence_engine/finding_service.py`), compared against `packages/common/cwe_wstg_references.json` (9/65 catalog CWEs) and `packages/common/cvss_vectors.json` (7/65 catalog CWEs).

## 1. Emitted-in-Practice Coverage Summary

| Metric | Count | Classes |
|---|---:|---|
| Emitted in Phase 3–9 evidence (61 JSON files) | 6 CWEs | `CWE-78`, `CWE-79`, `CWE-89`, `CWE-200`, `CWE-693`, `CWE-918` |
| Emitted in prober/check/agent code | 12 CWEs | `CWE-16`, `CWE-78`, `CWE-79`, `CWE-89`, `CWE-94`, `CWE-200`, `CWE-284`, `CWE-538`, `CWE-639`, `CWE-693`, `CWE-918`, `CWE-1336` |
| **Union of practically emitted CWEs** | **12 CWEs** | `CWE-16`, `CWE-78`, `CWE-79`, `CWE-89`, `CWE-94`, `CWE-200`, `CWE-284`, `CWE-538`, `CWE-639`, `CWE-693`, `CWE-918`, `CWE-1336` |
| Already covered in BOTH `cwe_wstg_references.json` & `cvss_vectors.json` | 5 CWEs | `CWE-78`, `CWE-79`, `CWE-89`, `CWE-639`, `CWE-918` |
| In `cwe_wstg_references.json` ONLY (missing CVSS v4.0) | 2 CWEs | `CWE-693`, `CWE-1336` |
| Missing from BOTH `cwe_wstg_references.json` & `cvss_vectors.json` | 5 CWEs | `CWE-16`, `CWE-94`, `CWE-200`, `CWE-284`, `CWE-538` |
| **Union of practically emitted WSTGs** | **11 WSTGs** | `WSTG-ATHZ-04`, `WSTG-CLNT-09`, `WSTG-CONF-02`, `WSTG-CONF-04`, `WSTG-CONF-06`, `WSTG-CONF-07`, `WSTG-INFO-01`, `WSTG-INFO-03`, `WSTG-INFO-05`, `WSTG-INPV-01`, `WSTG-INPV-05` |

---

## 2. Draft Entries for Emitted Classes Missing Reference and/or CVSS v4.0 Mappings

### 2.1 `CWE-16` — Configuration
- **Approval Status:** `DRAFT: needs security-reviewer approval`
- **Gap:** Missing from `cwe_wstg_references.json` AND `cvss_vectors.json`.
- **WSTG IDs:** `WSTG-CONF-02` (Test Application Platform Configuration), `WSTG-CONF-06` (Test HTTP Methods), `WSTG-CONF-07` (Test HTTP Strict Transport Security)
- **Impact:** Insecure default or permissive platform configuration weakens defense-in-depth controls, potentially exposing administrative interfaces, unnecessary HTTP methods, or downgradeable transport channels to remote attackers.
- **Mitigation:** Apply hardened baseline configurations across web servers, application frameworks, and reverse proxies; disable unused HTTP methods, enforce TLS with HSTS, and remove default accounts or sample endpoints before production deployment.
- **References:**
  - `CWE-16`: Configuration — `https://cwe.mitre.org/data/definitions/16.html`
  - `WSTG-CONF-02`: Test Application Platform Configuration
  - `WSTG-CONF-06`: Test HTTP Methods
  - `WSTG-CONF-07`: Test HTTP Strict Transport Security
- **Draft CVSS v4.0 Base Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N`
  - `AV:N` (Network): Misconfigured HTTP/platform surface is remotely reachable.
  - `AC:L` (Low): No special attack conditions beyond standard HTTP requests.
  - `AT:N` (None): No deployment-specific attack requirements.
  - `PR:N` (None): Typically observable/exploitable without authentication.
  - `UI:N` (None): No user interaction required.
  - `VC:L` / `VI:L` / `VA:N`: Limited confidentiality/integrity exposure typical of generic platform misconfiguration without confirmed takeover.
  - `SC:N` / `SI:N` / `SA:N`: Impact confined to the vulnerable application component.

### 2.2 `CWE-94` — Improper Control of Generation of Code ('Code Injection')
- **Approval Status:** `DRAFT: needs security-reviewer approval`
- **Gap:** Missing from `cwe_wstg_references.json` AND `cvss_vectors.json`.
- **WSTG IDs:** `WSTG-INPV-11` (Testing for Code Injection)
- **Impact:** An attacker can inject and execute arbitrary application-language code within the server runtime, resulting in full compromise of application confidentiality, integrity, and availability and potential lateral movement to connected services.
- **Mitigation:** Never pass untrusted user input to dynamic code evaluation primitives (`eval`, `exec`, dynamic compiler/interpreter APIs). Use strict allowlists, parameterized abstractions, and least-privilege runtime sandboxing.
- **References:**
  - `CWE-94`: Improper Control of Generation of Code ('Code Injection') — `https://cwe.mitre.org/data/definitions/94.html`
  - `WSTG-INPV-11`: Testing for Code Injection
- **Draft CVSS v4.0 Base Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`
  - `AV:N` / `AC:L` / `AT:N` / `PR:N` / `UI:N`: Directly exploitable over the network without privileges or user interaction.
  - `VC:H` / `VI:H` / `VA:H`: Arbitrary server-side code execution provides total control of the vulnerable application.
  - `SC:H` / `SI:H` / `SA:H`: Code execution in the service process typically allows pivoting to downstream databases, secrets, or internal systems.

### 2.3 `CWE-200` — Exposure of Sensitive Information to an Unauthorized Actor
- **Approval Status:** `DRAFT: needs security-reviewer approval`
- **Gap:** Missing from `cwe_wstg_references.json` AND `cvss_vectors.json`.
- **WSTG IDs:** `WSTG-INFO-01` (Conduct Search Engine Discovery Reconnaissance for Information Leakage), `WSTG-INFO-03` (Review Webserver Metafiles for Information Leakage), `WSTG-INFO-05` (Review Webpage Content for Information Leakage), `WSTG-CONF-04` (Review Old Backup and Unreferenced Files for Sensitive Information)
- **Impact:** Unauthenticated disclosure of configuration files (such as `.env` or `/debug/config`), credentials, API keys, or internal architecture details enables attackers to compromise connected databases, forge tokens, or escalate privileges.
- **Mitigation:** Remove debug endpoints and secret files from web-accessible directories, enforce web server deny rules for dotfiles (`/.env`, `/.git`), externalize secrets into a dedicated secret manager, and rotate any exposed credentials immediately.
- **References:**
  - `CWE-200`: Exposure of Sensitive Information to an Unauthorized Actor — `https://cwe.mitre.org/data/definitions/200.html`
  - `WSTG-INFO-05`: Review Webpage Content for Information Leakage
  - `WSTG-CONF-04`: Review Old Backup and Unreferenced Files for Sensitive Information
- **Draft CVSS v4.0 Base Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`
  - `AV:N` / `AC:L` / `AT:N` / `PR:N` / `UI:N`: Direct unauthenticated HTTP GET retrieves the exposed resource.
  - `VC:H` / `VI:N` / `VA:N`: High confidentiality loss (secrets/config disclosure); no direct integrity or availability modification from the read itself.
  - `SC:N` / `SI:N` / `SA:N`: Base score reflects direct disclosure without assuming downstream credential reuse.

### 2.4 `CWE-284` — Improper Access Control
- **Approval Status:** `DRAFT: needs security-reviewer approval`
- **Gap:** Missing from `cwe_wstg_references.json` AND `cvss_vectors.json`.
- **WSTG IDs:** `WSTG-ATHZ-02` (Testing for Bypassing Authorization Schema), `WSTG-ATHZ-03` (Testing for Privilege Escalation)
- **Impact:** Missing or flawed access control enforcement allows unauthorized actors to invoke restricted operations or access protected administrative and tenant data outside their intended privilege boundary.
- **Mitigation:** Enforce centralized, deny-by-default server-side authorization checks on every endpoint and object operation, validating both caller identity and role/ownership against the requested resource.
- **References:**
  - `CWE-284`: Improper Access Control — `https://cwe.mitre.org/data/definitions/284.html`
  - `WSTG-ATHZ-02`: Testing for Bypassing Authorization Schema
  - `WSTG-ATHZ-03`: Testing for Privilege Escalation
- **Draft CVSS v4.0 Base Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`
  - `AV:N` / `AC:L` / `AT:N` / `UI:N`: Remotely exploitable over HTTP without user interaction.
  - `PR:L` (Low): Standard baseline assumes an authenticated low-privilege user bypassing access controls.
  - `VC:H` / `VI:H` / `VA:N`: Unauthorized read and modification of protected resources.
  - `SC:N` / `SI:N` / `SA:N`: Contained within the vulnerable application's authorization domain.

### 2.5 `CWE-538` — Insertion of Sensitive Information into Externally-Accessible File or Directory
- **Approval Status:** `DRAFT: needs security-reviewer approval`
- **Gap:** Missing from `cwe_wstg_references.json` AND `cvss_vectors.json`.
- **WSTG IDs:** `WSTG-CONF-04` (Review Old Backup and Unreferenced Files for Sensitive Information)
- **Impact:** Exposing repository metadata (such as `/.git/config`) or backup archives on a public web root allows attackers to reconstruct source code, discover hardcoded credentials, and map internal routes and business logic.
- **Mitigation:** Exclude `.git` directories, backup files, and build artifacts from deployment packages; configure reverse proxies and web servers to return HTTP 403/404 for hidden dot-prefixed paths.
- **References:**
  - `CWE-538`: Insertion of Sensitive Information into Externally-Accessible File or Directory — `https://cwe.mitre.org/data/definitions/538.html`
  - `WSTG-CONF-04`: Review Old Backup and Unreferenced Files for Sensitive Information
- **Draft CVSS v4.0 Base Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`
  - `AV:N` / `AC:L` / `AT:N` / `PR:N` / `UI:N`: Unauthenticated remote retrieval via standard HTTP GET.
  - `VC:H` / `VI:N` / `VA:N`: Discloses proprietary source metadata/repository configuration; no direct write/DoS impact.
  - `SC:N` / `SI:N` / `SA:N`: Confined to the exposed application host.

### 2.6 `CWE-693` — Protection Mechanism Failure (Missing HTTP Security Headers)
- **Approval Status:** `DRAFT: needs security-reviewer approval`
- **Gap:** Present in `cwe_wstg_references.json`; **missing from `cvss_vectors.json`**.
- **WSTG IDs:** `WSTG-CONF-07` (Test HTTP Strict Transport Security), `WSTG-CLNT-09` (Testing for Clickjacking)
- **Impact:** Absence of defensive HTTP security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`) weakens browser-side defense-in-depth against clickjacking, MIME-type sniffing, and script injection.
- **Mitigation:** Configure the web server or edge reverse proxy to emit strict `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or CSP `frame-ancestors`), and `Referrer-Policy` headers on all responses.
- **References:**
  - `CWE-693`: Protection Mechanism Failure — `https://cwe.mitre.org/data/definitions/693.html`
  - `WSTG-CONF-07`: Test HTTP Strict Transport Security
  - `WSTG-CLNT-09`: Testing for Clickjacking
- **Draft CVSS v4.0 Base Vector:** `CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N`
  - `AV:N`: Exploited remotely via web responses.
  - `AC:H` / `AT:P`: Missing headers alone are not directly exploitable; they require a secondary attack vector (e.g., framing or MITM) and deployment conditions.
  - `PR:N` / `UI:A`: Requires active victim interaction (e.g., clicking a framed page).
  - `VC:N` / `VI:L` / `VA:N` / `SC:N` / `SI:L` / `SA:N`: Low integrity impact (e.g., UI redressing/clickjacking) across browser session, corresponding to Low/Informational defense-in-depth severity.

### 2.7 `CWE-1336` — Improper Neutralization of Special Elements Used in a Template Engine (SSTI)
- **Approval Status:** `DRAFT: needs security-reviewer approval`
- **Gap:** Present in `cwe_wstg_references.json`; **missing from `cvss_vectors.json`**.
- **WSTG IDs:** `WSTG-INPV-18` (Testing for Server-Side Template Injection)
- **Impact:** Injecting attacker-controlled input directly into a server-side template string allows arbitrary template expression evaluation, leading to server secret disclosure and remote code execution on the application host.
- **Mitigation:** Pass user-controlled values strictly as template context variables rather than concatenating them into template source strings; enable template engine autoescaping (`autoescape=True`) and sandboxed environments where user templates are required.
- **References:**
  - `CWE-1336`: Improper Neutralization of Special Elements Used in a Template Engine — `https://cwe.mitre.org/data/definitions/1336.html`
  - `WSTG-INPV-18`: Testing for Server-Side Template Injection
- **Draft CVSS v4.0 Base Vector:** `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`
  - `AV:N` / `AC:L` / `AT:N` / `PR:N` / `UI:N`: Directly exploitable over HTTP without authentication or user interaction.
  - `VC:H` / `VI:H` / `VA:H`: Unsandboxed template evaluation yields full server-side code execution.
  - `SC:H` / `SI:H` / `SA:H`: Host-level code execution permits lateral access to downstream services, databases, and environment secrets.
