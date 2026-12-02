# ADR-016: Read-Only GitHub Code Review Module

> **Document Identifier:** `ADR-016-CODE-REVIEW-MODULE`  
> **Status:** `PROPOSED` (Pending User Approval)  
> **Date:** 2026-12-02  
> **Target Wave:** Wave G (Later — Post-Wave B & Wave E)

---

## 1. Context & Problem Statement
Pentesa currently performs dynamic application security testing (DAST) only. Pairing DAST with read-only source code review (SAST + secret scanning + optional AI-assisted review) enables earlier detection of hardcoded secrets, insecure deserialization, missing auth decorators, and IaC misconfigurations, consolidated into the same CVSS v4.0 findings and DOCX/PDF reporting workflow (`ADR-013`).

---

## 2. Decision
Introduce an isolated, **read-only GitHub Code Review** module executing after Wave B (report workflow) and Wave E (durable worker queue):

1. **Read-Only GitHub App Authentication:**
   - Authenticate via a dedicated GitHub App installation token scoped strictly to `contents: read` and `metadata: read` (zero write/PR/workflow/admin permissions).
   - GitHub App private key stored exclusively in runtime secret volume (never in repo or DB).
2. **Sandboxed Ephemeral Clone:**
   - Execute clones inside an ephemeral, hardened container (`read_only: true`, `cap_drop: ALL`, `pids_limit: 100`, `mem_limit: 512m`, bounded `tmpfs` workspace).
   - Route clone traffic exclusively through `pentesa-egress-proxy` with a per-job allowlist restricted to `github.com:443` / `api.github.com:443` (or customer GitHub Enterprise host).
   - Enforce `git clone --depth 1 --single-branch -c core.hooksPath=/dev/null -c core.symlinks=false` with hard repo size/file-count caps; wipe workspace immediately in `finally:`.
3. **Static Tools First (Zero External Code Transfer by Default):**
   - Run deterministic local static analyzers (`semgrep`, `gitleaks`, `bandit`) inside the sandboxed worker with zero network access after clone.
   - Normalize outputs into the unified `Finding` schema (file path + line range, CWE, CVSS v4.0, redacted snippet).
4. **AI Gateway Data-Governance Gate:**
   - **Default Off:** `projects.allow_llm_code_transfer` defaults to `False`. Static findings are reported without sending any source code to the external AI gateway.
   - **Explicit Opt-In:** When enabled by `ADMIN`/`LEAD` (audit-logged), only minimal pre-redacted function slices (never full repositories, never `.env`/key files) are sent to the AI gateway, subject to a documented zero-data-retention (ZDR) agreement with the gateway provider.

---

## 3. Consequences
- **Positive:** Unifies SAST and DAST findings into one deduplicated, human-reviewed report without compromising `NI-03` egress isolation or source-code confidentiality.
- **Negative:** Requires managing a GitHub App installation and additional static-tool container image maintenance; deferred to Wave G after core DAST reliability and coverage waves complete.
