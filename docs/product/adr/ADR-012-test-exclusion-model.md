# ADR-012: Per-Project Test Exclusion Model

> **Document Identifier:** `ADR-012-TEST-EXCLUSION-MODEL`  
> **Status:** `PROPOSED` (Pending User Approval)  
> **Date:** 2026-12-02  
> **Target Wave:** Wave A

---

## 1. Context & Problem Statement
Real-world penetration testing rules of engagement (RoE) frequently prohibit specific test classes (e.g., file upload, brute-force authentication, race-condition/DoS testing), specific agents, or sensitive paths (`/logout`, `/payments`, `/admin/delete`). Pentesa currently enforces only URL/host/path `OUT_OF_SCOPE` rules (`services/scope_engine/service.py`) and has no deterministic exclusion model for test categories or agents. Prompt-based exclusions are unreliable against LLM drift and prompt injection.

---

## 2. Decision
Introduce a structured, per-project **Test Exclusion Policy** enforced deterministically in code (never via LLM prompts) across three execution layers and disclosed transparently in generated reports:

1. **Data Model (`projects.test_exclusions` JSONB + Alembic migration):**
   - `excluded_categories`: canonical enum list (`FILE_UPLOAD`, `AUTH_BRUTE`, `CMDI`, `SSRF`, `RACE`, `XSS`, `SQLI`, `SSTI`, `XXE`, `BOLA`, `BUSINESS_LOGIC`, `FUZZING`).
   - `excluded_agents`: list of agent identifiers (`AGT-03`, `AGT-07`, `AGT-09`, etc.).
   - `excluded_paths`: list of path/glob patterns merged directly into `ScopeService` as `OUT_OF_SCOPE`.
   - `reason` / `updated_by` / `updated_at` metadata (audited via `AuditLog`).
2. **Deterministic Three-Layer Enforcement:**
   - **Planner Layer (`WSTGPlannerAgent`, `WorkflowSupervisor`):** Excluded WSTG test IDs are marked `EXCLUDED_BY_POLICY` (excluded from denominator or explicitly listed) and never scheduled; excluded agents are skipped by the DAG supervisor.
   - **Prober Layer (`VulnerabilityAgent`, `AuthorizationAgent`):** Central `ExclusionGuard.is_allowed(category, path)` check immediately before every probe dispatch; violations raise `PolicyExclusionError` and increment `skipped_by_policy`.
   - **Tool Wrapper Layer (`BaseToolWrapper`, `NucleiRunner`, `FfufRunner`):** `NucleiRunner` maps excluded categories to `-exclude-tags`; `FfufRunner` filters excluded paths out of target URLs/wordlists before spawning subprocesses.
3. **Report Coverage Sentence (`services/reporting_engine/context_builder.py`):**
   - Always append excluded items to the coverage sentence: `"Active vulnerability checks probed X of Y discovered endpoints. Excluded by project policy: [categories/agents/paths]."`

---

## 3. Security & Fail-Closed Guarantees
- If `test_exclusions` fails schema validation, workflow execution refuses to start (fail closed).
- Mutations (`PUT /api/v1/projects/{id}/exclusions`) require `LEAD` or `ADMIN` role and emit tamper-evident `AuditLog` entries (`hash_version=2`).
- LLM system prompts may mention exclusions as informational context only; enforcement never depends on prompt compliance.

---

## 4. Consequences
- **Positive:** Eliminates accidental out-of-RoE testing (e.g., file uploads on production-adjacent targets) and provides auditable scope honesty in deliverables.
- **Negative:** Requires maintaining a canonical mapping between WSTG IDs, prober classes, and Nuclei template tags.
