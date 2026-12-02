# ADR-015: Gray-Box Authenticated Testing Credential Handling and Threat Model

> **Document Identifier:** `ADR-015-GRAYBOX-CREDENTIAL-HANDLING`  
> **Status:** `PROPOSED` (Pending User Approval)  
> **Date:** 2026-12-02  
> **Target Wave:** Wave D  
> **Defects Addressed:** `DEFECT-AUTH-02` (P1), `FR-AB-01..03`

---

## 1. Context & Problem Statement
Pentesa currently tests targets unauthenticated (`DEFECT-AUTH-02`: `AuthorizationAgent` `AGT-07` does not bind `AuthProfile` records from the AES-256-GCM vault). Consequently, authenticated endpoints, horizontal BOLA/IDOR (`GT-IDOR-01..03`), and vertical BFLA (`GT-BAC-01..03`) remain undetected. However, introducing real target credentials into an LLM-driven pentesting platform creates severe security risks: credential exfiltration to the external AI gateway, secret leakage into evidence/reports, target account lockout, and accidental destructive state mutations.

---

## 2. Architectural Rules & Threat Model

| Threat | Mitigation (Mandatory Invariant) |
|---|---|
| **Secret exfiltration to LLM / AI gateway** | **Zero-Secret LLM Rule:** The LLM **never** receives raw passwords, API keys, cookies, or bearer tokens. Prompts and agent state use opaque handles (`{{AUTH_PROFILE:user_a}}`, `{{AUTH_PROFILE:admin}}`). Credentials are decrypted in worker memory strictly inside the HTTP/tool execution layer (`safe_request()` / `SessionManager`) at request-dispatch time. |
| **Secret leakage in logs, DB evidence, or reports** | **Dynamic Active-Secret Redaction:** Every decrypted secret and acquired session token/cookie is dynamically registered with `EvidenceRedactor` for the job lifetime before any request is sent, guaranteeing masking across stdout/stderr logs, `evidence.raw_request`/`raw_response`, `reproduction_curl`, and DOCX/PDF reports. |
| **Target account lockout / credential stuffing** | **Lockout & Rate Protection:** `SessionManager` enforces a strict per-profile circuit breaker: at most **2 consecutive login failures** (401/403 on login endpoint) trip the profile to `AUTH_LOCKED`, halting all login retries and flagging human review. All auth requests obey per-job proxy rate limits. |
| **Destructive state changes under authenticated session** | **Mandatory Destructive-Action Exclusions:** Built-in default path/method denylist (`/logout`, `/signout`, `/delete`, `/remove`, `/payment`, `/checkout`, `/transfer`, `/billing`, `/password`, and state-destroying `DELETE`) merged with per-project `test_exclusions` (`ADR-012`), enforced deterministically in `safe_request()` and tool wrappers. |
| **Out-of-scope credential replay (SSRF / redirect leak)** | **Unchanged Egress & Scope Invariants:** Layer-1 `ScopeService` and Layer-2 `pentesa-egress-proxy` remain 100% mandatory; `Authorization`/`Cookie` headers are stripped on any cross-origin redirect (even within scope unless same origin). |

---

## 3. Component Design
1. **Declarative Login-Flow Definitions (`AuthProfile` extension):** Support `STATIC_HEADER`, `BEARER_LOGIN_JSON`, `FORM_COOKIE_LOGIN`, and `OAUTH2_CLIENT_CREDS` with encrypted credential blobs (AES-256-GCM via `services/evidence_engine/crypto.py`).
2. **Worker-Side `SessionManager`:** Acquires and caches per-identity session cookies/tokens in ephemeral memory (never written to disk), handles single automatic re-login on 401 (subject to the 2-failure lockout breaker), and injects auth headers only for matching target origin.
3. **Multi-Identity BOLA/BFLA Prober (`AGT-07`):** Given `Identity A` (owner), `Identity B` (peer), and `Unauthenticated`, replays parameterized resource endpoints and confirms BOLA/IDOR (`CWE-639`) or BFLA (`CWE-284`) via empirical response equivalence + ownership marker verification (`DEFECT-AGENT-01` empirical gate).

---

## 4. Consequences
- **Positive:** Unlocks authenticated surface coverage and BOLA/BFLA detection while keeping the external AI gateway completely blind to customer credentials.
- **Negative:** Complex multi-step MFA/CAPTCHA login flows on target apps remain out of scope (require pre-provisioned test-account tokens or `STATIC_HEADER` profiles).
