# ADR-010: Enterprise Single Sign-On (SSO) via OIDC and SAML 2.0 Architecture

> **Status:** ACCEPTED (Target Wave: Phase 10 Enterprise Hardening)  
> **Date:** 2026-11-27 (Updated 2026-12-01 for Gate 5)  
> **Target Wave:** Phase 10 Enterprise Hardening  
> **Auditors / Authors:** Principal Software Architect, Senior Security Engineer  

**Decision:** **Adopt Enterprise Single Sign-On (SSO) via OpenID Connect (OIDC Authorization Code + PKCE) and SAML 2.0 with IdP group-to-role mapping (`ADMIN`, `LEAD`, `TESTER`, `VIEWER`), JIT provisioning, and a sealed break-glass emergency account, superseding local password/rate-limit controls (`DEFECT-AUTH-03`, `SEC-PWD-02`, `DEV-002`, `DEFECT-AUTH-04`) when SSO is active.**

---

## 1. Context & Motivation

Pentesa currently implements local username and password authentication (`POST /api/v1/auth/login`) backed by bcrypt hashing and local JWT token issuance. While recent improvements resolved credential validation (`SEC-PWD-01`), token revocation on password change (`SEC-PWD-02`), and bootstrap admin redundancy (`DEV-002`), local credential management presents fundamental security and compliance limitations for enterprise penetration testing deployments:
- Friction in identity lifecycle management (onboarding, offboarding, role updates).
- Lack of centralized multi-factor authentication (MFA) and conditional access policies.
- Audit complexity regarding external identity verification and non-repudiation.

To satisfy enterprise security baselines and eliminate local credential attack surfaces, Pentesa adopts federated Single Sign-On (SSO) via OpenID Connect (OIDC) and SAML 2.0.

---

## 2. Architecture & Federation Specifications

### 2.1 Protocols & Authentication Flow
- **Primary Protocol:** OpenID Connect (OIDC) Core 1.0 utilizing Authorization Code Flow with Proof Key for Code Exchange (PKCE, RFC 7636).
- **Secondary Protocol:** SAML 2.0 Web Browser SSO Profile with HTTP-POST binding for legacy enterprise IdPs (e.g. Active Directory Federation Services).
- **Supported Identity Providers:** Microsoft Entra ID (Azure AD), Okta, Google Workspace, Ping Identity, and Keycloak.

```
[User Browser]           [Pentesa Web UI]          [Pentesa API Backend]         [Enterprise IdP]
      │                         │                            │                          │
      │── 1. Click SSO Login ──►│                            │                          │
      │                         │── 2. Get IdP Auth URL ────►│                          │
      │                         │◄── 3. Redirect to IdP ─────│                          │
      │── 4. Redirect to IdP ──────────────────────────────────────────────────────────►│
      │◄── 5. Challenge MFA & Authenticate ─────────────────────────────────────────────│
      │── 6. Redirect with Auth Code + State ───────────────►│                          │
      │                                                      │── 7. Exchange Code ─────►│
      │                                                      │◄── 8. ID + Access Token ─│
      │                                                      │                          │
      │                                                      │── 9. JIT Provision / Sync│
      │◄── 10. Issue Pentesa Session Cookie / JWT ───────────│
```

### 2.2 Role Mapping from IdP Groups
User authorization remains enforced within Pentesa via real application roles (`ADMIN`, `LEAD`, `TESTER`, `VIEWER`). Roles are mapped dynamically from IdP group claims received in the `id_token` or SAML assertion attributes:

| Enterprise IdP Group Claim | Pentesa System Role | Description |
|---|:---:|---|
| `pentesa-sec-admins` / `Pentesa_Admins` | `ADMIN` | Full tenant management, audit review, system configuration. |
| `pentesa-lead-testers` / `Pentesa_Leads` | `LEAD` | Engagement creation, test execution, finding triage, report sign-off. |
| `pentesa-pen-testers` / `Pentesa_Testers` | `TESTER` | Probing, manual verification, finding reproduction, scan launching. |
| `pentesa-stakeholders` / `Pentesa_Auditors` | `VIEWER` | Read-only observation of findings, dashboards, and verified reports. |

If an authenticating user belongs to no recognized security group, access is denied (`HTTP 403 Forbidden: No authorized Pentesa role assigned in IdP`).

### 2.3 Just-In-Time (JIT) Provisioning
- Upon successful IdP token validation, the backend queries the `users` table using the user's verified corporate `email` (RFC 5322 claim) as the immutable primary identity key.
- If the user record exists: update `full_name`, `role`, and `is_active` to reflect current IdP claims.
- If the user record does not exist: dynamically insert a new `User` row (`id = gen_random_uuid()`, `email = claims["email"]`, `full_name = claims["name"]`, `role = mapped_role`, `is_active = true`, `password_hash = "SSO_FEDERATED_ACCOUNT_NO_LOCAL_PASSWORD"`).

### 2.4 Production Local Authentication Policy & Break-Glass Account
- **Local Login Disabled:** In production (`PENTESA_ENV=production` with `PENTESA_SSO_ENABLED=true`), standard username/password authentication (`POST /api/v1/auth/login`) is disabled. Requests return `HTTP 400 Bad Request: Local authentication is disabled; use enterprise SSO`.
- **Break-Glass Emergency Account:** A single, strictly segregated local account (`break-glass-admin@pentesa.internal`) is retained for offline emergency operations when external IdP networks are unreachable:
  - Credentials must never be stored in repository files or compose files.
  - Injected strictly via sealed KMS secret volume at container runtime.
  - Usage emits high-severity security alert and tamper-evident audit event: `BREAK_GLASS_AUTHENTICATION_ACCESSED`.

---

## 3. Impact on Existing Local Authentication Features

When Enterprise SSO is active, previous local authentication mechanisms are formally classified as **SUPERSEDED**:

| Feature / Defect | Local Implementation | SSO Status | Rationale |
|---|---|:---:|---|
| **Self-Service Password Change** (`SEC-PWD-02`) | `POST /api/v1/auth/change-password` | **Superseded** | Password lifecycle, complexity, and rotation are governed entirely by enterprise IdP policies. |
| **Bootstrap Admin Seeding** (`DEV-002`) | `PENTESA_BOOTSTRAP_ADMIN_*` | **Superseded** | Administrator access is provisioned via IdP `pentesa-sec-admins` group membership. |
| **Login Rate Limiting** (`DEFECT-AUTH-03`) | Redis IP / Account Rate Limiter | **Superseded** | Credential stuffing, brute-force protection, and account lockouts are handled at IdP edge. |
| **Sub-Second Token Invalidation** (`DEFECT-AUTH-04`) | `iat` vs `password_changed_at` | **Superseded** | Session revocation is driven by IdP token expiration and OpenID Connect Back-Channel Logout (RFC 7662). |

---

## 4. Unaltered Architectural Invariants

The migration to SSO alters only the identity ingress layer. The following platform invariants remain 100% active, valid, and unchanged:

1. **Role-Based Access Control (RBAC):** All API endpoint decorators (`min_role="LEAD"`, etc.) evaluate the user's session role identically.
2. **Tenant & Project Isolation:** Project memberships (`ProjectMember`), scope authorization, and multi-tenant data boundaries remain strictly partitioned.
3. **Cryptographic Audit Snapshotting (`DEFECT-AUD-02`):** `AuditLog.user_email` and `AuditLog.user_id` capture the authenticated operator identity at event creation time; Merkle hash chains (`hash_version=2`) remain immutable.
4. **Foreign Key Integrity (`assigned_to` RESTRICT):** Finding assignment foreign keys point to the PostgreSQL `users.id` foreign key with `ON DELETE RESTRICT`.
5. **Report Governance & Sign-Off:** Personnel sign-off tables in pentest reports continue to be driven by explicit report parameters (`ReportGenerateRequest`), independent of authentication method.
