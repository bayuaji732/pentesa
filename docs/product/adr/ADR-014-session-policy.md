# ADR-014: Local Session Policy, Timeout Governance, and UI Expiry UX

> **Document Identifier:** `ADR-014-SESSION-POLICY`  
> **Status:** `PROPOSED` (Pending User Approval)  
> **Date:** 2026-12-02  
> **Target Wave:** Wave A  
> **Superseded When:** `PENTESA_SSO_ENABLED=true` (`ADR-010`)

---

## 1. Context & Problem Statement
Current codebase evidence shows:
- `packages/common/config.py:48-50` configures `jwt_algorithm="HS256"`, `access_token_expire_minutes=60`, `refresh_token_expire_days=7`.
- `apps/api/routers/auth.py:105-150` exposes `POST /api/v1/auth/refresh`, but the Next.js frontend (`apps/web/src/`) never stores or calls `/auth/refresh` and has no global `401` interceptor or expiry warning.
- `apps/web/src/components/TopNav.tsx:264` implements client-only logout with no server-side token revocation endpoint.

Result: users suffer silent API failures at minute 60, and logged-out JWTs remain valid until natural expiration.

---

## 2. Decision
Adopt an explicit, configurable local session policy for pre-SSO deployments:

1. **Dual Timeout Policy (Configurable via Environment):**
   - `PENTESA_SESSION_IDLE_MINUTES` (default `30`, range `10`–`120`): sliding idle window; access token TTL (`15`–`30` min) may be refreshed via `POST /api/v1/auth/refresh` only while active.
   - `PENTESA_SESSION_ABSOLUTE_HOURS` (default `8`, max `24`): hard ceiling from original login (`auth_time` claim in JWT); refresh is refused once `now > auth_time + absolute_hours`, forcing re-authentication.
2. **Server-Side Logout & Refresh Rotation:**
   - Add `POST /api/v1/auth/logout` writing the token's `jti` (and refresh family ID) to a Redis denylist with TTL = remaining lifetime (fail-closed if Redis unavailable in production) and emitting an `AuditLog` `USER_LOGOUT` event.
   - Rotate refresh tokens on each use; reuse of a previously rotated refresh token revokes the entire session family.
3. **Frontend 401 Handling & Expiry Warning (`apps/web/src/`):**
   - Centralize API calls through a single fetch wrapper that intercepts `HTTP 401`, clears client state, and navigates to `/login?reason=expired` with a user-visible banner.
   - Display a 5-minute pre-expiry modal ("Your session will expire in 04:59 — Stay signed in / Sign out") when approaching idle timeout (if within the absolute ceiling).
4. **Supersession by Enterprise SSO (`ADR-010`):**
   - When `PENTESA_SSO_ENABLED=true`, local password login and local refresh policy are disabled; session lifetime and revocation are governed by the enterprise IdP and OIDC Back-Channel Logout (RFC 7662).

---

## 3. Consequences
- **Positive:** Immediate server-side logout revocation, predictable UX with zero silent 401 failures, and compliance-friendly idle + absolute ceilings.
- **Negative:** Requires Redis availability for JTI denylist lookups on authenticated requests (already a required service in `docker-compose.yml`).
