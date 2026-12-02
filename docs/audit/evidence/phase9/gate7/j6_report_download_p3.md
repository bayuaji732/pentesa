# Gate 7 J6: P3 Report Download `?token=` Leakage & `VIEWER` RBAC Record

- **Timestamp (UTC):** 2026-12-02
- **Defect Registered:** `DEFECT-REP-01` (P3 — Register Only; no code fix in Gate 7) in `docs/audit/03-defect-register.md` (§3.46)

## 1. Query-Parameter JWT Leakage (`?token=`)

- **Backend:** `apps/api/routers/reports.py:93-101` (`download_report_file`) accepts `token: Optional[str] = Query(None, ...)` and falls back to `token` when `Authorization: Bearer` header is absent.
- **Frontend:** `apps/web/src/app/reports/page.tsx:329` builds direct download URLs as:
  ``const downloadUrl = `${API_BASE_URL}/api/v1/reports/${report.id}/download${token ? `?token=${encodeURIComponent(token)}` : ""}`;``
- **Risk:** Bearer JWTs in URL query strings leak into reverse-proxy / ingress / API access logs, browser history, bookmarks, and `Referer` headers.
- **Proposed Remediation (Post-Gate 7):**
  1. Remove `token: Optional[str] = Query(None)` from `download_report_file` (`apps/api/routers/reports.py:95,100`) and enforce standard `Depends(get_current_user)` header-only Bearer auth.
  2. Update `apps/web/src/app/reports/page.tsx:329` to fetch the PDF via `fetch(url, { headers: { Authorization: `Bearer ${token}` } })`, convert via `await res.blob()`, and trigger a client-side download using `URL.createObjectURL(blob)` (revoking the object URL after click).

## 2. `VIEWER` Role Report Download RBAC

- **Enforcement:** `apps/api/routers/reports.py:128` calls `await verify_project_access(report.project_id, current_user, session)` (`apps/api/dependencies.py:115`) with `min_role=None`.
- **Observed Behavior:** Any authenticated member of the project — including `VIEWER` — can download compiled reports for that project, whereas non-members receive `HTTP 403`.
- **Intent Assessment:** **Intended.** `VIEWER` is the read-only stakeholder/client role whose primary purpose is reviewing findings and downloading finalized PTES PDF deliverables. Report mutation routes (`POST /generate`, `DELETE /reports/{id}`) remain restricted to elevated roles.
