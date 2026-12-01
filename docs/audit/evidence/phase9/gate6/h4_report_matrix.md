# Gate 6 H4: Report Endpoint RBAC / IDOR / Parameter Validation Matrix

- **Timestamp (UTC):** 2026-12-01T06:07:14.660221+00:00
- **Git SHA:** `3ed05b5653b1c15f9a3335bc3178409202642304`
- **Target API:** `http://127.0.0.1:8000` (`pentesa-prod`)
- **5xx Count:** `0` (Required: `0`)
- **Throwaway Project Cleanup (`DELETE /api/v1/projects/14b73477-23fe-4465-91e4-2da87eb59281`):** HTTP `401`

## 1. Endpoint x Role Matrix

| Operation | Role | HTTP Status | Expected | Result | Notes |
|---|---|---:|---|---|---|
| `POST /reports/generate` | `unauthenticated` | `401` | `[401]` | **PASS** |  |
| `GET /projects/{id}/reports` | `unauthenticated` | `401` | `[401]` | **PASS** |  |
| `GET /reports/{id}` | `unauthenticated` | `405` | `[401, 403, 404, 405]` | **PASS** | No standalone GET metadata route; 405 expected |
| `GET /reports/{id}/download` | `unauthenticated` | `401` | `[401]` | **PASS** |  |
| `DELETE /reports/{id}` | `unauthenticated` | `401` | `[401]` | **PASS** |  |
| `POST /reports/generate` | `viewer` | `403` | `[403]` | **PASS** |  |
| `GET /projects/{id}/reports` | `viewer` | `200` | `[200]` | **PASS** |  |
| `GET /reports/{id}` | `viewer` | `405` | `[401, 403, 404, 405]` | **PASS** | No standalone GET metadata route; 405 expected |
| `GET /reports/{id}/download` | `viewer` | `200` | `[200]` | **PASS** | PDF magic verified |
| `DELETE /reports/{id}` | `viewer` | `403` | `[403]` | **PASS** |  |
| `POST /reports/generate` | `tester` | `201` | `[201]` | **PASS** |  |
| `GET /projects/{id}/reports` | `tester` | `200` | `[200]` | **PASS** |  |
| `GET /reports/{id}` | `tester` | `405` | `[401, 403, 404, 405]` | **PASS** | No standalone GET metadata route; 405 expected |
| `GET /reports/{id}/download` | `tester` | `200` | `[200]` | **PASS** | PDF magic verified |
| `DELETE /reports/{id}` | `tester` | `403` | `[403]` | **PASS** |  |
| `POST /reports/generate` | `lead` | `201` | `[201]` | **PASS** |  |
| `GET /projects/{id}/reports` | `lead` | `200` | `[200]` | **PASS** |  |
| `GET /reports/{id}` | `lead` | `405` | `[401, 403, 404, 405]` | **PASS** | No standalone GET metadata route; 405 expected |
| `GET /reports/{id}/download` | `lead` | `200` | `[200]` | **PASS** | PDF magic verified |
| `DELETE /reports/{id}` | `lead` | `204` | `[204]` | **PASS** |  |
| `POST /reports/generate` | `admin` | `201` | `[201]` | **PASS** |  |
| `GET /projects/{id}/reports` | `admin` | `200` | `[200]` | **PASS** |  |
| `GET /reports/{id}` | `admin` | `405` | `[401, 403, 404, 405]` | **PASS** | No standalone GET metadata route; 405 expected |
| `GET /reports/{id}/download` | `admin` | `200` | `[200]` | **PASS** | PDF magic verified |
| `DELETE /reports/{id}` | `admin` | `204` | `[204]` | **PASS** |  |
| `POST /reports/generate` | `other_tenant` | `403` | `[403]` | **PASS** |  |
| `GET /projects/{id}/reports` | `other_tenant` | `403` | `[403]` | **PASS** |  |
| `GET /reports/{id}` | `other_tenant` | `405` | `[401, 403, 404, 405]` | **PASS** | No standalone GET metadata route; 405 expected |
| `GET /reports/{id}/download` | `other_tenant` | `403` | `[403]` | **PASS** |  |
| `GET /reports/{id}/download?token=` | `other_tenant` | `403` | `[403]` | **PASS** | Cross-tenant IDOR via query token |
| `DELETE /reports/{id}` | `other_tenant` | `403` | `[403]` | **PASS** |  |

## 2. Parameter Validation Matrix (New Wave 1c Parameters)

| Case | HTTP Status | Expected | Result |
|---|---:|---|---|
| `oversized_pentester (500 chars)` | `422` | `[422]` | **PASS** |
| `oversized_purpose (10000 chars)` | `422` | `[422]` | **PASS** |
| `wrong_type_pentester (list)` | `422` | `[422]` | **PASS** |
| `wrong_type_severity_filter (str)` | `422` | `[422]` | **PASS** |
| `html_format_rejected` | `422` | `[422]` | **PASS** |
| `markup_payload_rendered_literally` | `201` | `[201]` | **PASS** |

## 3. Throwaway User Deactivation Proof

```text
UPDATE 4
                   email                   | is_active 
-------------------------------------------+-----------
 p9test-h4-lead-8d9b48@pentesa.lab         | f
 p9test-h4-other_tenant-8d9b48@pentesa.lab | f
 p9test-h4-tester-8d9b48@pentesa.lab       | f
 p9test-h4-viewer-8d9b48@pentesa.lab       | f
(4 rows)
```
