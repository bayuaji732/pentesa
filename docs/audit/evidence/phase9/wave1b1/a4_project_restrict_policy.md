# Architecture & Policy Review: Project Deletion vs Audit Immutability (A4)

> **Document Identifier:** `PENTESA-AUDIT-WAVE1B1-A4-POLICY`  
> **Evaluation Date:** `2026-11-27`  
> **Status:** APPROVED & TESTED  
> **Target Components:** `database/models/audit.py`, `apps/api/routers/projects.py`, `apps/web/src/app/projects/page.tsx`  

---

## 1. Executive Summary

During Wave 1b-i (`DEFECT-AUD-02`), the foreign key on `audit_logs.project_id` was updated to `ON DELETE RESTRICT` (matching `audit_logs.user_id`) to prevent cascading deletions or orphaned relationship mutability from destroying the forensic audit chain.

This review analyzes the impact of `project_id` `RESTRICT` on project lifecycle operations, verifies Web UI and PRD/SRS compatibility, establishes a formal retention policy, and proves enforcement via regression tests.

---

## 2. Technical Audit: `DELETE /projects/{id}` Behavior

| Scenario | Prior Behavior (Pre-Wave 1b) | Current Enforced Behavior (Wave 1b-i) | Verdict |
|---|---|---|:---:|
| **Project WITHOUT Audit Rows** | Hard deleted all child rows (findings, evidence, scans, members) and hard deleted the `Project` row. | Hard deletes all child entities (findings, evidence, executions, scope rules, members) and removes the `Project` row cleanly (`HTTP 204 No Content`). | **PASS** |
| **Project WITH Audit Rows** | Previously executed an active update: `UPDATE audit_logs SET project_id = NULL WHERE project_id = :id`, then hard-deleted the project. This severed the audit trail. | `DELETE /api/v1/projects/{id}` detects existing audit history and immediately rejects the deletion with `HTTP 409 Conflict`: `{"detail": "Cannot delete project with existing audit history; archive project instead."}`. Historical audit rows remain cryptographically intact and linked to `project_id`. | **PASS** |
| **Database-Level Constraint** | `ON DELETE SET NULL` on `audit_logs.project_id` allowed foreign key mutation. | `ON DELETE RESTRICT` on PostgreSQL rejects any direct `DELETE FROM projects WHERE id = :id` with `ForeignKeyViolationError` (`audit_logs_project_id_fkey`). | **PASS** |

---

## 3. Web UI & Client Experience Analysis

1. **Web UI Status Handling (`apps/web/src/app/projects/page.tsx`):**
   - The web console already natively supports the `ARCHIVED` status:
     ```typescript
     if (raw === "COMPLETED" || raw === "ARCHIVED" || raw === "FINISHED") {
       // renders in Completed/Archived engagement tab
     }
     ```
   - Projects in `ARCHIVED` status are hidden from active scanning workflows while remaining accessible in read-only audit views.
2. **Project Archival Support:**
   - Both `PUT /api/v1/projects/{id}` and `PATCH /api/v1/projects/{id}` accept `{"status": "ARCHIVED"}` (authorized for `LEAD` and `ADMIN` roles).
   - Archiving an engagement pauses active scans, prevents new workflow executions, and preserves complete finding and audit evidence.

---

## 4. PRD and SRS Compliance Review

- **SRS §3.2 (Engagement Lifecycle):** Specifies project states `PLANNING`, `ACTIVE`, `PAUSED`, `COMPLETED`, and `ARCHIVED`. Retaining historical engagement artifacts for completed assessments is an explicit compliance mandate.
- **SRS §13 (Audit & Forensics):** Mandates non-repudiation and tamper-evident audit logging. Modifying historical audit rows by setting `project_id = NULL` violates forensic integrity.
- **PRD §5 (Data Governance):** Client assessment records must remain auditable for a minimum retention window; hard-deletion is reserved exclusively for uncommitted drafts or erroneously created empty projects.

---

## 5. Formal Policy: Project Archival vs Hard Deletion

> [!IMPORTANT]
> ### Platform Policy: Engagement Retention and Audit Immutability
> 1. **Audit Immutability Principle:** Audit logs are permanent, immutable records. No database operation or API call may mutate, nullify, or cascade-delete any foreign key reference (`user_id`, `project_id`) on an existing audit log entry.
> 2. **Conditional Hard Deletion:** A project may be hard-deleted via `DELETE /api/v1/projects/{id}` **ONLY IF** it possesses zero historical audit records (e.g. empty projects created during setup or abandoned prior to scan launch).
> 3. **Mandatory Archival for Active Engagements:** Any project that has initiated scans, discovered assets, generated findings, or recorded user approvals **CANNOT BE DELETED**. It must be archived by updating its status to `ARCHIVED` (`PATCH /api/v1/projects/{id}`).
> 4. **API Rejection Semantics:** Attempting to call `DELETE /api/v1/projects/{id}` on an engagement with audit history returns `HTTP 409 Conflict`.

---

## 6. Empirical Verification & Test Evidence

All 5 test cases in `tests/unit/test_defect_aud_02_regression.py` pass:
- `test_cannot_delete_user_with_audit_records`: PASS
- `test_hash_version_compatibility`: PASS
- `test_cannot_delete_project_with_audit_records`: PASS (HTTP 409 Conflict verified)
- `test_can_delete_project_without_audit_records`: PASS (HTTP 204 No Content verified)
- `test_can_archive_project_with_audit_records`: PASS (HTTP 200 OK, `status="ARCHIVED"` verified)
