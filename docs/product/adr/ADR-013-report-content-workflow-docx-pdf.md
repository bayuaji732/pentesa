# ADR-013: Human-in-the-Loop Report Content Workflow and Dual DOCX/PDF Exports

> **Document Identifier:** `ADR-013-REPORT-WORKFLOW-DOCX-PDF`  
> **Status:** `PROPOSED` (Pending User Approval)  
> **Date:** 2026-12-02  
> **Target Wave:** Wave B  
> **Supersedes:** PDF-only pipeline decision in `ADR-008` (`docs/audit/evidence/phase9/wave1c/ADR-008-report-renderer-addendum.md`)

---

## 1. Context & Problem Statement
`ADR-008` established a deterministic ReportLab Platypus (`reportlab==5.1.3`) PDF-only reporting pipeline and retired legacy HTML export (`HTTP 422`). While this achieved 100% geometric fidelity against the corporate template (`docs/assets/Report Pentest (nama aplikasi).docx`), real engagements require:
1. A human review step where pentesters/leads confirm or edit report metadata and per-finding narrative text before final export.
2. An editable **DOCX** deliverable matching the corporate `.docx` template alongside the tamper-evident **PDF** deliverable, without introducing LibreOffice (`>500 MB` container bloat / JVM subprocess risk).

---

## 2. What Changes vs. `ADR-008`
- **Superseded:** The **PDF-only** restriction in `ADR-008` (§4 rationale #4) is superseded. `POST /api/v1/reports/generate` will accept `format="pdf"`, `format="docx"`, or `format="both"` (legacy `"html"` remains retired with `HTTP 422`).
- **Retained from `ADR-008`:** Native ReportLab Platypus (`reportlab==5.1.3`) with bundled OFL fonts (`Carlito`, `Liberation Sans`) remains the PDF renderer; **no LibreOffice** is added; sign-off roles (`Pentester`, `Reviewer 1`, `PIC/PM`, `Reviewer 2`) remain strictly parameterized.
- **Added:**
  1. **Single Canonical Stored Data Model (`report_drafts` + `report_finding_overrides`):** Both DOCX and PDF render from the exact same persisted `ReportDraft` snapshot so content, counts, severities, and sign-off fields cannot diverge between formats.
  2. **DOCX Template Renderer (`python-docx`):** Pure-Python OpenXML population directly from the corporate `.docx` template (`<40 MB` peak RAM, zero subprocesses).
  3. **One Fidelity Scorer per Format:** Existing frozen `benchmark/p7b/score_p7b_fidelity.py` continues to gate PDF fidelity; a new deterministic `score_p7b_docx_fidelity.py` gates DOCX fidelity (A4 geometry, table structure, `#D9D9D9`/`#FFC000` shading, sign-off table, zero unredacted canaries, identical finding text/counts vs. PDF).

---

## 3. Data Model & Workflow
1. **Create/Load Draft (`POST /api/v1/projects/{id}/report-drafts`):** Snapshots confirmed findings (`status='Confirmed'`, `is_simulated=False`), WSTG coverage + policy exclusions (`ADR-012`), and default metadata.
2. **Human Edit Form (`PATCH /api/v1/report-drafts/{draft_id}`):** Allows `LEAD`/`ADMIN` to edit metadata (application name, test period, executive summary, scope summary, sign-off personnel names & roles) and per-finding narrative fields (title, description, business impact, remediation, reproduction notes, reviewer CVSS override) while keeping immutable links to `findings.id` and `evidence.request_hash_sha256`.
3. **Approval & Sign-Off (`POST /api/v1/report-drafts/{draft_id}/approve`):** Records reviewer approval state (`DRAFT` -> `IN_REVIEW` -> `APPROVED`), approver user ID, and UTC timestamp in `AuditLog`.
4. **Dual Export & Secure Download:** Generates DOCX and/or PDF from the approved `ReportDraft`, stores SHA-256 digests, and serves downloads strictly via `Authorization: Bearer` header (`fetch` -> `Blob`), closing `DEFECT-REP-01` (Gate 7 J6 `?token=` query leak).

---

## 4. Security Considerations
- Every human-edited field is passed through `EvidenceRedactor` before saving and before rendering (`DEFECT-REDACT-01`).
- ReportLab renderer retains strict XML/markup escaping (`DEFECT-REP-03`, `test_h3_pdf_markup_injection.py`); `python-docx` renderer escapes XML control characters and neutralizes spreadsheet/macro injection patterns.
- `VIEWER` role may view/download finalized reports only; draft creation, editing, and approval require `LEAD`/`ADMIN`.

---

## 5. Consequences
- **Positive:** Single source of truth for editable DOCX and immutable PDF deliverables; zero LibreOffice overhead; formal human sign-off audit trail.
- **Negative:** Two renderers (`ReportLab` + `python-docx`) must be kept visually aligned via dual fidelity scorers in CI.
