# ADR-008 Addendum: Gate 5 Acceptance & Gate 7 `reportlab==5.1.3` Update

> **Purpose:** Preserves the intentional Gate 5 (`ec4d7d8`, 2026-12-01) and Gate 7 (`a0501e9`, 2026-12-02) updates to `ADR-008-report-renderer.md` without mutating the manifested Wave 1c snapshot.
> **Reason for Addendum:** `docs/audit/evidence/phase9/wave1c/ADR-008-report-renderer.md` is frozen by `docs/audit/evidence/phase9/wave1c/MANIFEST.sha256` (commit `a3fb47a`, SHA-256 `11582a560eb054ae916c590df4e9ba71530dee54a839ac0d3ee780693dff63c5`) and was restored in Gate 9 (A1).
> **Current Status:** `ACCEPTED` (as of Gate 5 `ec4d7d8`; proposed to be superseded by `ADR-013` for dual DOCX+PDF export).

---

## Summary of Post-Manifest Updates Preserved

1. **Status (Gate 5 `ec4d7d8`):** Changed from `PROPOSED` to `ACCEPTED` (2026-12-01).
2. **Decision Scope (Gate 5 `ec4d7d8`):**
   - Adopt Native ReportLab Platypus Engine with bundled `Carlito` (Calibri-metric) and `Liberation Sans` (Arial-metric) TrueType fonts plus OFL licence files under `fonts/`.
   - **PDF-Only Pipeline:** HTML report generation (`render_html()`, `ptes_standard.html`) retired and archived via git tag `pre-html-removal`. `POST /api/v1/reports/generate` accepts only `format="pdf"` (`"html"` returns HTTP 422).
   - **Sign-Off Governance:** Sign-off table uses the exact four corporate roles (`Pentester`, `Reviewer 1`, `PIC/PM`, `Reviewer 2`) sourced strictly from `ReportGenerateRequest` parameters, with blank `TTD` cells and zero hardcoded staff names or generic fallback role titles.
3. **Dependency Pinning & Hardening (Gate 7 `a0501e9`):**
   - `reportlab==5.1.3` pinned in `requirements.txt`, reconciled across host `.venv`, `pentesa-api`, and `pentesa-worker` images, hardened (`rl_config.trustedHosts=[]`, `rl_config.trustedSchemes=[]`), and deployed (advisories not verified online / offline).
