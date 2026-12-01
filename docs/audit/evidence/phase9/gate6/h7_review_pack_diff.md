# Gate 6 H7: Review Pack & Visible Differences vs Reference Template

- **Sample Directory:** `docs/audit/evidence/phase9/wave1c/samples/`
- **Sample Data Hygiene:** 100% synthetic (`Sample Target Web Application`, `Assessor One`, `Reviewer Alpha/Beta`, `Coordinator Gamma`, `Example Security Lab`, `http://target-app.example.lab:8080`) — zero real staff names, zero real client branding.
- **Generated Deliverables (4 PDFs + 12 Page PNGs at 150 DPI):**
  - `with_findings.pdf` (`with_findings_page1.png` .. `with_findings_page3.png`) — 2 confirmed findings (Critical SQLi, Medium XSS), full metadata.
  - `zero_findings.pdf` (`zero_findings_page1.png` .. `zero_findings_page2.png`) — 0 confirmed findings, bounded coverage disclaimer.
  - `with_candidates.pdf` (`with_candidates_page1.png` .. `with_candidates_page4.png`) — 2 confirmed findings + separate `Unverified candidates` appendix page.
  - `missing_human_fields.pdf` (`missing_human_fields_page1.png` .. `missing_human_fields_page3.png`) — omitted pentester/company/purpose -> red `DRAFT — PENDING HUMAN METADATA` banner + `Not provided` / `-` placeholders.

## Visible Differences vs Reference Template (`docs/assets/Report Pentest (nama aplikasi).pdf`)

| Area | Reference Template | Generated ReportLab PDF | Classification | Rationale |
|---|---|---|---|---|
| **Cover Page Logo** | Embedded corporate logo banner (`Picture1.png`, 120 × 44.4 mm) | Blank vertical spacer unless server-configured `PENTESA_REPORT_LOGO_PATH` is set | **Intended Deviation** | ADR-008 & H3: never hard-code third-party branding; only validated server env logo path allowed |
| **Cover / Header DRAFT Marker** | Only top-left `Confidential` | Top-left `Confidential` + top-right red `DRAFT — PENDING HUMAN METADATA` when human sign-off fields are missing | **Intended Deviation** | Prevents shipping incomplete reports with fabricated/default staff names |
| **Sign-Off Staff Names** | Pre-filled example staff/company names | Caller-supplied metadata or `-` (TTD column always blank) | **Intended Deviation** | PII hygiene — never emit template staff names as defaults |
| **Font Family** | Microsoft Calibri & Arial | Bundled metric-compatible open-source `Carlito` (Calibri-metric) & `Liberation Sans` (Arial-metric), embedded subsets | **Intended Deviation** | Licensing/portability on Linux containers (`fonts/` bundled in Wave 1c B1) |
| **CVSS v4.0 Source Badge** | `(CVSS:4.0/...)` only | `(CVSS:4.0/...) [ESTIMATED]` or `[REVIEWED]` (or `(Not rated)` when unmapped) | **Intended Deviation** | Wave 1b-ii / ADR-009 provenance transparency |
| **Scope of Work Disclosures** | Target list only | Adds `Coverage and limitations` (% WSTG catalog coverage) and `Automation disclosure` paragraphs | **Intended Deviation** | Audit truthfulness (prevents overstating coverage or implying manual-only test) |
| **Zero-Findings Summary Row** | Template only shows populated findings | Single neutral row stating no confirmed findings within tested scope + coverage % | **Intended Deviation** | Prevents misleading "0 risk / 100% secure" posture claims (`P7B-TC-EMPTY-01`) |
| **Unverified Candidates Page** | Not present in template | Optional final page `Unverified candidates` only when candidates exist | **Intended Deviation** | Strict separation of confirmed findings vs unverified automated candidates (`P7B-TC-CAND-01`) |
| **POC Section** | Manual screenshots + narrative steps | Redacted `curl` command in `#F1F5F9` Courier code block + numbered reproduction steps | **Intended Deviation** | Automated forensic evidence pipeline with secret redaction (`P7B-TC-REDACT-01`) |
| **Finding Endpoint Line** | Plain URL list | Includes HTTP method, affected parameter, and `[occurrences: N]` count | **Minor Visual Difference** | Surfaces deduplication count from Wave 1b-ii |
| **Severity Palette** | High `#FFC000` amber only in template | Full 5-tier palette: Critical `#C00000` (white text), High `#FFC000`, Medium `#FFE699`, Low `#D9E1F2`, Info `#EDEDED` | **Intended Extension** | Consistent visual hierarchy across all CVSS v4.0 severities |
| **Detail Vulnerability Banner Font Size** | 12.0 pt Bold (`1C-template-analysis.md:123`) | 13.0 pt Bold (`renderer.py:210`) | **Minor Visual Difference** | 1 pt larger banner heading; passes all P7B checks |
