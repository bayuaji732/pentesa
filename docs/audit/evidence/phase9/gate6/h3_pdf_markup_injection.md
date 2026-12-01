# Gate 6 H3: PDF Markup Injection & ReportLab Hardening Report

- **Timestamp (UTC):** 2026-12-01T06:00:00Z
- **Installed `reportlab` Version (Host `.venv`):** `5.1.0`
- **Known Advisories for `reportlab==5.1.0`:** Not verified (offline check not performed; mitigated in depth by disabling all ReportLab URI schemes/hosts and escaping all dynamic text)
- **`rl_config.trustedHosts`:** Before = `None` (all hosts allowed) -> After = `[]` (all remote hosts disabled)
- **`rl_config.trustedSchemes`:** Before = `['file', 'rml', 'data', 'https', 'http', 'ftp']` -> After = `[]` (all URI schemes disabled)
- **Escape Helper:** Single shared `escape_pdf_text()` in `services/reporting_engine/renderer.py:82` used for every dynamic text field reaching `ReportLab Paragraph`
- **External / User Image Sources:** Disabled (`context.logo_path` / `client_logo_url` ignored by renderer; `_resolve_validated_logo_path()` loads ONLY server-configured `PENTESA_REPORT_LOGO_PATH` after rejecting `://`, `..`, non-regular files, non-PNG/JPG extensions, and files > 5 MB)
- **Bonus Defect Caught & Fixed:** `services/evidence_engine/redactor.py:19` (`CANARY_TOKEN_REGEX`) exhibited $O(N^2)$ catastrophic backtracking on 100,000-character alphanumeric strings (>60s hang). Anchored with `\b...\b` -> entire hostile suite completes in `0.76s`.

## Payload Verification Matrix

| Payload / Attack Vector | Target Fields Tested | Before Fix | After Fix | Evidence |
|---|---|---|---|---|
| `<img src="file:///etc/hostname"/>` | Finding title, description, mitigation, POC, project name, scope targets | `rl_config.trustedSchemes` included `'file'`; `xml_escape` only | Rendered literally; `trustedSchemes=[]`; 0 `/Subtype /Image` objects; no local file read | `tests/unit/test_h3_pdf_markup_injection.py:109` (`h3_passing_after.txt`) |
| `<img src="http://bench-canary-sensor:9099/x"/>` | Finding title, description, mitigation, pentester, excluded scope | `rl_config.trustedSchemes` included `'http'`, `trustedHosts=None` | Rendered literally; `trustedHosts=[]`; 0 outbound requests (0 canary hits) | `tests/unit/test_h3_pdf_markup_injection.py:109` (`h3_passing_after.txt`) |
| `<font color="red" size="48">INJECTED_FONT</font>` | Finding description, mitigation, endpoint URL, reviewer_1 | Escaped via `xml_escape` | Rendered literally via `escape_pdf_text` | `tests/unit/test_h3_pdf_markup_injection.py:139` |
| `<a href="http://evil.example/phish">CLICK_HERE</a>` | Finding description, mitigation, affected_parameter, reviewer_2 | Escaped via `xml_escape` | Rendered literally via `escape_pdf_text` | `tests/unit/test_h3_pdf_markup_injection.py:109` |
| `<para>NESTED_PARA</para>`, `<seq id="seq_inj"/>`, unclosed `<b><i><font>` | Report title, description, pic_pm, company | Escaped via `xml_escape` | Rendered literally, zero parser exceptions | `tests/unit/test_h3_pdf_markup_injection.py:140-141` |
| Entities (`&amp; &lt;script&gt; &#x3c;img&#x3e; &bogusentity;`) | Finding description, mitigation, retest_date | Escaped via `xml_escape` | Rendered literally, zero XML entity errors | `tests/unit/test_h3_pdf_markup_injection.py:109` |
| Control (`\x00-\x1f`, `\x7f`) & RTL/Bidi overrides (`\u202e`, `\u2066`) | Finding title, description, project name, application_purpose | **FAIL** (passed through unstripped into PDF stream) | **PASS** (stripped by `_UNSAFE_CTRL_BIDI_RE` in `escape_pdf_text`) | `tests/unit/test_h3_pdf_markup_injection.py:145-147` |
| 100,000-character unbroken strings (`"A" * 100_000`) | All dynamic text fields | **FAIL** (>60s hang in `redactor.py` + unbounded layout/page explosion) | **PASS** (truncated with `...[truncated]`, `splitLongWords=1`, bounded pages, renders in <1s) | `tests/unit/test_h3_pdf_markup_injection.py:128,150` |
| User-supplied `logo_path` / `client_logo_url` | `ReportContext.logo_path` (`secret.txt` / `http://bench-canary-sensor:9099/logo.png`) | **FAIL** (passed directly to `reportlab.platypus.Image`) | **PASS** (ignored; only validated `PENTESA_REPORT_LOGO_PATH` permitted; 0 images embedded) | `tests/unit/test_h3_pdf_markup_injection.py:153-164` |
| Oversized / wrong-type `ReportGenerateRequest` params | `title`, `pentester`, `reviewer_1/2`, `pic_pm`, `company`, `application_purpose`, `application_description_override`, `retest_date`, `executive_summary_override` | **FAIL** (no `max_length` constraints) | **PASS** (`ValidationError` / HTTP 422 enforced in `packages/schemas/report.py`) | `tests/unit/test_h3_pdf_markup_injection.py:167-205` |
