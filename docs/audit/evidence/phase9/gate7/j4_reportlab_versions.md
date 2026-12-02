# Gate 7 J4: ReportLab Version Reconciliation

- **Timestamp (UTC):** 2026-12-02
- **Security Advisories:** Advisories not verified (offline). Mitigated in depth by `rl_config.trustedHosts = []`, `rl_config.trustedSchemes = []`, `escape_pdf_text()`, and server-only validated logo path (Gate 6 H3).

## Version Reconciliation Table

| Location | Before | After | Path / Verification |
|---|---|---|---|
| `requirements.txt` | `reportlab>=4.1.0` (unpinned floor) | `reportlab==5.1.3` (pinned) | `requirements.txt:26` |
| `uv.lock` | Not listed (installed from `requirements.txt`) | Not listed (`requirements.txt` authoritative) | `uv.lock` |
| Host `.venv` | `5.1.0` (reported in Gate 6 H3) | `5.1.3` | `.venv\Scripts\python.exe -c "import reportlab; print(reportlab.__version__)"` |
| `pentesa-api` image | `5.1.3` | `5.1.3` | `docker exec pentesa-api python -c "import reportlab; print(reportlab.__version__)"` |
| `pentesa-worker` image | `5.1.3` | `5.1.3` | `docker exec pentesa-worker python -c "import reportlab; print(reportlab.__version__)"` |
| `ADR-008-report-renderer.md` | `5.1.2` (stale; prompt noted 5.1.1 vs H3 5.1.0) | `5.1.3` | `docs/audit/evidence/phase9/wave1c/ADR-008-report-renderer.md:27,56` |
