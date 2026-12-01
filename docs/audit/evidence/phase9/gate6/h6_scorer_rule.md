# Gate 6 H6: Frozen P7B Fidelity Scorer Pass Rule & N/A Handling

- **Scorer File (Frozen at tag `p7b-scorer-frozen`):** `benchmark/p7b/score_p7b_template.py` (unmodified)
- **Pass Threshold (`benchmark/p7b/score_p7b_template.py:314-316`):**
  ```python
  score_pct = (results["checks_passed"] / results["checks_total"]) * 100.0 if results["checks_total"] else 0.0
  results["score_pct"] = round(score_pct, 1)
  results["status"] = "PASSED" if score_pct >= 80.0 else "FAILED"
  ```
- **N/A Handling (`benchmark/p7b/score_p7b_template.py:299-311`):**
  - The frozen scorer does **not** implement an `N/A` status or conditional check skipping. All 15 checks are evaluated unconditionally and contribute equally (`1/15 = 6.67%`) to `checks_total`.
  - Specifically, check #12 (`P7B-TC-CVSS4-01`, lines 299-311) executes `re.findall(r"CVSS:4\.0\/[A-Z0-9\:\/]+", norm_text)` and requires all 11 base CVSS v4.0 metrics (`AV:`, `AC:`, `AT:`, `PR:`, `UI:`, `VC:`, `VI:`, `VA:`, `SC:`, `SI:`, `SA:`).
  - On a valid **zero-findings** report, no vulnerability detail blocks or CVSS vectors exist, so `P7B-TC-CVSS4-01` fails (`passed=False`, `"No CVSS v4.0 vector found"`).
  - Because the remaining 14 structural, geometry, font, color, order, table, redaction, extractability, and empty-report neutrality checks all pass, the score is `14 / 15 = 93.3%`, which satisfies `score_pct >= 80.0%` and produces `status = "PASSED"`.
- **Disposition:** Documented only; frozen scorer (`benchmark/p7b/score_p7b_template.py`) was **not** modified.
