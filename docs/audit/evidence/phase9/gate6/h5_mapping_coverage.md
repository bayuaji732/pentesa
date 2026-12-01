# Gate 6 H5: CWE / WSTG Static Mapping & CVSS v4.0 Vector Coverage Audit

- **Timestamp (UTC):** 2026-12-01T06:01:53.752418+00:00
- **Git SHA:** 3ed05b5653b1c15f9a3335bc3178409202642304
- **Reference Table:** `packages/common/cwe_wstg_references.json` (CWE entries: 10, WSTG entries: 5)
- **CVSS Table:** `packages/common/cvss_vectors.json` (CWE entries: 8, WSTG entries: 9)
- **Scanned Source Roots:** `agents/`, `services/`, `packages/`, `apps/` (`.py` files)

## 1. Coverage Summary Counts

| Taxonomy | Total Emittable Classes | Covered by `cwe_wstg_references.json` | Missing Impact/Refs (`Not provided`) | Covered by `cvss_vectors.json` | Missing CVSS (`Not rated`) |
|---|---:|---:|---:|---:|---:|
| **CWE** | 65 | 9 | 56 | 7 | 58 |
| **WSTG** | 106 | 5 | 101 | 9 | 97 |

## 2. CWE Coverage Matrix

| CWE ID | `cwe_wstg_references.json` | `cvss_vectors.json` | Fallback Rendering | Source Files (sample) |
|---|---|---|---|---|
| `CWE-16` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `agents/validation/validation_agent.py, services/execution_engine/wstg_catalog_data.py` |
| `CWE-20` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-22` | YES | YES | Full coverage | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-74` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-78` | YES | YES | Full coverage | `agents/validation/validation_agent.py, services/execution_engine/wstg_catalog_data.py` |
| `CWE-79` | YES | YES | Full coverage | `agents/validation/validation_agent.py, agents/vulnerability/vuln_agent.py` |
| `CWE-89` | YES | YES | Full coverage | `agents/validation/validation_agent.py, agents/vulnerability/vuln_agent.py` |
| `CWE-90` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-93` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-94` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `agents/validation/validation_agent.py, services/execution_engine/wstg_catalog_data.py` |
| `CWE-97` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-98` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-116` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-134` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-200` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `agents/validation/validation_agent.py, agents/vulnerability/vuln_agent.py` |
| `CWE-204` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-209` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-235` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-269` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-284` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `agents/validation/validation_agent.py, services/execution_engine/wstg_catalog_data.py` |
| `CWE-285` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-287` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-306` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-307` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-312` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-319` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-326` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-327` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-352` | YES | YES | Full coverage | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-353` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-362` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-384` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-400` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-425` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-434` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-444` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-521` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-524` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-530` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-538` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `agents/vulnerability/vuln_agent.py, services/evidence_engine/finding_service.py` |
| `CWE-548` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-552` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-598` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-601` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-611` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-613` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-615` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-639` | YES | YES | Full coverage | `agents/authorization/authz_agent.py, agents/validation/validation_agent.py` |
| `CWE-640` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-643` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-644` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-650` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-693` | YES | NO | CVSS: `Not rated` | `agents/validation/validation_agent.py, agents/wstg/wstg_agent.py` |
| `CWE-732` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-749` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-798` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-799` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-829` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-840` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-918` | YES | YES | Full coverage | `agents/validation/validation_agent.py, services/execution_engine/wstg_catalog_data.py` |
| `CWE-942` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-1004` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-1007` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-1021` | NO | NO | Impact/Ref: `Not provided`; CVSS: `Not rated` | `services/execution_engine/wstg_catalog_data.py` |
| `CWE-1336` | YES | NO | CVSS: `Not rated` | `agents/validation/validation_agent.py, services/execution_engine/wstg_catalog_data.py` |

## 3. WSTG Coverage Summary & Gaps for Human Review

- **Total WSTG IDs in platform catalog/code:** 106
- **Covered directly in `cwe_wstg_references.json` (`wstg` section):** 5 (WSTG-ATHZ-04, WSTG-INPV-01, WSTG-INPV-05, WSTG-INPV-12, WSTG-INPV-19)
- **Missing direct WSTG entries in `cwe_wstg_references.json` (rely on CWE fallback, else `Not provided`):** 101
- **Covered directly in `cvss_vectors.json`:** 9 (WSTG-ATHZ-02, WSTG-ATHZ-04, WSTG-INPV-01, WSTG-INPV-02, WSTG-INPV-04, WSTG-INPV-05, WSTG-INPV-12, WSTG-INPV-19, WSTG-SESS-05)

### CWE Gaps Requiring Human Review (Do Not Invent Entries)

- Missing from `cwe_wstg_references.json` (56): `CWE-16`, `CWE-20`, `CWE-74`, `CWE-90`, `CWE-93`, `CWE-94`, `CWE-97`, `CWE-98`, `CWE-116`, `CWE-134`, `CWE-200`, `CWE-204`, `CWE-209`, `CWE-235`, `CWE-269`, `CWE-284`, `CWE-285`, `CWE-287`, `CWE-306`, `CWE-307`, `CWE-312`, `CWE-319`, `CWE-326`, `CWE-327`, `CWE-353`, `CWE-362`, `CWE-384`, `CWE-400`, `CWE-425`, `CWE-434`, `CWE-444`, `CWE-521`, `CWE-524`, `CWE-530`, `CWE-538`, `CWE-548`, `CWE-552`, `CWE-598`, `CWE-601`, `CWE-611`, `CWE-613`, `CWE-615`, `CWE-640`, `CWE-643`, `CWE-644`, `CWE-650`, `CWE-732`, `CWE-749`, `CWE-798`, `CWE-799`, `CWE-829`, `CWE-840`, `CWE-942`, `CWE-1004`, `CWE-1007`, `CWE-1021`
- Missing from `cvss_vectors.json` (58): `CWE-16`, `CWE-20`, `CWE-74`, `CWE-90`, `CWE-93`, `CWE-94`, `CWE-97`, `CWE-98`, `CWE-116`, `CWE-134`, `CWE-200`, `CWE-204`, `CWE-209`, `CWE-235`, `CWE-269`, `CWE-284`, `CWE-285`, `CWE-287`, `CWE-306`, `CWE-307`, `CWE-312`, `CWE-319`, `CWE-326`, `CWE-327`, `CWE-353`, `CWE-362`, `CWE-384`, `CWE-400`, `CWE-425`, `CWE-434`, `CWE-444`, `CWE-521`, `CWE-524`, `CWE-530`, `CWE-538`, `CWE-548`, `CWE-552`, `CWE-598`, `CWE-601`, `CWE-611`, `CWE-613`, `CWE-615`, `CWE-640`, `CWE-643`, `CWE-644`, `CWE-650`, `CWE-693`, `CWE-732`, `CWE-749`, `CWE-798`, `CWE-799`, `CWE-829`, `CWE-840`, `CWE-942`, `CWE-1004`, `CWE-1007`, `CWE-1021`, `CWE-1336`
