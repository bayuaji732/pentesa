# Gate 9 (A1) — Manifest Integrity Reconciliation & `.gitattributes` Enforcement

> **Date:** 2026-12-02  
> **Scope:** Audit all 21 `MANIFEST.sha256` files under `docs/audit/evidence/`, diagnose all 12 failing entries from Phase 10 (`10e_manifest_verify.txt`), restore unintended changes from their manifest-creation commits, preserve intentional doc updates in addendum files, and add `-text` rules in `.gitattributes`.  
> **Post-Fix Result:** **21/21 manifests pass (`435/435` files OK, `0` FAIL)**; plus Gate 9's own `docs/audit/evidence/gate9/MANIFEST.sha256`.

---

## 1. Failing Manifest Entries (Before Gate 9 A1 Fix)

| # | Manifest | File | Original Manifest Hash (SHA-256) | Pre-Fix Disk Hash (SHA-256) | Manifest Commit | Commit That Changed It | Why | Resolution |
|---:|---|---|---|---|---|---|---|---|
| 1 | `docs/audit/evidence/phase3/MANIFEST.sha256` | `docs/audit/evidence/phase3/cost-log.md` | `5c11f3cecb3a99664196b28ef67e25d44c557b60f37eb969b386f298bc910a81` | `f055f6319fad8e6bbbcc8b1cfae10e25f64fbd51d9f50096ffeaee2bd9f86481` | `441dc35` (from `1823e36` CRLF) | `3ae4e2e` (`wave1a`) | Doc edit (appended Wave 1a `GATEWAY-HEALTH-042129` row) | Restored exact bytes from `1823e36` (CRLF matching `441dc35`); preserved Wave 1a row in `docs/audit/evidence/phase3/cost-log-addendum.md`. |
| 2 | `docs/audit/evidence/phase9/wave1b2/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave1b2/b1_cvss_v4_evidence.txt` | `53f7cd3ead50ee42897ad71d90789d0a2c1a4361354b8ab065cdb9d49397f49b` | `7ba7ad38064223e356c1023f1f644008d58eee6cc7596197f714f0f5cb4418f8` | `bcc5764` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show bcc5764:...`; locked with `docs/audit/evidence/** -text` in `.gitattributes`. |
| 3 | `docs/audit/evidence/phase9/wave1b2/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave1b2/b2_dedup_evidence.txt` | `8e1cea35ba48642a4c26d2ec8f5d7ea95f9c683fe5e217e8cbdf34ebdbb6c29c` | `128f536eaa3c109452dd1e534193f819e782bb3df29e7bc46db163b8c0d094c5` | `bcc5764` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show bcc5764:...`; locked in `.gitattributes`. |
| 4 | `docs/audit/evidence/phase9/wave1b2/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave1b2/b3_assignment_evidence.txt` | `4299459f6bdeffea3e4dc60f2d228f7eb2181e253595982c670791fe342e1d78` | `4a9a2d4fd21e67a25adad5c37ec58359ce34fd2ea3c06befabe5a4854fa33d03` | `bcc5764` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show bcc5764:...`; locked in `.gitattributes`. |
| 5 | `docs/audit/evidence/phase9/wave1b2/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave1b2/b4_repro_redirect_evidence.txt` | `ab051b9a55328f5dee9556ea1d18142c49950b7ffda37565f1936c43a10acdf2` | `92c9aa1bdd4028d067f5ffcd310099a786474ee5fec2e192f3e00863c994b946` | `bcc5764` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show bcc5764:...`; locked in `.gitattributes`. |
| 6 | `docs/audit/evidence/phase9/wave1b2/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave1b2/b5_p7_metric_deltas.md` | `29f3898ffa70bf65bd3a73b6f4ab9bad442984768727d32ae530cb3e79ffb522` | `074bcd03d08c6ead79eed2d9c2450eb1de7401eee4691d24daf60183d9a8e24f` | `bcc5764` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show bcc5764:...`; locked in `.gitattributes`. |
| 7 | `docs/audit/evidence/phase9/wave1b2/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave1b2/b5_postgres_migrations_and_stack_evidence.txt` | `bb0b0a106dd6608d17d1831adf0f532a674e9bd13e28e693b1d523f46a6934a6` | `22d855b7af27c2be41fc2922448abb7b0ff62a837a94b3885049602d64c1ee0c` | `bcc5764` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show bcc5764:...`; locked in `.gitattributes`. |
| 8 | `docs/audit/evidence/phase9/wave1c/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave1c/ADR-008-report-renderer.md` | `11582a560eb054ae916c590df4e9ba71530dee54a839ac0d3ee780693dff63c5` | `3c2875ce3d7e1f32ebe19e55aeb0348705f405c98d364ef4b0e5ca53a4ca7bc1` | `a3fb47a` | `ec4d7d8` (Gate 5) & `a0501e9` (Gate 7) | Doc edit (updated ADR-008 to ACCEPTED, Carlito/Liberation Sans, PDF-only, `reportlab==5.1.3`) | Restored byte-exact via `git show a3fb47a:...`; preserved intentional Gate 5 & Gate 7 updates in `docs/audit/evidence/phase9/wave1c/ADR-008-report-renderer-addendum.md`. |
| 9 | `docs/audit/evidence/phase9/wave2a/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave2a/w3_defect_dep01_stop_report.md` | `13fb2f6d8eb64d5fb048ac7e71cf3b02caf1ef526c2446b8cdcb61a4b7910ef0` | `180993c9e1657c0b908f0ac0ef5d87b712672219e3bae3f17dd8a7ae7f30d0ad` | `dbc0a67` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show dbc0a67:...`; locked in `.gitattributes`. |
| 10 | `docs/audit/evidence/phase9/wave2a/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave2a/w5_h1_after.md` | `241411bee4dca5f4e2012d766475b3bd2aac3c2a2c23282d63d3bce647e8b3d8` | `3e4e4ce9312e892379248d889920baea9496dc79cd9b841d94ebdbed0f5f0e1a` | `dbc0a67` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show dbc0a67:...`; locked in `.gitattributes`. |
| 11 | `docs/audit/evidence/phase9/wave2a/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave2a/w5_h1_after_raw.json` | `49570d1c8a70a8c180cff7b99bae393a43ba75cb58c108a5883453454082cd8b` | `8d306fa03ae2919c2b7c94d8960373a9bedab7fb83c4c88133567ce5a049af88` | `dbc0a67` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show dbc0a67:...`; locked in `.gitattributes`. |
| 12 | `docs/audit/evidence/phase9/wave2b/MANIFEST.sha256` | `docs/audit/evidence/phase9/wave2b/wave2b_ni03_report.md` | `5f7509147ebf6420f4f07983e8c75d7c0f06e3a5d3552b0dbb333c78937ff86a` | `8687237c1a032dd3c1946dd308c1f04b60d0ce20076f1a2704624be10e84bb20` | `361d9f7` | Working-tree checkout (CRLF) | CRLF added on Windows checkout (expected LF) | Restored byte-exact via `git show 361d9f7:...`; locked in `.gitattributes`. |

---

## 2. `.gitattributes` Byte-Exact Enforcement

Added to `.gitattributes`:
```gitattributes
benchmark/ground_truth.yaml -text
benchmark/ground_truth_*.yaml -text
docs/audit/evidence/** -text
```
