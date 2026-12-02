# Gate 9 (A6) — Approved Purge & Audit-Closure Verification Proof

> **Date:** 2026-12-02  
> **Decision Applied:** History **Option A** (no history rewrite; user makes remote private).  
> **Tag:** `audit-closed`

---

## 1. Purge Actions Executed (Strict Compliance with Conditions)

| Category | Item | Action Taken | Status |
|---|---|---|---|
| **Git History** | `origin` / `main` | **Option A:** No history rewrite; all 55+ audit tags preserved. | **Verified** |
| **RETIRED Tracked** | `docker-compose.sec.yml` (`P3-INFRA-02`) | `git rm` (0 manifest references). | **Removed** |
| **RETIRED Tracked** | `infrastructure/docker-compose.prod.yml` (`COMP-STALE-01`) | `git rm` (0 manifest references). | **Removed** |
| **RETIRED Untracked** | `.scratch/`, `pentesa.db`, `test_pentesa.db` | Deleted locally (0 manifest references). | **Removed** |
| **RETAINED Lab Assets** | `benchmark/docker-compose.bench.yml`, `docker-compose.bench-attach.yml`, bench images | Kept intact. | **Verified** |
| **PROTECTED Secrets** | `.env.production` | Untouched, gitignored, present (`Test-Path == True`). | **Verified** |
| **Bench Containers** | 12 containers (`bench-pentesa-app`, `bench-canary-sensor`, `bench-juiceshop`, `bench-dvwa`, `bench-webgoat`, `bench-crapi-*`) | Stopped via `docker stop` ONLY (`Exited`). **No** volume prune, **no** system prune. | **Stopped** |
| **Prod Stack & Volumes** | 7 containers (`pentesa-api`, `pentesa-worker`, `pentesa-web`, `pentesa-db`, `pentesa-redis`, `pentesa-egress-proxy`, `pentesa-edge`) + named volumes | Running & healthy (`http://127.0.0.1:8000/healthz` HTTP 200, `http://127.0.0.1:3000/login` HTTP 200); volumes untouched. | **Verified** |
| **Documentation** | `ENVIRONMENTS.md` | Updated §3.1 and §5 to reflect Gate 9 A6 purge and Option A closure. | **Updated** |

---

## 2. Post-Purge Verification

- **Manifests (`GNU sha256sum -c`):** **22/22** manifests pass (**443/443** files OK, **0** FAIL).
- **Product Unit Suite (Host `.venv`, post-purge):** `345 passed, 2 skipped, 1 failed` (`test_w1_redirect_loop_respects_time_budget_and_hop_limit` 0.07s timing jitter under load); isolated rerun `tests/unit/test_w1_http_client_limits.py`: **6 passed in 1.99s**. (Container suite Phase 10E record: `347 passed, 1 failed under load; isolated rerun 5 passed`, `P3-TEST-02`.)
- **Working Tree:** `git status` clean prior to `audit-closed` tag.
