# Gate 8 Verification Summary (K1–K7)

- **Timestamp (UTC):** 2026-12-02
- **Evidence Directory:** `docs/audit/evidence/phase9/gate8/`

## K1. Wave 2b Condition Table (C1–C8) & Proxy/Edge Hardening

| Cond | Requirement | Implemented | Evidence (`path:line`) |
|---|---|---|---|
| **C1** | Docker `internal: true` port trap verified + `pentesa-edge` reverse proxy | **YES** | `docs/audit/evidence/phase9/wave2b/c1_docker_internal_ports_test.txt:1-25`, `docker-compose.yml:278-303`, `infrastructure/edge/nginx.conf:1-50` |
| **C2** | `pentesa-api` egress-controlled identically to `pentesa-worker` | **YES** | `docker-compose.yml:59-64,119-124,313-316`, `docs/audit/evidence/phase9/wave2b/ni03_container_l3_isolation.txt:1-28` |
| **C3** | Per-job push allowlist over authenticated control channel; fail closed | **YES** | `services/egress_proxy/proxy.py:210-285`, `services/egress_proxy/client.py:124-184`, `tests/unit/test_ni03_egress_control.py:72-182` |
| **C4** | Block loopback/link-local/RFC1918/IMDS/IPv6/decimal/hex; DNS re-resolve + IP pin; `CONNECT` port restrictions; per-connection time/size limits; per-job rate limits | **YES** | `services/egress_proxy/ip_guard.py:1-189`, `services/egress_proxy/proxy.py:482-635`, `tests/unit/test_gate8_egress_hardening.py:55-120` (`k1_k3_passing_after.txt`) |
| **C5** | Control-plane AI gateway `host:443` only, exact IP pinned (not private-range allowance) | **YES** | `services/egress_proxy/proxy.py:140-156,450-476`, `tests/unit/test_gate8_egress_hardening.py:124-174`, `k2_k3_k4_k5_live.json` (`k3_ai_gateway`) |
| **C6** | Proxy hardened (non-root `10001`, `read_only: true`, `cap_drop: [ALL]`, no `docker.sock`, `256m`/`0.5 CPU`/`100 pids`, healthcheck, `unless-stopped`, digest-pinned `python:3.12-slim-bookworm@sha256:935c...`); edge `nginx:1.27-alpine@sha256:6564...` digest-pinned with update note; Squid comparison in ADR-011 | **YES** | `services/egress_proxy/Dockerfile:1-22`, `docker-compose.yml:232-303`, `docs/audit/adr/ADR-011-egress-control.md:40-50`, `k2_k3_k4_k5_live.json` (`proxy_hardening`) |
| **C7** | `EGRESS_DENIED` per deny, `EGRESS_SUMMARY` aggregated per `(job_id, host)` at job end, JSONL log to evidence storage, chain write latency measured (`5.21 ms/event`) | **YES** | `services/egress_proxy/proxy.py:287-306,337-368`, `apps/api/routers/internal_egress.py:25-58`, `docs/audit/evidence/phase9/wave2b/ni03_live_verification.json:51-61` |
| **C8** | `nuclei` (`-proxy`) and `ffuf` (`-x`) + env forced through proxy; `safe_request()` uses `trust_env=False` (no `NO_PROXY` bypass); no default gateway on `pentesa-internal`; client-side per-hop redirects | **YES** | `integrations/nuclei/runner.py:78-80`, `integrations/ffuf/runner.py:75-77`, `packages/common/http_client.py:30-48`, `services/execution_engine/tools/base.py:125-136` |

## K6. Wave 2b 3x Seeded E2E Precision & Recall Table (`wave2b_3x_e2e_raw.json`)

| Run | Confirmed | GT Core TPs | Unlisted XSS (`/ssti/secure`, J3) | Strict Precision (`GT/Conf`) | Adjudicated Precision (`(GT+J3)/Conf`) | Core Recall (5 bench cases) | 2 False Negatives & Cause |
|---|---:|---:|---:|---:|---:|---:|---|
| **Run 1** (`805eece7`) | 4 | 3 (`/sqli/search`, `/xss/reflect`, `/ssti/render`) | 1 | **75.0%** (3/4) | **100.0%** (4/4) | **60.0%** (3/5) | `/cmd/ping` (mislabeled `CWE-89`), `/ssrf/fetch` (SQLi payload) — `P2-COV-01` |
| **Run 2** (`run2_w5`) | 4 | 3 | 1 | **75.0%** (3/4) | **100.0%** (4/4) | **60.0%** (3/5) | `/cmd/ping`, `/ssrf/fetch` — `P2-COV-01` |
| **Run 3** (`run3_rev`) | 4 | 3 | 1 | **75.0%** (3/4) | **100.0%** (4/4) | **60.0%** (3/5) | `/cmd/ping`, `/ssrf/fetch` — `P2-COV-01` |
