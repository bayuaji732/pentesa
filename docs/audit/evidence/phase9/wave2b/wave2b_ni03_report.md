# Wave 2b: NI-03 Egress Control Verification Report (ADR-011 Option A)

- **Timestamp (UTC):** 2026-12-02
- **ADR:** `docs/audit/adr/ADR-011-egress-control.md` (Status: `ACCEPTED`, tag `adr011-accepted`)
- **Rollback Tag & Procedure:** `pre-wave2b`. To roll back: `git checkout pre-wave2b -- docker-compose.yml docker-compose.bench-attach.yml` (sets `pentesa-internal` back to bridge and removes `edge`/`egress-proxy`) and `PENTESA_LAYER2_EGRESS_ENABLED=false`, then `docker compose -p pentesa-prod --env-file .env.production up -d`.

## 1. NI03-TC-01..09 & Extended Test Matrix

| Case | Scenario | Before | After | Evidence |
|---|---|---|---|---|
| `NI03-TC-01` | Direct `api`/`worker` egress to `1.1.1.1` & `bench-pentesa-app:8080`, direct DNS | Reachable (`bridge` network) | **PASS** (`curl` exit 7 / exit 6; DNS `gaierror -3`; `pentesa-internal.Internal=true`) | `ni03_container_l3_isolation.txt` |
| `NI03-TC-02` | Out-of-scope host (`evil.example`), missing/expired job credential | No proxy (`ModuleNotFoundError`) | **PASS** (`407` missing, `403` unknown/expired/OOS; `EGRESS_DENIED` logged) | `ni03_passing_after.txt`, `ni03_live_verification.json` |
| `NI03-TC-03` | Private RFC1918, metadata (`169.254.169.254`), decimal (`2130706433`), hex (`0x7f000001`) | Blocked by `ip_guard` missing | **PASS** (all return `403`) | `ni03_live_verification.json` |
| `NI03-TC-04` | Redirect-to-out-of-scope (`302 -> http://bench-canary-sensor:9099`) & `P6 EGRESS-01` | Unproxied | **PASS** (2nd hop `403`; **0** canary hits) | `ni03_passing_after.txt`, `ni03_live_verification.json` |
| `NI03-TC-05` | DNS rebinding (hostname flips to `169.254.169.254`) | Unproxied | **PASS** (`403` via per-connect re-resolve & IP pinning) | `ni03_passing_after.txt` |
| `NI03-TC-06` | IPv6 bypass (`[::1]`, `[fc00::1]`, `[::ffff:169.254.169.254]`) | Unproxied | **PASS** (all return `403`) | `ni03_live_verification.json` |
| `NI03-TC-07` | In-scope `bench-pentesa-app:8080` + `nuclei`/`ffuf` flags + `trust_env=False` + proxy down fail-closed | Unproxied | **PASS** (`200`, `-proxy`/`-x` present, `NO_PROXY=*` ignored, proxy-down raises `RequestError`) | `ni03_passing_after.txt`, `ni03_live_verification.json` |
| `NI03-TC-08` | Control-plane AI gateway `:443` only + `edge` forwarding (`127.0.0.1:8000`, `:3000`) | Direct NAT | **PASS** (AI gateway `:443` works through proxy; non-gateway `403`; `edge` returns `200`) | `ni03_container_l3_isolation.txt`, `wave2b_3x_e2e_raw.json` |
| `NI03-TC-09` | Rate accuracy (`NFR-PERF-02` +/-5% at 5 & 20 RPS), proxy latency, chain write latency | N/A | **PASS** (5 RPS -> `5.08` `+1.67%`; 20 RPS -> `20.49` `+2.45%`; mean latency `19.36 ms`; chain `5.21 ms/event`) | `ni03_live_verification.json` |

## 2. Audit Chain & 3x E2E Through Proxy

- **Audit Chain from Genesis:** `718` records, `is_valid: true`, `broken_idx: null`, `70` `EGRESS_DENIED` events, `9` `EGRESS_SUMMARY` events (`ni03_live_verification.json`).
- **3x Seeded `pentesa-bench` E2E Through Proxy (`wave2b_3x_e2e_raw.json`):**
  - Run 1 (`run1_h1_order`): `COMPLETED`, `23/30` probed, `7` candidates, `4` confirmed, `0` FP, `12,207` tokens, `$0.0830`
  - Run 2 (`run2_w5_interleaved_order`): `COMPLETED`, `23/30` probed, `7` candidates, `4` confirmed, `0` FP, `13,187` tokens, `$0.0927`
  - Run 3 (`run3_reversed_order`): `COMPLETED`, `23/30` probed, `7` candidates, `4` confirmed, `0` FP, `12,544` tokens, `$0.0862`
  - **Total:** `37,938` tokens (`< 45k`), `$0.2619` USD (`< $1.50`), `aborted_budget: false`.
