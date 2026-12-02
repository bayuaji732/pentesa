# Gate 9 (A2) — Phase 10 Baseline Regression Diagnosis (`DEFECT-TOOL-01`)

> **Date:** 2026-12-02  
> **Scope:** Diagnose (do NOT fix) why Phase 3 `nuclei` + `ffuf` baselines produced raw findings (`2/7/24/19/4673`) while the Phase 10 final baseline run (`docs/audit/evidence/phase10/baseline/baseline_summary.json`) produced `0` findings in ~91s per target.  
> **Defect Registered:** `DEFECT-TOOL-01` (P1) in `docs/audit/03-defect-register.md`. Fix deferred to Backlog Wave A.  
> **Raw Evidence:** `docs/audit/evidence/gate9/a2_worker_proxy_raw.json`, `docs/audit/evidence/gate9/a2_scratch_direct_raw.json`.

---

## 1. Experimental Matrix: `pentesa-worker` (Proxy + Limits) vs. Scratch Container (Direct + No Limits)

Target: `http://bench-pentesa-app:8080`. Binaries in `pentesa-prod-worker`: `nuclei v3.3.7`, `ffuf v2.1.0`. Assets: `/opt/nuclei-templates` (**4,410** `.yaml` templates), `/opt/wordlists/common.txt` (**4,751** lines), `/opt/wordlists/common_paths.txt` (**175** lines).

| Experiment | Environment | Exit Code | Runtime (s) | Stdout (bytes / lines) | Stderr Summary | Peak `docker stats` (Worker) | Findings |
|---|---|:---:|:---:|:---:|---|---|:---:|
| **Nuclei exact wrapper argv (90s)** | `pentesa-worker` + proxy (`pids_limit=200`, `mem=1024m`) | `124` (TIMEOUT) | `90.07` | `0` / `0` | `0` bytes (`-silent`) | **891.1 MiB / 1 GiB (87.02%)**, **110 / 200 PIDs** | **0** |
| **Nuclei exact wrapper argv (90s)** | Scratch container on `pentesa-bench-net` (no proxy, no limits) | `124` (TIMEOUT) | `90.07` | `0` / `0` | `0` bytes (`-silent`) | Unconstrained | **0** |
| **Nuclei verbose `-v` (15s)** | `pentesa-worker` + proxy | `124` (TIMEOUT) | `15.03` | `0` / `0` | `0` bytes (still parsing 4,410 YAML templates at 15s) | 891.1 MiB / 110 PIDs | **0** |
| **Nuclei verbose `-v` (15s)** | Scratch container (direct) | `124` (TIMEOUT) | `15.01` | `0` / `0` | `0` bytes (still parsing 4,410 YAML templates at 15s) | Unconstrained | **0** |
| **Nuclei single template `exposure.yaml` (15s)** | `pentesa-worker` + proxy | `0` (SUCCESS) | `0.27` | `0` / `0` | Loaded 1 template, sent 3 HTTP requests via proxy to `bench-pentesa-app:8080` (`ALLOWED`, pinned `172.19.0.2`) | Idle ~160 MiB / 1 PID | 0 (no `/.env` on bench) |
| **Nuclei single template `exposure.yaml` (15s)** | Scratch container (direct) | `0` (SUCCESS) | `0.13` | `0` / `0` | Loaded 1 template, sent 3 HTTP requests directly | Unconstrained | 0 |
| **ffuf exact wrapper argv (`common.txt`, 90s)** | `pentesa-worker` + proxy | `124` (TIMEOUT) | `90.12` | `0` / `0` | `Caught keyboard interrupt (Ctrl-C)` | **283.6 MiB / 1 GiB (27.69%)**, **14 / 200 PIDs** | **0** |
| **ffuf exact wrapper argv (`common.txt`, 90s)** | Scratch container (direct) | `124` (TIMEOUT) | `90.07` | `0` / `0` | `Caught keyboard interrupt (Ctrl-C)` | Unconstrained | **0** |
| **ffuf quick wordlist (`common_paths.txt`, 20s)** | `pentesa-worker` + proxy | `0` (SUCCESS) | `8.80` | `608` / `2` | Clean completion via proxy (`ALLOWED`) | ~284 MiB / 14 PIDs | **2** (`/docs`, `/healthz`) |
| **ffuf quick wordlist (`common_paths.txt`, 20s)** | Scratch container (direct) | `0` (SUCCESS) | `8.81` | `606` / `2` | Clean completion | Unconstrained | **2** (`/docs`, `/healthz`) |

---

## 2. Root-Cause Table

| Dimension Checked | Observed Behavior (Evidence) | Contributes to 0 Findings? | Root Cause Detail |
|---|---|:---:|---|
| **90 s Deadline vs. Default Asset Size & Rate Limit** | `nuclei` loads **4,410** templates at `-rate-limit 20` (>220s min + >15s parse overhead); `ffuf` loads `/opt/wordlists/common.txt` (**4,751** lines) at `-rate 20` (**237.6s** min). Both hit `exit_code=124` at 90s in **both** `pentesa-worker` and unconstrained scratch container. | **PRIMARY (YES)** | Default wrapper configurations (`integrations/nuclei/runner.py:37,64`, `integrations/ffuf/runner.py:11,57`) are mathematically impossible to finish within a 90s subprocess budget. |
| **Stdout Loss on `asyncio.wait_for(proc.communicate())` Timeout** | In `/opt/wordlists/common.txt`, `docs` is at line **1,533** (~76.7s at 20 rps), so `ffuf` matched `/docs` before 90s, yet `stdout_len = 0` on timeout in both worker and scratch runs. | **PRIMARY (YES)** | `services/execution_engine/tools/base.py:233-236` calls `asyncio.wait_for(proc.communicate(), timeout=...)`. On `TimeoutError`, Python cancels `communicate()`, discarding all bytes already buffered from the stdout pipe; `_terminate_process_group()` then reads an empty pipe, returning 0 partial findings. |
| **Memory & PID Pressure (`pids_limit: 200`, `mem_limit: 1024m`)** | `nuclei` loading 4,410 templates jumped `pentesa-worker` from `159.7 MiB / 1 PID` idle to **891.1 MiB / 1024 MiB (87.02%)** and **110 / 200 PIDs** (`docker stats`). Running concurrently with an active API/workflow process on `pentesa-api` (`pids_limit: 200`) triggers Go thread exhaustion (`have 192 already; errno=11`, observed in Phase 10). | **CONTRIBUTING (HIGH RISK)** | Unbounded Go runtime threads (`GOMAXPROCS` unset in `build_sanitized_env()`) and full 4,410-template compile footprint push containers near OOM (87%) and PID exhaustion under concurrency. |
| **Pinned `nuclei` v3.3.7 Proxy Flag Support** | `nuclei -h` confirms `-p, -proxy string[]`, `-duc`, `-dr`, `-no-interactsh`, `-jsonl` are all supported; single-template run printed `[VER] Using http://job:<REDACTED>@egress-proxy:3128 as proxy server` and succeeded in `0.27s`. | **NO (supported)** | Flag syntax `-proxy` is valid in `nuclei v3.3.7`, and `-x` is valid in `ffuf v2.1.0`. |
| **DNS Resolution Through Proxy** | `getent hosts bench-pentesa-app` inside `pentesa-worker` fails (`DNS_FAIL_BENCH`, expected on `pentesa-internal`), while `egress-proxy` resolves (`172.18.0.4`). Both `nuclei` (single template) and `ffuf` (`common_paths.txt`) successfully reached `http://bench-pentesa-app:8080` through `egress-proxy:3128`, which resolved and pinned `172.19.0.2` (`2,990 ALLOWED` proxy log entries). | **NO (works via proxy)** | HTTP proxy mode delegates target DNS resolution to `pentesa-egress-proxy` cleanly for standard HTTP requests. |
| **Out-of-Allowlist Hosts & Proxy-Auth Drops in Nuclei Templates** | `egress_proxy.jsonl` logged **100 DENIED (403)** entries during the 90s nuclei run: (a) templates attempted `CONNECT login.microsoftonline.com:443` (`host 'login.microsoftonline.com' not in job allowlist`), and (b) ~98 `CONNECT bench-pentesa-app:8080` requests arrived without `Proxy-Authorization` (`reason: unknown job proxy credential`). `-duc` and `-no-interactsh` suppressed update checks and Interactsh OAST, but raw/third-party templates in `/opt/nuclei-templates` still target external hosts or drop proxy creds on raw CONNECT. | **CONTRIBUTING (SECONDARY)** | Loading all 4,410 unfiltered templates triggers external-host template probes (correctly blocked by `pentesa-egress-proxy`) and raw-socket/CONNECT proxy-credential drops. |

---

## 3. Why the Positive-Control Unit Tests Pass While the Real Baseline Fails

`tests/unit/test_tool_catchall_and_soft404.py:107-190` (`test_nuclei_positive_control_and_suppression` and `test_ffuf_positive_control_and_suppression`) pass 100% in CI/container suites because they bypass every condition that breaks the real baseline:
1. **Tiny explicit asset overrides instead of defaults:** Nuclei test passes `template_path="/opt/nuclei-templates/exposure.yaml"` (**1 template**, 0.13s–0.27s) instead of default `/opt/nuclei-templates` (**4,410 templates**, >220s, 891 MiB RAM); ffuf test passes `wordlist="/opt/wordlists/common_paths.txt"` (**175 lines**, 8.8s) instead of default `/opt/wordlists/common.txt` (**4,751 lines**, 237.6s).
2. **Never triggers timeout:** Because both unit tests finish in <10s (vs. 20s timeout), the `asyncio.wait_for(proc.communicate())` partial-stdout-loss bug (`base.py:233-236`) is never exercised.
3. **Proxy bypassed in `PENTESA_ENV=test`:** `BaseToolWrapper.execute()` (`base.py:194-200`) sets `require_proxy = False` when `PENTESA_ENV=test`, and tests target `127.0.0.1:<ephemeral_port>` directly without `pentesa-egress-proxy`.
4. **No container resource limits in unit test runner:** `docker run --rm ... pentesa-prod-worker pytest` runs without `pids_limit: 200` or `mem_limit: 1024m`.
