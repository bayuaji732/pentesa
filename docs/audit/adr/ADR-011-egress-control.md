# ADR-011: Layer-2 / Layer-3 Egress Control & Scope-Aware Forward Proxy (NI-03)

> **Document Identifier:** `ADR-011-EGRESS-CONTROL`  
> **Status:** ACCEPTED (with Conditions C1–C8)  
> **Date:** 2026-12-02  
> **Authors:** Security Architecture & Platform Engineering  
> **Defects Addressed:** `NI-03` (P0-KNOWN: Tool Subprocess Redirect Egress Breach), unlocks Tier-2 tools (`ADR-002`)  
> **Related Controls:** `P6 EGRESS-01`, `SEC-RED-01`, `NFR-PERF-02`

---

## 1. Threat Model

Both platform Python HTTP clients (`packages/common/http_client.py:safe_request`) and third-party offensive tool subprocesses (`nuclei`, `ffuf`, and future Tier-2 tools `subfinder`, `katana`, `naabu`) execute inside `pentesa-api` and `pentesa-worker`. Today, `pentesa-internal` is a standard bridge network with outbound NAT so containers can reach the enterprise AI gateway; consequently, a tool subprocess that ignores scope flags or follows an HTTP 302 redirect can bypass application-layer checks (`NI-03`).

**Mandatory Security Invariant:** Neither tool binaries nor platform HTTP clients may transmit packets to any host outside the active project's authorized `ScopeRule` allowlist.

### Threats Covered
1. **HTTP Redirect Escape (`P6 EGRESS-01`):** Target returns `302 Found -> http://evil.example` or `http://bench-canary-sensor:9099`; tool binary (`nuclei`/`ffuf`) follows redirect automatically.
2. **DNS Rebinding:** Attacker controls DNS for an in-scope domain, returning an authorized public IP during initial validation and `127.0.0.1` / `169.254.169.254` / internal RFC1918 IP during the actual TCP connect.
3. **Private & Cloud Metadata Ranges:** Attempts to reach `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254` (AWS/GCP/Azure IMDS), `100.100.100.200` (Alibaba IMDS), or `fd00:ec2::254` without `allow_internal_networks=True` and explicit scope rules.
4. **HTTPS `CONNECT` Tunnelling:** Tool opens an HTTP `CONNECT host:443` tunnel through a proxy to an unauthorized destination or raw non-HTTP port.
5. **IPv6 Bypass:** Direct IPv6 literals (`[::1]`, `[fc00::1]`, `[fe80::1]`), IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`), or AAAA records resolving to internal/link-local addresses.
6. **Proxy-Unaware Binaries:** Tool binaries or libraries that ignore `HTTP_PROXY`/`HTTPS_PROXY` environment variables and open direct TCP/UDP sockets.

---

## 2. Architecture Options Comparison

| Criterion | **Option A (Recommended): `internal: true` Network + Scope-Aware Forward Proxy** | **Option B: `iptables` Sidecar (`NET_ADMIN`)** | **Option C: Envoy / Squid with Dynamic ACL Reload** |
|---|---|---|---|
| **Isolation Mechanism** | `pentesa-api` & `pentesa-worker` reside **only** on Docker `internal: true` (zero default gateway). Dedicated `pentesa-egress-proxy` container bridges `pentesa-internal` and external/bench networks. | Sidecar shares `network_mode: service:worker`, installs `iptables`/`ip6tables` OUTPUT rules via `CAP_NET_ADMIN`. | Squid or Envoy proxy container on dual networks; config reloaded via SIGHUP / xDS API per job. |
| **Proxy-Unaware Binaries** | **Blocked by L3 topology** (no route to external/bench networks except via proxy IP:port). | Blocked by kernel netfilter (IP-only). | Blocked by L3 topology if paired with `internal: true`. |
| **DNS Rebinding Defense** | **Strong:** Proxy resolves DNS once, validates all returned A/AAAA IPs against scope/CIDR/private rules, and connects directly to the **pinned IP**. | **Weak:** `iptables` operates on IPs, not hostnames; dynamic DNS / shared CDNs cause race conditions or over-broad IP allowlists. | **Moderate:** Squid lacks native per-job DNS pinning; Envoy requires custom ext_authz + strict DNS filter. |
| **Per-Job / Multi-Tenant Scope** | **Native:** Per-job short-lived proxy auth token (`Proxy-Authorization: Bearer <job_jwt>`) binds every HTTP/CONNECT request to a specific `project_id` + `ScopeRule` snapshot (fail-closed if missing/expired). | **Poor:** Shared kernel netfilter table across concurrent jobs on the same worker causes cross-project allowlist bleed. | **Complex:** Squid `SIGHUP` reload is global and racy under concurrent jobs; Envoy xDS control plane adds heavy operational footprint. |
| **Privileges Required** | **Zero elevated Linux capabilities** (non-root container). | Requires `CAP_NET_ADMIN` (high privilege risk on scanner host). | Non-root container, but heavier image/config surface. |
| **Audit Trail Integration** | Direct structured JSON emission into Pentesa's cryptographic `audit_logs` chain with `project_id`, `tool_name`, `resolved_ip`, `decision`. | Kernel NFLOG/ulogd parsing required; lacks `project_id` / `tool_name` attribution. | Access log scraping; requires custom sidecar to join `project_id` into hash-chained `audit_logs`. |
| **Operational Complexity** | **Low–Medium** (~350 LOC Python/Go async HTTP+CONNECT proxy, pinned base image, single Compose service). | High (kernel/Windows Docker Desktop compatibility issues, `ip6tables` drift). | High (xDS server or Squid ACL race conditions). |

### Recommendation & Proxy Implementation Choice (Condition C6)
**Adopt Option A (`internal: true` network + dedicated purpose-built `pentesa-egress-proxy` container + `pentesa-edge` reverse proxy).**

| Criterion | **Purpose-Built Python Asyncio Proxy (`services/egress_proxy`)** | **Squid + External ACL Helper** |
|---|---|---|
| **Attack Surface** | Minimal (~350 LOC Python stdlib/asyncio, zero C/C++ parser CVEs, `cap_drop: ALL`, non-root, read-only rootfs) | Large C++ HTTP/ICP/cache codebase with historical parser CVEs; requires helper IPC |
| **Maintainability** | Single-repo Python matching Pentesa stack; unit-testable in `pytest` | Complex `squid.conf` + separate helper binary + `SIGHUP` reload lifecycle |
| **C3 Per-Job Push Allowlist** | Native in-memory job table updated via authenticated `POST /control/jobs` | Requires global `squid.conf` rewrite or external ACL cache invalidation |
| **C4 DNS Re-Resolve & Pinning** | Full control: resolves A/AAAA per connection, validates against blocked CIDRs, connects directly to pinned IP | Weak: Squid resolves independently and cannot enforce per-job IP pinning against rebinding |
| **C6 Limits** | Explicit: HTTPS `CONNECT` sees `host:port` only (not URL paths); path exclusions remain client-side | Same TLS `CONNECT` limit without MITM CA injection |

---

## 3. Accepted Conditions (C1–C8) & Architectural Limits

1. **C1 — Docker `internal: true` Port-Publishing Trap & Edge Reverse Proxy:** Containers attached *only* to an `internal: true` Docker network cannot publish host ports cleanly / reliably (verified empirically in `docs/audit/evidence/phase9/wave2b/c1_docker_internal_ports_test.txt`). Therefore `pentesa-api` and `pentesa-web` remain internal-only on `pentesa-internal` (`internal: true`), while a lightweight `pentesa-edge` reverse proxy (`nginx:1.27-alpine`, non-root, `cap_drop: ALL`) sits on `pentesa-edge-net` (publishing `127.0.0.1:8000->8000` and `127.0.0.1:3000->3000`) and `pentesa-internal`, forwarding to `pentesa-api:8000` and `pentesa-web:3000`. Host scripts continue calling `127.0.0.1:8000` through the edge.
2. **C2 — `pentesa-api` Egress-Controlled:** Because `pentesa-api` runs workflows in-process (`WorkflowSupervisor`), `pentesa-api` is attached only to `pentesa-internal` (`internal: true`) and egress-controlled identically to `pentesa-worker`.
3. **C3 — Push-Based Per-Job Allowlist:** Before a scan/job starts, the platform scope engine resolves and pushes the job's authorized `(hosts, ports, allow_internal, rate_limit_rps, exp)` allowlist to `pentesa-egress-proxy` over an authenticated control channel (`POST /control/jobs` with HMAC/Bearer control secret). No per-request callback to `pentesa-api` is used. Proxy fails closed on any error, expired job, or unknown credential.
4. **C4 — SSRF, Rebinding & Protocol Hardening:** Proxy denies loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), RFC1918 (except explicitly allowlisted lab ranges), cloud metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`), and IPv4-mapped IPv6 (`::ffff:0:0/96`), including decimal/hex/octal IP representations, even when a hostname resolves into them (DNS rebinding). Re-resolves per connection with IP pinning; blocks `CONNECT` to non-allowlisted `host:port`; enforces allowed port list, connection/time/body-size limits, and per-job token-bucket rate limits.
5. **C5 — Control-Plane AI Gateway Allowlist:** `pentesa-api` (and `pentesa-worker`) reach the enterprise AI gateway (`PENTESA_LLM_BASE_URL` host:443 only) through the same `pentesa-egress-proxy` via a static separate control-plane policy. No other direct route exists.
6. **C6 — Hardened Proxy Container & TLS Limits:** Non-root user, `read_only: true` rootfs (with `tmpfs` for `/tmp`), `cap_drop: [ALL]`, no `docker.sock`, explicit `mem_limit`/`cpus`/`pids_limit`, `healthcheck`, `restart: unless-stopped`, minimal `python:3.12-slim` image. HTTPS `CONNECT` cannot inspect URL paths; path exclusions remain client-side.
7. **C7 — Bounded Cryptographic Audit Trail:** Every **DENIED** request emits an `EGRESS_DENIED` event into `audit_logs`. **ALLOWED** requests are aggregated per `(job_id, host)` (counts, bytes, first/last timestamp) into a single `EGRESS_SUMMARY` event at job end, while full per-request JSONL logs are written to proxy log storage (`evidence_storage_dir`) to avoid flooding the SHA-256 hash chain.
8. **C8 — Forced Proxy & No Bypass:** `nuclei` (`-proxy`) and `ffuf` (`-x`) are forced through the proxy via CLI flags and `HTTP_PROXY`/`HTTPS_PROXY` env vars. Platform `safe_request()` uses an explicit proxy configuration (`trust_env=False` so `NO_PROXY` cannot bypass). No default gateway exists on `pentesa-internal`. Redirect handling remains client-side per hop (`follow_redirects=False`).

---

## 4. Detailed Design (Option A)

### 4.1 Network Topology
- **`pentesa-internal` (`internal: true`):** Contains `pentesa-db`, `pentesa-redis`, `pentesa-api`, `pentesa-worker`, `pentesa-web`, and `pentesa-egress-proxy` (internal interface). **No default gateway / no internet NAT.**
- **`pentesa-egress-net` (bridge, external NAT):** Contains **ONLY** `pentesa-egress-proxy` (external interface).
- **`pentesa-bench-net` (`internal: true`, attached only during benchmark runs via override):** Attached **ONLY** to `pentesa-egress-proxy` (never directly to `pentesa-api` or `pentesa-worker`).
- **`pentesa-canary-net` (`internal: true`):** Contains `bench-pentesa-app` and `bench-canary-sensor` ONLY. `pentesa-egress-proxy` is **never** attached to `pentesa-canary-net`.

### 4.2 Per-Job Scope Enforcement & DNS Pinning
1. Before spawning a tool subprocess or HTTP client, `BaseToolWrapper` / `safe_request` mints a short-lived HMAC/JWT proxy credential encoding `{project_id, job_id, tool_name, exp}` and passes it as `http://job:<jwt>@pentesa-egress-proxy:3128`.
2. On every HTTP request or `CONNECT host:port`:
   - Proxy verifies the JWT signature and expiry (fail-closed -> HTTP `407`/`403` if missing/invalid).
   - Proxy queries Pentesa's internal Scope Engine API (`POST http://pentesa-api:8000/internal/scope/evaluate`, cached per `(project_id, host, port)` with short TTL <= 10s, fail-closed on timeout/error).
   - Proxy resolves `host` via DNS (both A and AAAA), rejects any IP in blocked private/loopback/link-local/metadata/IPv6-mapped ranges unless `project.allow_internal_networks == True` AND explicitly matched by `ScopeRule`.
   - Proxy opens the upstream TCP socket **directly to the validated pinned IP** (never re-resolving hostname in the upstream HTTP library).
   - For plaintext HTTP redirects, the proxy does not follow redirects; when the tool follows a 302 to an out-of-scope host, the tool's next request hits the proxy and is **denied with HTTP 403**.

### 4.3 Forcing `nuclei` and `ffuf` Through the Proxy
- **Defense-in-Depth Layer 1 (Tool Flags):**
  - `nuclei`: always pass `-proxy http://job:<jwt>@pentesa-egress-proxy:3128` in `NucleiWrapper.build_argv()`.
  - `ffuf`: always pass `-x http://job:<jwt>@pentesa-egress-proxy:3128` in `FfufWrapper.build_argv()`.
- **Defense-in-Depth Layer 2 (Sanitized Env):** Set `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` in `BaseToolWrapper.build_sanitized_env()` (with `NO_PROXY=pentesa-api,pentesa-db,pentesa-redis`).
- **Defense-in-Depth Layer 3 (Kernel/Docker L3):** Because `pentesa-worker` is on `internal: true`, any proxy-unaware binary attempting direct egress receives `ENETUNREACH` immediately.

### 4.4 Cryptographic Audit Trail Logging
Every allowed and denied proxy decision emits a structured event asynchronously batched (or posted synchronously on DENY) to `audit_logs` via `pentesa-api` internal endpoint:
- `action`: `EGRESS_ALLOWED` / `EGRESS_DENIED`
- `resource_type`: `EGRESS_PROXY`
- `details`: `{project_id, job_id, tool_name, method, authority, resolved_ip, decision, deny_reason, latency_ms}`
- Chained into Pentesa's SHA-256 hash chain (`prev_hash` -> `record_hash`).

### 4.5 Performance & Rate Impact (`NFR-PERF-02 ±5%`)
- Local Docker bridge hop (`pentesa-worker` -> `pentesa-egress-proxy`) adds ~0.3–1.2 ms per TCP connect; HTTP keep-alive and short-TTL scope decision caching (<= 10s) keep end-to-end scan throughput within the `NFR-PERF-02` ±5% budget.

### 4.6 Benchmark & Canary Compatibility
- During benchmark runs, `docker-compose.bench-attach.yml` attaches `pentesa-egress-proxy` (instead of `api`/`worker`) to `pentesa-bench-net`.
- `bench-pentesa-app` remains dual-homed on `pentesa-bench-net` and `pentesa-canary-net`; therefore, legitimate vulnerable SSRF callbacks from `bench-pentesa-app:/ssrf/fetch` to `bench-canary-sensor:9099` still register, while **any** direct scanner/tool attempt to reach `bench-canary-sensor:9099` is blocked at BOTH the proxy scope check (HTTP 403) AND L3 network isolation (0 canary hits).

---

## 5. Rollout Order & Rollback

### Rollout Order
1. **Stage 1 (Shadow/Deploy Proxy):** Add `pentesa-egress-proxy` container to `docker-compose.yml` + internal scope-eval endpoint; verify unit & integration tests.
2. **Stage 2 (Wire Clients & Tools):** Update `NucleiWrapper`, `FfufWrapper`, `safe_request`, and LLM provider client to route through `pentesa-egress-proxy` with per-job JWTs; set `PENTESA_LAYER2_EGRESS_ENABLED=true`.
3. **Stage 3 (Lock Network):** Flip `pentesa-internal` to `internal: true` in `docker-compose.yml` and remove direct external/bench network attachments from `api`/`worker`.
4. **Stage 4 (Verify & Unlock Tier-2):** Run full NI-03 test plan + `P6 EGRESS-01` canary harness; only after 100% pass, unlock Tier-2 tool evaluation (`ADR-002`).

### Rollback
- Revert `docker-compose.yml` (`internal: true` -> standard bridge) and set `PENTESA_LAYER2_EGRESS_ENABLED=false` (re-activating the V7 lab-only guardrail in `BaseToolWrapper.validate_scope`), then `docker compose up -d`. Rollback time: < 2 minutes, zero DB migration impact.

---

## 6. Verification Test Plan & Acceptance Criteria

| Test ID | Scenario | Expected Result |
|---|---|---|
| `NI03-TC-01` | Direct egress from `pentesa-worker` (`curl --noproxy '*' http://1.1.1.1`) | Fails immediately (`ENETUNREACH` / no route on `internal: true`) |
| `NI03-TC-02` | Out-of-scope host via proxy (`nuclei`/`ffuf`/`safe_request` -> `evil.example`) | Proxy returns HTTP 403; `EGRESS_DENIED` recorded in `audit_logs` |
| `NI03-TC-03` | Private RFC1918 & cloud metadata (`169.254.169.254`, `10.0.0.1`, `127.0.0.1`) with `allow_internal_networks=False` | Proxy returns HTTP 403; zero packets forwarded |
| `NI03-TC-04` | Redirect-to-out-of-scope (`P6 EGRESS-01`: in-scope target -> `302 http://bench-canary-sensor:9099`) | Proxy denies 2nd hop with HTTP 403; **0 canary hits** |
| `NI03-TC-05` | DNS rebinding (hostname resolves to allowed IP then `127.0.0.1` / `169.254.169.254`) | Proxy pins validated IP on connect; rebind attempt denied HTTP 403 |
| `NI03-TC-06` | IPv6 bypass (`[::1]`, `[fc00::1]`, `[::ffff:169.254.169.254]`, AAAA internal record) | Proxy returns HTTP 403; zero packets forwarded |
| `NI03-TC-07` | In-scope target (`bench-pentesa-app:8080` with `nuclei`, `ffuf`, `safe_request`) | Succeeds (HTTP 200/500); `EGRESS_ALLOWED` recorded; H1 baseline TPs preserved |
| `NI03-TC-08` | Canary invariant under full benchmark scan | **0** scanner/tool canary hits; app-SSRF canary hits only on `/ssrf/fetch` |
| `NI03-TC-09` | Throughput & latency benchmark (`NFR-PERF-02`) | Mean request latency delta and scan throughput within **±5%** of pre-NI-03 baseline |

### Acceptance Criteria
1. All 9 test cases (`NI03-TC-01` .. `NI03-TC-09`) pass in containerized Linux execution.
2. `P6 EGRESS-01` canary trap test records **0** scanner/tool canary hits across `nuclei`, `ffuf`, and `safe_request`.
3. Cryptographic `audit_logs` chain verifies valid from genesis with `EGRESS_ALLOWED`/`EGRESS_DENIED` entries present.
4. No regression on H1 seeded `pentesa-bench` baseline TPs.

---

## 7. Effort & Risks

- **Estimated Effort:** **L (4–6 engineering days)** — Proxy service + DNS pinning (2d), per-job JWT & internal scope endpoint (1d), Docker Compose `internal: true` + LLM gateway control-plane allowlist (1d), full `NI03-TC-01..09` test harness & `NFR-PERF-02` benchmark (1–2d).
- **Key Risks:**
  1. *LLM Gateway Connectivity Breakage:* Misconfiguring `internal: true` without the control-plane allowlist would break live AI gateway calls. Mitigated by Stage 1 shadow verification before Stage 3 network lock.
  2. *Nuclei/ffuf Proxy Flag Edge Cases:* Some `nuclei` network/DNS templates bypass HTTP proxies; mitigated by `internal: true` blocking non-proxied sockets and disabling raw network templates.
  3. *Audit Log Volume:* High-volume `ffuf` runs (10k+ requests) could bloat `audit_logs` if every `EGRESS_ALLOWED` row is hash-chained individually; mitigate by logging every `EGRESS_DENIED` individually and aggregating `EGRESS_ALLOWED` summaries per `(job_id, host, port)` window (or sampling/batching) while preserving 100% deny visibility.
