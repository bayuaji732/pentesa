# Pentesa Architecture (Simplified)

Pentesa is a self-hosted, AI-assisted web penetration testing platform. A security engineer defines an authorized scope, the platform discovers the attack surface, runs deterministic tools plus LLM-guided agents, validates findings, and produces a PTES-style report.

> **Source of truth:** `docs/audit/10-improvement-roadmap.md` (Docs-Sync Backlog, code-verified, audit dated 2026-11-23), `docs/audit/evidence/hygiene/inventory.md`, `README.md`, `docs/22-production-deployment-guide.md`, `docker-compose.sec.yml`.
> The original spec docs (`docs/01`–`docs/04`, `docs/09`, `docs/18`) are **out of sync** with the code and are not used where they conflict.
> Legend: solid = implemented per audit; dashed = planned (Phase 9) or unverified.

---

## 1. System Context

```mermaid
flowchart LR
    User([Security Engineer])
    P["Pentesa Platform<br/>(self-hosted)"]
    Target[(Authorized Target Web App)]
    LLM[["LLM Provider<br/>(LiteLLM-configurable)"]]

    User <-->|HTTPS / WebSocket| P
    P -->|Scope-checked HTTP/S| Target
    P <-->|Prompts / reasoning| LLM
```

---

## 2. Containers (Deployment)

Five containers on one Docker network, plus volumes for reports and evidence.

```mermaid
flowchart TB
    Browser([Browser])

    subgraph Host["Docker Host: pentesa-internal network"]
        Web["pentesa-web<br/>Next.js 14 :3000"]
        API["pentesa-api<br/>FastAPI :8000<br/>(runs scan workflows in-process today)"]
        Worker["pentesa-worker<br/>custom async polling loop"]
        DB[("pentesa-db<br/>PostgreSQL 16")]
        Redis[("pentesa-redis<br/>Redis 7")]
        VolR[/"reports volume"/]
        VolE[/"evidence volume"/]
    end

    Target[(Authorized Target)]
    LLM[["LLM Provider"]]

    Browser --> Web
    Web -->|Internal proxy| API
    Browser -.->|REST / WebSocket| API
    API --> DB
    API --> Redis
    Worker --> DB
    Worker --> Redis
    API -.-> VolR
    API -.-> VolE
    Worker -.-> VolR
    Worker -.-> VolE
    API -->|Scope guard| Target
    Worker -->|Scope guard| Target
    API <--> LLM
    Worker <--> LLM
```

- There is **no Celery**: the worker is a custom async loop (`services/execution_engine/worker.py`).
- Scan execution currently lives in the API process (`_ACTIVE_WORKFLOW_TASKS`). Moving it to a Redis queue consumer is **planned** (roadmap Wave 3, ADR-001).
- Nginx and a separate egress-proxy container are **not** in the production compose. Unverified, see Open Questions.

---

## 3. Internal Modules

```mermaid
flowchart LR
    API["apps/api<br/>FastAPI routers"] --> Scope["services/scope_engine<br/>scope + anti-rebinding"]
    API --> Sup["services/orchestrator/supervisor.py<br/>WorkflowSupervisor (custom DAG)"]
    API --> Report["services/reporting_engine<br/>ReportLab PDF / HTML"]

    Sup --> Agents["7 sequential agents"]
    Agents <--> LLM[["LLM"]]
    Agents --> Disc["services/discovery_engine<br/>Python httpx + BeautifulSoup4"]
    Agents --> Exec["services/execution_engine<br/>subprocess runner + worker"]
    Exec --> Tools["integrations/<br/>nuclei, ffuf"]
    Exec --> Scope
    Agents --> Evid["services/evidence_engine<br/>SHA-256 hashing"]

    Sup --> DB[("PostgreSQL")]
    Evid --> DB
    Report --> DB

    Common["packages/common<br/>config, security, audit log"] -.-> API
    Common -.-> Sup
    CB["execution_engine/circuit_breaker.py<br/>PLANNED"] -.-> Exec
```

| Module | Job | Status |
|---|---|---|
| `apps/api` | REST + WebSocket API, auth | Implemented |
| `apps/web` | Next.js 14 console | Implemented |
| `services/scope_engine` | Scope enforcement, RFC1918 / DNS-rebinding defense | Implemented |
| `services/orchestrator/supervisor.py` | `WorkflowSupervisor`: custom sequential DAG over 7 agents | Implemented |
| `services/discovery_engine` | Crawl and endpoint discovery using Python `httpx` + `BeautifulSoup4` | Implemented |
| `integrations/nuclei`, `integrations/ffuf` | CLI wrappers | Implemented |
| `services/execution_engine/worker.py` | Async polling worker | Implemented |
| `services/execution_engine/circuit_breaker.py` | Circuit breaker (15% / 30s per ADR-003) | **Not implemented** |
| `services/evidence_engine` | Evidence collection and hashing | Implemented |
| `services/reporting_engine/renderer.py` | PDF via ReportLab | Implemented |
| `packages/common` | bcrypt (cost 12), config, audit log | Implemented |

---

## 4. Assessment Lifecycle

```mermaid
flowchart TD
    A[Create project] --> B[Define authorized scope]
    B --> C{Scope valid?}
    C -- No --> B
    C -- Yes --> D[Start workflow: WorkflowSupervisor]
    D --> E[Discovery: crawl, endpoints, params]
    E --> F[WSTG-mapped test plan]
    F --> G[Agents run nuclei / ffuf / custom checks]
    G --> H[Candidate findings]
    H --> I[Validation / false-positive handling]
    I --> J[Store finding + evidence hash]
    J --> K[Generate report]
    K --> L[View in web console]
```

Every outbound request passes the scope guard. Exact agent order and human-approval gates are **not verified here**; see `docs/audit/06-agent-evaluation.md` and `docs/audit/evidence/phase5/5A-agent-inventory.md`.

---

## Known Gaps (from audit)

- No circuit breaker (`P2-REL-01`).
- Scan jobs are not durable. In-memory tasks are lost if the API restarts (`DEFECT-REL-01`, Wave 3).
- No `/auth/logout` or token revocation. Access tokens last 60 minutes, not the 15 the docs claim.
- `katana`, `subfinder`, `httpx` CLI wrappers do not exist. Discovery uses Python libraries.
- Report template `ptes_standard.html` wrongly says "governed by LangGraph" (`DEFECT-REP-02`).

## Open Questions

1. LLM provider: `docker-compose.sec.yml` defaults to LiteLLM, while `docs/03` says Ollama. Confirm which is current.
2. Nginx / egress-proxy: described in `docs/03`, absent from compose. Check the audit's network-egress findings in `docs/audit/07-security-assessment.md`.
3. Agent names and order: see `5A-agent-inventory.md`, not summarized here.
4. Audit is dated 2026-11-23. Phase 9 Waves 0–2 may have changed things since.
