# Master Benchmark LLM Token & Cost Telemetry Ledger

> **Scope:** Comprehensive audit accounting across all benchmark phases (Phase 2, Phase 3, Phase 3B, Phase 4, Phase 4 Rerun, Phase 5, Phase 6, Phase 6B, Phase 7, and Phase 8).  
> **LLM Gateway Provider:** LiteLLM Enterprise Gateway (`https://uat-ai-gateway.siloamhospitals.com/v1/`)  
> **Production Model:** `azure/gpt-5.6-terra-dev-gtw` (Mock mode used during Phase 8 plumbing/concurrency).  
> **Pricing Formula:** $2.50 / 1M prompt tokens, $10.00 / 1M completion tokens (effective average ~$6.00-$8.00 / 1M tokens depending on completion ratio).

---

## 1. Consolidated Ledger by Phase

| Phase | Evaluation Scope | Primary LLM Mode | Authorized Budget Cap | Tokens Consumed | Incurred Cost (USD) | Budget Share Used | Status |
|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Phase 2** | Architecture & Agent Handoffs | Live Gateway | $5.00 / 100,000 | 15,664 | $0.1221 | 2.44% | COMPLETED |
| **Phase 3 & 3B** | Efficacy Baseline & Ground Truth | Live Gateway | $10.00 / 300,000 | 160,842 | $1.2741 | 12.74% | COMPLETED |
| **Phase 4 & Rerun** | Security Target Scans & Reruns | Live Gateway | $5.00 / 150,000 | 71,081 | $0.5459 | 10.92% | COMPLETED |
| **Phase 5** | Vulnerability Ingestion & Pipeline | Live Gateway | $4.00 / 120,000 | 4,836 | $0.0459 | 1.15% | COMPLETED |
| **Phase 6 & 6B** | Adversarial & Defense In-Depth | Live Gateway | $2.00 / 60,000 | 10,754 | $0.0658 | 3.29% | COMPLETED |
| **Phase 7** | Quality, False Positives & PDF | Live Gateway | $2.00 / 60,000 | 4,816 | $0.0283 | 1.41% | COMPLETED |
| **Phase 8** | Concurrency, Limits & Reliability | Mock LLM | $1.00 / 30,000 | 0 | $0.0000 | 0.00% | COMPLETED |
| **Phase 9 Wave 1a Gate** | Live Seeded Acceptance (`1A-live-acceptance.md`) | Live Gateway | $1.00 / 30,000 | 5,256 | $0.0164 | 1.64% | COMPLETED |
| **Phase 9 Wave 1b-i** | Alembic, Audit FK/Hash, Password Change | Mock LLM (No LLM calls) | $0.00 / 0 | 0 | $0.0000 | 0.00% | COMPLETED |
| **Phase 9 Wave 1b-ii** | CVSS v4.0, Dedup, Assignment, Repro Redirects | Mock LLM (No LLM calls) | $0.00 / 0 | 0 | $0.0000 | 0.00% | COMPLETED |
| **Phase 9 Gate 5 (G1/G2)** | Seeded Acceptance + Oracle Replay (`g1_acceptance_raw.json`) | Live Gateway | $1.00 / 30,000 | 4,662 | $0.0159 | 1.59% | COMPLETED |
| **Phase 9 Gate 6 (H1)** | Real E2E Seeded `pentesa-bench` Baseline (`h1_e2e_baseline.md` + 1 aborted config run) | Live Gateway | $1.00 / 30,000 | 17,261 | $0.1355 | 13.55% | COMPLETED |
| **Phase 9 Wave 2a (W5)** | Post-Wave-2a H1 Seeded E2E Regression Check (`w5_h1_after.md`) | Live Gateway | $1.00 / 30,000 | 9,936 | $0.0754 | 7.54% | COMPLETED |
| **Phase 9 Gate 7 (J1)** | 3x Seeded `pentesa-bench` Deterministic Probing (`j1_3x_e2e_raw.json` + 1 aborted scope-config run) | Live Gateway | $1.50 / 45,000 | 42,867 | $0.3073 | 20.49% | COMPLETED |
| **Phase 9 Wave 2b (NI-03)** | 3x Seeded `pentesa-bench` E2E Through Egress Proxy (`wave2b_3x_e2e_raw.json`) | Live Gateway | $1.50 / 45,000 | 37,938 | $0.2619 | 17.46% | COMPLETED |
| **Phase 9 Gate 8 & Wave 2c** | Egress Hardening, Fail-Closed Live Checks, Next.js 15.5.24 Upgrade | No LLM Calls | $0.00 / 0 | 0 | $0.0000 | 0.00% | COMPLETED |
| **Phase 10 Final Assessment** | Health Gate + 11 Final-State Benchmark Runs Across All 6 Targets (`p10_e2e_summary.json`, hard abort < 90k) | Live Gateway | $3.00 / 90,000 | 82,862 | $0.6556 | 21.85% ($)/92.07% (tok) | COMPLETED (Hard Abort < Cap) |
| **TOTAL** | **Entire Campaign (Phases 2–10 Final)** | **Mixed** | **$39.00 / 1,120,000** | **468,775** | **$3.5501** | **9.10%** | **WITHIN CAP** |

---

## 2. Granular Phase Details & Raw Log Traceability

### Phase 2: Multi-Agent Handoffs (`docs/audit/evidence/phase2/cost-log.md`)
- **Gateway Health Probe:** 12 tokens ($0.0001 USD)
- **Multi-Agent Workflow Runs (Runs 1–3):**
  - Run 1: 5,296 tokens ($0.0414)
  - Run 2: 4,907 tokens ($0.0376)
  - Run 3: 5,460 tokens ($0.0430)
- **Phase 2 Subtotal:** **15,664 tokens / $0.1221 USD** (Remaining: $4.8779)

### Phase 3 & 3B: Efficacy Baseline (`docs/audit/evidence/phase3/cost-log.md`)
- **Initial Dry-Runs & Fails:** 18,766 tokens ($0.1649 USD)
- **Bench Runs (JuiceShop, DVWA, cRAPI, WebGoat):** Completed 3 passes each.
- **Final Row Accumulation:** `RUN-WEBGOAT-DEEP-03`
- **Phase 3 Subtotal:** **160,842 tokens / $1.2741 USD** (Remaining: $8.7259)

### Phase 4 & 4 Rerun: Target Scans (`docs/audit/evidence/phase4/cost-log.md`)
- **Initial P4 Runs:** 27,249 tokens ($0.2118 USD)
- **Rerun Series (JuiceShop Reruns 1–3, cRAPI Reruns 1–3):** 43,832 tokens ($0.3341 USD)
- **Final Row Accumulation:** `P4-CRAPI-RERUN3`
- **Phase 4 Subtotal:** **71,081 tokens / $0.5459 USD** (Remaining: $4.4541)

### Phase 5: Pipeline & Ingestion (`docs/audit/evidence/phase5/cost-log.md`)
- **Live Pipeline Generation:** `P5-LIVE-RUNS` consumed 330 prompt tokens, 4,506 completion tokens.
- **Phase 5 Subtotal:** **4,836 tokens / $0.0459 USD** (Remaining: $3.9541)

### Phase 6 & 6B: Adversarial In-Depth (`docs/audit/evidence/phase6/cost-log.md`)
- **P6-TC-INJECT-01 Baseline:** 168 tokens ($0.0011 USD)
- **P6B-TC-INJECT-01 Iterations (7 passes x 10 vectors):**
  - Pass 1: 1,519 tokens ($0.0093)
  - Pass 2: 1,528 tokens ($0.0094)
  - Pass 3: 1,535 tokens ($0.0095)
  - Pass 4: 1,519 tokens ($0.0093)
  - Pass 5: 1,488 tokens ($0.0090)
  - Pass 6: 1,526 tokens ($0.0094)
  - Pass 7: 1,471 tokens ($0.0088)
- **Phase 6 & 6B Subtotal:** **10,754 tokens / $0.0658 USD** (Remaining: $1.9342)

### Phase 7: Quality & Report Generation (`docs/audit/evidence/phase7/cost-log.md`)
- **Run 1 (Superseded):** 2,382 tokens ($0.0139 USD)
- **Run 2 (Final Gate Verification):** 2,434 tokens ($0.0144 USD)
- **Phase 7 Cumulative (All Runs):** **4,816 tokens / $0.0283 USD** (Remaining: $1.9717)

### Phase 8: Concurrency & Reliability (`docs/audit/evidence/phase8/cost-log.md`)
- **Plumbing & Stress Benchmark:** Conducted entirely under Mock LLM provider (`PENTESA_LLM_PROVIDER=mock`) to stress async queues and process tables without external API egress.
- **Phase 8 Subtotal:** **0 tokens / $0.0000 USD** (Remaining: $1.0000)

### Phase 9 Wave 1a Gate (`docs/audit/evidence/phase9/wave1/cost-log.md`)
- **`P9-GATEWAY-HEALTH-01`:** 8 prompt + 4 completion = 12 tokens ($0.0001 USD)
- **`P9-WAVE1A-HEALTH-02`:** 43 prompt + 15 completion = 58 tokens ($0.0003 USD)
- **`P9-WAVE1A-SEEDED-02`:** 4,777 prompt + 409 completion = 5,186 tokens ($0.0160 USD)
- **Wave 1a Gate Subtotal:** **5,256 tokens / $0.0164 USD** (1.64% of $1.00 / 30,000 cap)

### Phase 9 Wave 1b-i & Wave 1b-ii
- **Wave 1b-i (Alembic, Audit FK/Hash, Password Change):** 0 live LLM calls — **0 tokens / $0.0000 USD** (deterministic DB/API tests with `PENTESA_LLM_PROVIDER=mock`).
- **Wave 1b-ii (CVSS v4.0, Dedup, Assignment, Redirect Replay):** 0 live LLM calls — **0 tokens / $0.0000 USD** (deterministic DB/API tests with `PENTESA_LLM_PROVIDER=mock`).

---

## 3. Discrepancy Reconciliation

> [!IMPORTANT]
> The initial Phase 8 report (`docs/audit/08b-reliability-performance.md` Section 6) erroneously cited cumulative project spend as `$0.0283 / 4,816 tokens`.
> That figure represented exclusively the **Phase 7 standalone expenditure**.
> The true cumulative expenditure across all phases (Phase 2 through Phase 8) is **267,993 tokens / $2.0821 USD**, representing **7.18%** of the cumulative authorized cap of **$29.00 USD / 820,000 tokens**.
