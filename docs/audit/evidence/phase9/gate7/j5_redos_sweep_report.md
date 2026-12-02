# Gate 7 J5: 100k-Character Adversarial ReDoS Sweep Report

- **Timestamp (UTC):** 2026-12-02
- **Test Suite:** `tests/unit/test_j5_redos_sweep.py`
- **Scope:** All 19 regexes across `services/evidence_engine/redactor.py` (8), `agents/validation/validation_agent.py` (7), `services/reporting_engine/renderer.py` (1), and `services/evidence_engine/finding_service.py` (3).
- **Adversarial Corpus:** 21 inputs of length `100,000` chars each (single-char runs, repeated delimiters `a-`, `a.`, `&=`, `":`, and pattern-specific near-matches). Per-input timeout: `2.0s` enforced in isolated child process.

## Results Summary (Before vs After)

| Regex | Location | Before (100k / 5k probe) | Fix Applied | After (100k, all 21 inputs) |
|---|---|---|---|---|
| `GENERIC_AUTH_HEADER_REGEX` | `services/evidence_engine/redactor.py:13` | **FAIL** (`TIMEOUT > 2.0s` @ 100k; `6.31s` @ 5k on `near_x_auth`) | Bounded quantifiers: `X-Custom-[A-Za-z0-9_\-]{0,64}`, `X-[A-Za-z0-9_\-]{0,32}Auth[A-Za-z0-9_\-]{0,32}` | **PASS** (<2.0s) |
| `CANARY_TOKEN_REGEX` | `services/evidence_engine/redactor.py:19` | **FAIL** (`TIMEOUT > 2.0s` @ 100k; `0.15s` @ 5k on `delim_a_dash`) | Bounded quantifiers: `{0,64}` / `{6,128}` inside `\b...\b` | **PASS** (<2.0s) |
| `_CMDI_REGEX_PATTERNS[1]` (`uid=...gid=...`) | `agents/validation/validation_agent.py:50` | **FAIL** (`TIMEOUT > 2.0s` @ 100k; `0.035s` @ 5k on `near_uid_gid`) | Bounded gap `[^\n]{0,120}` instead of `[^\n]*` | **PASS** (<2.0s) |
| `_CMDI_REGEX_PATTERNS[2]` (`cmdlet`) | `agents/validation/validation_agent.py:51` | Marginal (`0.004s` @ 5k -> ~1.6s @ 100k on `near_cmdlet`) | Bounded gap `[^\n]{1,120}` instead of `[^\n]+` | **PASS** (<2.0s) |
| Remaining 15 regexes | `redactor.py`, `validation_agent.py`, `renderer.py`, `finding_service.py` | **PASS** (<2.0s) | None required | **PASS** (<2.0s) |

- **Before Evidence:** `docs/audit/evidence/phase9/gate7/j5_failing_before.txt` (`3 failed, 16 passed`)
- **After Evidence:** `docs/audit/evidence/phase9/gate7/j5_passing_after.txt` (`19 passed in 32.78s`)
