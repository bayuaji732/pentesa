# Wave 2a W3 (DEFECT-DEP-01): Next.js Advisory Audit & STOP Report

- **Timestamp (UTC):** 2026-12-01T06:42:00Z
- **Status:** **STOPPED (Escalated per W3 Stop Rule & ADR-005)**
- **Installed Version (`apps/web/package.json:14`):** `next@14.2.18` (React `^18.3.1`)
- **Latest 14.x Release:** `next@14.2.35` (released 2025-12-11; no 2026 security backports)
- **Empirical Source:** `docs/audit/evidence/phase9/wave2a/w3_npm_audit_before.json` (`npm audit --json` in `apps/web`)
- **Why W3 STOPPED:** Per W3 instructions ("if the chosen 14.x release does not close every prod-reachable advisory, STOP and report instead of choosing a larger jump silently"), empirical `npm audit --json` shows that **`next@14.2.35` DOES NOT close all prod-reachable advisories**. Prior `nextjs_advisories.md` erroneously listed `<15.0.8` / `<15.5.15` / `<15.5.16` / `<15.5.21` advisories as fixed in `14.2.35`; their npm advisory ranges confirm `14.2.35` remains vulnerable.

## Prod-Reachable Advisories Remaining Open on `next@14.2.35`

| Advisory ID | Severity | Vulnerable Range (`npm audit`) | Fixed in `14.2.35`? | Minimum Fixed Version | Prod Reachability in `apps/web` |
|---|---|---|---|---|---|
| `GHSA-h25m-26qc-wcjf` | **HIGH** | `>=13.0.0 <15.0.8` | **NO** | `15.0.8` / `16.4.6` | Prod Reachable (RSC HTTP request deserialization DoS) |
| `GHSA-q4gf-8mx6-v5v3` | **HIGH** | `>=13.0.0 <15.5.15` | **NO** | `15.5.15` / `16.4.6` | Prod Reachable (Server Components DoS) |
| `GHSA-8h8q-6873-q5fj` | **HIGH** | `>=13.0.0 <15.5.16` | **NO** | `15.5.16` / `16.4.6` | Prod Reachable (Server Components DoS) |
| `GHSA-p9j2-gv94-2wf4` | **HIGH** | `>=12.0.0 <15.5.21` | **NO** | `15.5.21` / `16.4.6` | **Prod Reachable** (`apps/web/next.config.mjs:6-21` actively uses `rewrites()`) |
| `GHSA-ggv3-7p47-pfv8` | **MODERATE** | `>=9.5.0 <15.5.13` | **NO** | `15.5.13` / `16.4.6` | **Prod Reachable** (`rewrites()` HTTP request smuggling) |
| `GHSA-3x4c-7xq6-9pq8` | **MODERATE** | `>=10.0.0 <15.5.14` | **NO** | `15.5.14` / `16.4.6` | Prod Reachable (`next/image` disk cache) |
| `GHSA-h64f-5h5j-jqjh` | **MODERATE** | `>=10.0.0 <15.5.16` | **NO** | `15.5.16` / `16.4.6` | Prod Reachable (Image Optimization DoS) |
| `GHSA-wfc6-r584-vfw7` | **MODERATE** | `>=14.2.0 <15.5.16` | **NO** | `15.5.16` / `16.4.6` | Prod Reachable (RSC response cache poisoning) |
| `GHSA-68g3-v927-f742` | **MODERATE** | `>=13.0.0 <15.5.21` | **NO** | `15.5.21` / `16.4.6` | Prod Reachable (response body cache confusion) |
| `GHSA-4633-3j49-mh5q` | **MODERATE** | `>=13.0.0 <15.5.21` | **NO** | `15.5.21` / `16.4.6` | Prod Reachable (UTF-8 cache confusion) |
| `GHSA-2xp9-vwfh-vxw4` | **CRITICAL** | `>=10.0.0 <15.5.24` | **NO** | `15.5.24` / `16.4.6` | Feature-Dependent (Image Optimizer AVIF RCE) |
| `GHSA-2464-fhr4-w9xw` | **CRITICAL** | `>=10.0.0 <=15.5.27` | **NO** | `16.4.6` | Mitigable via `images: { dangerouslyAllowSVG: false }` |

## Advisories Closed by `14.2.35` (Partial Reduction Only)
- `GHSA-f82v-jwr5-mffw` (CRITICAL, `<14.2.25` Middleware auth bypass)
- `GHSA-mwv6-3258-q52c` (HIGH, `<14.2.34`), `GHSA-5j59-xgg2-r9c4` (HIGH, `<14.2.35`)
- `GHSA-7m27-7ghc-44w9` (`<14.2.21`), `GHSA-qpjv-v59x-3qc4` (`<14.2.24`), `GHSA-3h52-269p-cp9r` (`<14.2.30`), `GHSA-g5qg-72qw-gw5v` & `GHSA-xv57-4mr9-wg8v` (`<14.2.31`), `GHSA-4342-x723-ch2f` (`<14.2.32`).

## Transitive Build-Time Advisories (`DEFECT-DEP-02`)
- `postcss` (`GHSA-qx2v-qp2m-jg93`, `GHSA-6g55-p6wh-862q`, `GHSA-fxqj-rqcc-2cmp`, `GHSA-r28c-9q8g-f849`) — build-time only; npm reports fix requires `next@16.4.6` (`isSemVerMajor: True`).

## Decision Required Before Modifying `apps/web`
1. **Option 1 (ADR-005 Option C — Recommended for 0 prod-reachable advisories):** Approve major upgrade to `next@16.4.6` + React 19 in a dedicated Wave 2b / Wave 3 PR with full UI regression testing.
2. **Option 2 (Partial risk reduction now):** Explicitly approve bumping to `next@14.2.35` + `images.dangerouslyAllowSVG: false` while accepting the 4 remaining HIGH and 6 remaining MODERATE prod-reachable advisories as open risk until the major upgrade.
