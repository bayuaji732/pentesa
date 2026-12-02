# Wave 2c (`DEFECT-DEP-01`): Next.js Upgrade (`14.2.18 -> 15.5.24`) Verification Report

- **Timestamp (UTC):** 2026-12-02
- **Rollback Tag:** `pre-wave2c`
- **Approved Option:** `next@15.5.24` (smallest option closing every prod-reachable HIGH/CRITICAL advisory)
- **Upgraded Packages (`apps/web/package.json`):** `next@15.5.24`, `react@19.1.0`, `react-dom@19.1.0`, `lucide-react@0.475.0`, `@types/react@^19.0.0`, `@types/react-dom@^19.0.0` (`npm ls --depth=0` exit 0, 0 peer dependency incompatibilities — `w2c_npm_ls_after.txt`).
- **Edge Routing Migration:** Moved `/api/*`, `/healthz`, `/readyz` from `apps/web/next.config.mjs` `rewrites()` to `infrastructure/edge/nginx.conf:40-67`, verified via `X-Edge-Upstream: pentesa-api` header (`w2c_edge_api_routing_proof.txt`), then removed `rewrites()` and set `images: { unoptimized: true, dangerouslyAllowSVG: false }` in `apps/web/next.config.mjs`. Local dev without edge uses `NEXT_PUBLIC_API_URL=http://127.0.0.1:8000`.
- **Docker Build (`npm ci` + `next build`):** Built cleanly inside `Dockerfile.web` (`13/13` static pages compiled in `13.4s`).
- **Playwright Smoke (`w2c_playwright_baseline.txt` vs `w2c_playwright_after.txt`):** All 6 routes (`/login`, `/`, `/projects`, `/findings`, `/reports`, `/agents`) return HTTP `200`, login form verified, `0` page errors, `0` console errors before and after.

## `npm audit` Before vs After (`w2c_npm_audit_before.json` -> `w2c_npm_audit_after.json`)

| Metric | Before (`next@14.2.18`) | After (`next@15.5.24`) | Reachability Argument for Remaining Items |
|---|---:|---:|---|
| Total `next` advisories listed | 35 | 7 | Closed 28 advisories including all 4+ prod-reachable HIGH/CRITICAL RSC DoS & `rewrites()` SSRF advisories |
| **Prod-reachable HIGH/CRITICAL** | **4+ HIGH / CRIT** | **0** | `GHSA-2464-fhr4-w9xw` (CRIT, `next/image` SVG): `next/image` unused in `apps/web/src/` + `images.unoptimized=true, dangerouslyAllowSVG=false`. `GHSA-p3m5-59mp-jv5r` (HIGH, Server Actions): 0 `"use server"` / Server Actions in `apps/web/src/`. |
| Remaining MODERATE (`next`) | 12 | 5 | `GHSA-4jqv-mc3x-m676`, `GHSA-mcj8-r9mp-w47p` (SSG/ISR cache poisoning — no ISR), `GHSA-7qx7-33qx-rqx2` (Image SVG — unoptimized), `GHSA-f3mh-rxg3-f5g2` (Edge runtime — Node.js only), `GHSA-pc58-hwjq-p385` (forwarded fetches — `rewrites()` removed). |
| `postcss` (`DEFECT-DEP-02`) | 4 (build-time) | 4 (build-time) | Transitive build-time CSS compilation inside `docker build` only; never executed at runtime in `pentesa-web`. Remains P3 build-time only. |
