/** @type {import('next').NextConfig} */
// Wave 2c (DEFECT-DEP-01):
// - rewrites() removed; /api/*, /healthz, /readyz are routed by pentesa-edge (infrastructure/edge/nginx.conf).
// - For standalone local dev without pentesa-edge, set NEXT_PUBLIC_API_URL=http://127.0.0.1:8000.
// - Image optimizer disabled and SVG disabled in depth (next/image is unused in apps/web/src).
const nextConfig = {
  reactStrictMode: true,
  images: {
    unoptimized: true,
    dangerouslyAllowSVG: false,
  },
};

export default nextConfig;
