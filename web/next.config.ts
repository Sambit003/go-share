import path from "node:path";
import type { NextConfig } from "next";

const isDev = process.env.NODE_ENV === "development";

const nextConfig: NextConfig = {
  ...(isDev ? {} : { output: "export" }),
  outputFileTracingRoot: path.join(__dirname),
  images: {
    unoptimized: true,
  },
  trailingSlash: false,
  poweredByHeader: false,
  ...(isDev
    ? {
        async rewrites() {
          const target = process.env.GOSHARE_API_URL || "http://127.0.0.1:8080";
          return [
            { source: "/api/:path*", destination: `${target}/api/:path*` },
            { source: "/ca.crt", destination: `${target}/ca.crt` },
            { source: "/.well-known/:path*", destination: `${target}/.well-known/:path*` },
            { source: "/healthz", destination: `${target}/healthz` },
            { source: "/readyz", destination: `${target}/readyz` },
            { source: "/openapi.yaml", destination: `${target}/openapi.yaml` },
          ];
        },
      }
    : {}),
};

export default nextConfig;
