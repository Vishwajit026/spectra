import path from "path";
import react from "@vitejs/plugin-react";
import { VitePWA } from "vite-plugin-pwa";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    react(),
    VitePWA({
      registerType: "autoUpdate",
      includeAssets: ["favicon.svg", "robots.txt"],
      manifest: {
        name: "Spectra",
        short_name: "Spectra",
        description: "Network Threat Intelligence Dashboard",
        theme_color: "#0f172a",
        background_color: "#ffffff",
        display: "standalone",
        scope: "/",
        start_url: "/",
        icons: [
          { src: "/pwa-192.png", sizes: "192x192", type: "image/png" },
          { src: "/pwa-512.png", sizes: "512x512", type: "image/png" },
        ],
      },
      workbox: {
        globPatterns: ["**/*.{js,css,html,ico,png,svg,woff2}"],
        runtimeCaching: [
          {
            urlPattern: /^https?.*\/api\/v1\/alerts/,
            handler: "StaleWhileRevalidate",
            method: "GET",
            options: {
              cacheName: "alerts-cache",
              expiration: { maxEntries: 1000, maxAgeSeconds: 86400 },
              plugins: [
                {
                  cacheWillUpdate: async ({ response }) => (response.ok ? response : null),
                },
              ],
            },
          },
          {
            urlPattern: /^https?.*\/api\/v1\/assets/,
            handler: "StaleWhileRevalidate",
            method: "GET",
            options: {
              cacheName: "assets-cache",
              expiration: { maxEntries: 5000, maxAgeSeconds: 86400 },
            },
          },
          {
            urlPattern: /^https?.*\/api\/v1\/models/,
            handler: "CacheFirst",
            method: "GET",
            options: {
              cacheName: "models-cache",
              expiration: { maxEntries: 50, maxAgeSeconds: 604800 },
            },
          },
        ],
      },
    }),
  ],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  define: {
    "process.env": {},
  },
  server: {
    host: "0.0.0.0",
    port: 3000,
    proxy: {
      "/api": {
        target: process.env.VITE_API_TARGET ?? "http://localhost:8000",
        changeOrigin: true,
      },
      "/ws": {
        target: process.env.VITE_WS_TARGET ?? "ws://localhost:8000",
        ws: true,
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/__tests__/setup.ts"],
    exclude: ["**/node_modules/**", "**/dist/**", "src/__tests__/e2e/**"],
  },
});
