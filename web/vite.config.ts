import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { VitePWA } from "vite-plugin-pwa";

export default defineConfig({
  plugins: [
    react(),
    VitePWA({
      registerType: "autoUpdate",
      includeManifestIcons: false,
      manifest: {
        name: "Syz — Collective Coordination",
        short_name: "Syz",
        description: "End-to-end encrypted collective coordination using TO / BY / USING.",
        theme_color: "#070B14",
        background_color: "#070B14",
        display: "standalone",
        start_url: "/",
        icons: [
          {
            src: "favicon.svg",
            sizes: "any",
            type: "image/svg+xml",
            purpose: "any maskable",
          },
        ],
      },
      workbox: {
        // Cache ONLY static app shell files; NEVER cache /api responses in Workbox.
        // Offline data lives strictly as encrypted ciphertext blobs in IndexedDB.
        globPatterns: ["**/*.{js,css,html,svg,woff2}"],
        // Skip eagerly precaching the ~1.6 MB ELK layout worker on initial load.
        globIgnores: ["**/elk-worker*"],
        runtimeCaching: [
          {
            urlPattern: /elk-worker.*\.js$/,
            handler: "CacheFirst",
            options: {
              cacheName: "syz-elk-worker-v1",
              expiration: { maxEntries: 2, maxAgeSeconds: 60 * 60 * 24 * 30 },
            },
          },
        ],
        navigateFallback: "/index.html",
        navigateFallbackDenylist: [/^\/api\//],
      },
    }),
  ],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8080",
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    target: "es2022",
  },
});
