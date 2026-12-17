import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv } from "vite";
import { VitePWA } from "vite-plugin-pwa";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  const buildHash = (env.SYZ_BUILD_HASH || env.GITHUB_SHA?.slice(0, 8) || "local").trim();
  return {
    define: {
      __SYZ_BUILD_HASH__: JSON.stringify(buildHash),
    },
  plugins: [
    react(),
    VitePWA({
      registerType: "prompt",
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
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return undefined;
          if (id.includes("@xyflow/react") || id.includes("elkjs")) return "vendor-flow";
          if (id.includes("@radix-ui")) return "vendor-radix";
          if (id.includes("lucide-react")) return "vendor-icons";
          if (id.includes("@tanstack") || id.includes("@simplewebauthn")) return "vendor-net";
          if (id.includes("react-dom") || id.includes("react")) return "vendor-react";
          return undefined;
        },
      },
    },
  },
  };
});
