import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const host = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
  },
  clearScreen: false,
  envPrefix: ["VITE_", "TAURI_ENV_"],
  server: {
    port: 1420,
    strictPort: true,
    host: host || "127.0.0.1",
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
  build: {
    outDir: "dist",
    target:
      process.env.TAURI_ENV_PLATFORM === "windows" ? "chrome105" : "safari13",
    minify: process.env.TAURI_ENV_DEBUG ? false : undefined,
    sourcemap: !!process.env.TAURI_ENV_DEBUG,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react-vendor",
              test: /[\\/]node_modules[\\/](react|react-dom|scheduler)[\\/]/,
              priority: 30,
            },
            {
              name: "radix-vendor",
              test: /[\\/]node_modules[\\/](radix-ui|@radix-ui)[\\/]/,
              priority: 25,
            },
            {
              name: "motion-vendor",
              test: /[\\/]node_modules[\\/](motion|motion-dom|motion-utils|framer-motion)[\\/]/,
              priority: 22,
            },
            {
              name: "i18n-vendor",
              test: /[\\/]node_modules[\\/](i18next|react-i18next)[\\/]/,
              priority: 20,
            },
            {
              name: "i18n-locales",
              test: /[\\/]src[\\/]i18n[\\/]locales[\\/]/,
              priority: 18,
            },
            {
              name: "state-vendor",
              test: /[\\/]node_modules[\\/](@tanstack|zustand)[\\/]/,
              priority: 15,
            },
            {
              name: "avatar-catalog",
              test: /[\\/](node_modules[\\/]simple-icons|src[\\/]lib[\\/]avatarCatalog|src[\\/]assets[\\/]fluent-emoji)[\\/]?/,
              priority: 12,
            },
            {
              name: "icons-vendor",
              test: /[\\/]node_modules[\\/]lucide-react[\\/]/,
              priority: 10,
            },
            {
              name: "feature-settings",
              test: /[\\/]src[\\/]features[\\/]settings[\\/]/,
              priority: 8,
            },
            {
              name: "feature-secondary",
              test: /[\\/]src[\\/]features[\\/](extensions|proxies|trash)[\\/]/,
              priority: 6,
            },
          ],
        },
      },
    },
  },
});
