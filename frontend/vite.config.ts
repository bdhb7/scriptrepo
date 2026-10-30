/// <reference types="vitest/config" />
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: process.env.VITE_API_PROXY ?? "http://localhost:8000", xfwd: true },
      "/healthz": { target: process.env.VITE_API_PROXY ?? "http://localhost:8000" },
    },
  },
  build: { sourcemap: false },
  test: { environment: "jsdom" },
});
