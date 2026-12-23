import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const env =
  (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env || {};
const backendPort = env.SOINSIGHT_BACKEND_PORT || "8791";
const frontendPort = Number(env.SOINSIGHT_FRONTEND_PORT) || 5173;

export default defineConfig({
  plugins: [react()],
  base: "/",
  server: {
    port: frontendPort,
    proxy: {
      "/api": `http://127.0.0.1:${backendPort}`,
    },
  },
  build: {
    outDir: "../backend/src/soinsight/web",
    emptyOutDir: false,
    assetsDir: "assets",
    sourcemap: false,
  },
});
