import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  base: "/",
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8791",
    },
  },
  build: {
    outDir: "../backend/src/soinsight/web",
    emptyOutDir: false,
    assetsDir: "assets",
    sourcemap: false,
  },
});
