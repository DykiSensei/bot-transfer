import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import { resolve } from "node:path";

export default defineConfig({
  plugins: [vue()],
  base: "/",
  build: {
    outDir: resolve(__dirname, "../bot_transfer/static/admin"),
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    proxy: {
      "/admin/api": "http://127.0.0.1:18081",
    },
  },
});
