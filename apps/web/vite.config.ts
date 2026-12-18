import { defineConfig } from "vite";
import { resolve } from "node:path";

export default defineConfig({
  root: resolve(__dirname),
  base: "./",
  server: {
    fs: {
      allow: [resolve(__dirname, "../..")],
    },
  },
  build: {
    target: "esnext",
    outDir: resolve(__dirname, "dist"),
    emptyOutDir: true,
    assetsInlineLimit: 0,
  },
  optimizeDeps: {
    exclude: ["@anomaorg/anoma-app-sdk", "@anomaorg/arm-bindings"],
  },
});
