import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { siteConfig } from "./site.config.mjs";

export default defineConfig({
  plugins: [react()],
  define: { __SITE__: JSON.stringify(siteConfig(process.env)) },
  build: { outDir: "build", assetsInlineLimit: 0 },
  server: { port: 3000 },
  test: { environment: "node", include: ["tests/*.test.js"] },
});
