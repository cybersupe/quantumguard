import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { apiOf } from "./vercel.mjs";

export default defineConfig({
  plugins: [react()],
  define: { __API__: JSON.stringify(apiOf(process.env)) },
  build: { outDir: "build", assetsInlineLimit: 0 },
  server: { port: 3000 },
  test: { environment: "node", include: ["tests/*.test.js"] },
});
