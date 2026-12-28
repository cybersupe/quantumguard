import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  build: { outDir: "build", assetsInlineLimit: 0 },
  server: { port: 3000 },
  test: { environment: "node", include: ["tests/*.test.js"] },
});
