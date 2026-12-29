import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Dev: /api is proxied to the backend, so no CORS setup is needed. Production build: set VITE_API_BASE.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://localhost:8000", "/health": "http://localhost:8000" } },
  test: { environment: "jsdom", globals: true, setupFiles: "./src/setupTests.ts" },
});
