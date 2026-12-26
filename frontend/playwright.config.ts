import { defineConfig } from "@playwright/test";

const port = Number(process.env.EVENTLENS_E2E_PORT ?? 4173);
if (!(Number.isInteger(port) && port > 0 && port <= 65535)) throw new Error("Invalid EventLens test port");
const baseURL = "http://127.0.0.1:" + port;
// CI already synced the locked runtime. Keep local runs self-contained on every platform.
const serverPython =
  process.env.EVENTLENS_E2E_SYNCED === "1"
    ? ".venv/bin/python"
    : "python -m uv run --locked --extra dev python";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  // The CI runner sees every core of its shared host; half of those would start 10 browsers at once.
  workers: process.env.CI ? 4 : undefined,
  reporter: process.env.CI ? "line" : "list",
  use: {
    baseURL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  // As in production: the backend serves the built frontend from one origin, with its own security headers.
  // `npm run test:e2e` builds first; a dev server would also test Vite's on-demand compilation.
  webServer: {
    command: serverPython + " -m uvicorn app.main:app --host 127.0.0.1 --port " + port,
    env: { EVENTLENS_FRONTEND_DIR: "../frontend/dist" },
    cwd: "../backend",
    url: baseURL + "/health",
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
