import { defineConfig } from "@playwright/test";
import { resolve } from "node:path";
import { liveHome } from "./e2e/support/liveCa";

const live = process.env.OBSR_LIVE_URL;
const ca = live && process.env.OBSR_LIVE_CA;
const baseURL = live || "http://127.0.0.1:4173";

// Node reads this at worker startup, before page.request opens a connection.
if (ca) process.env.NODE_EXTRA_CA_CERTS ??= resolve(ca);

export default defineConfig({
  testDir: "./e2e",
  ...(live
    ? { testMatch: "**/live/**/*.spec.ts", workers: 1 }
    : {
        testIgnore: "**/live/**",
        webServer: {
          command: "pnpm exec vite preview --host 127.0.0.1 --strictPort",
          url: baseURL,
        },
      }),
  globalSetup: ca ? "./e2e/support/liveCa.ts" : undefined,
  forbidOnly: !!process.env.CI,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL,
    browserName: "chromium",
    launchOptions: ca ? { env: { HOME: liveHome } } : undefined,
    trace: "retain-on-failure",
    // Let axe scan settled colors instead of intermediate hover transitions.
    reducedMotion: "reduce",
  },
});
