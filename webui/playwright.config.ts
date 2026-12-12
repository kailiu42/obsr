import { defineConfig } from "@playwright/test";

const baseURL = "http://127.0.0.1:4173";

export default defineConfig({
  testDir: "./e2e",
  testIgnore: process.env.OBSR_LIVE_URL ? undefined : "**/live/**",
  forbidOnly: !!process.env.CI,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL,
    browserName: "chromium",
    trace: "retain-on-failure",
    // Let axe scan settled colors instead of intermediate hover transitions.
    reducedMotion: "reduce",
  },
  webServer: {
    command: "pnpm exec vite preview --host 127.0.0.1 --strictPort",
    url: baseURL,
  },
});
