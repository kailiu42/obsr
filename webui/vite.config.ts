import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";
import { readBuildMetadata } from "./build/metadata.ts";
import headers from "./security-headers.json" with { type: "json" };

const { version, commit } = readBuildMetadata(
  fileURLToPath(new URL("..", import.meta.url)),
  process.env.OBSR_GIT_COMMIT,
);

export default defineConfig(({ mode }) => ({
  define: {
    __OBSR_VERSION__: JSON.stringify(version),
    __OBSR_GIT_COMMIT__: JSON.stringify(commit),
  },
  plugins: [react(), tailwindcss()],
  resolve: {
    tsconfigPaths: true,
    ...(mode === "e2e" && {
      alias: [
        {
          find: /^\.\/pages\/BuildPages$/,
          replacement: fileURLToPath(
            new URL("./e2e/support/PortalExamples.tsx", import.meta.url),
          ),
        },
      ],
    }),
  },
  server: {
    proxy: { "/ui-api": process.env.OBSR_API_URL ?? "http://localhost:8080" },
  },
  preview: { headers },
  build: {
    ...(mode === "e2e" && { outDir: "dist-e2e" }),
    license: { fileName: ".vite/licenses.json" },
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react",
              test: /\/node_modules\/(react|react-dom|scheduler)\//,
            },
          ],
        },
      },
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test/setup.ts",
    include: ["src/**/*.test.{ts,tsx}"],
  },
}));
