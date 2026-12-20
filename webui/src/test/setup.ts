import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, beforeEach } from "vitest";
import { queryClient } from "../api/client";
import { installThemeTestEnvironment } from "../theme/testEnvironment";
import { server } from "./server";

beforeAll(() => server.listen({ onUnhandledFrame: "error" }));

let disposeTheme: () => void;
beforeEach(() => {
  disposeTheme = installThemeTestEnvironment();
});

afterEach(() => {
  cleanup();
  disposeTheme();
  queryClient.clear();
  server.resetHandlers();
});

afterAll(() => server.close());
