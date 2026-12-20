import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { MotionConfig } from "motion/react";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { queryClient } from "./auth";
import { ToastProvider } from "./components/ui/toast";
import { createAppRouter } from "./router";
import "@fontsource-variable/inter";
import "./styles/theme.css";
import "./styles/application.scss";
import "./styles/shell.css";

window.addEventListener("vite:preloadError", (event) => {
  // Retry once per entry bundle, even if the same missing asset is requested
  // again after a reload during a rolling deployment.
  const key = `obsr:asset-reload:${import.meta.url}`;
  try {
    if (window.sessionStorage.getItem(key)) return;
    window.sessionStorage.setItem(key, "1");
  } catch {
    // Without a persistent guard, let the import error reach its boundary.
    return;
  }
  event.preventDefault();
  window.location.reload();
});

const root = document.getElementById("root");
if (!root) throw new Error("The OBSR app mount is missing.");

createRoot(root).render(
  <StrictMode>
    <MotionConfig reducedMotion="user">
      <QueryClientProvider client={queryClient}>
        <ToastProvider>
          <RouterProvider router={createAppRouter()} />
        </ToastProvider>
      </QueryClientProvider>
    </MotionConfig>
  </StrictMode>,
);
