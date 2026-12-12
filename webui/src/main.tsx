import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { queryClient } from "./auth";
import { createAppRouter } from "./router";
import "./styles/application.scss";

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
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={createAppRouter()} />
    </QueryClientProvider>
  </StrictMode>,
);
