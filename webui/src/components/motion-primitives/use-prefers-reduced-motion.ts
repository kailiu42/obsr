import { useSyncExternalStore } from "react";

let query: MediaQueryList | undefined;

function mediaQuery() {
  return (query ??= globalThis.matchMedia?.(
    "(prefers-reduced-motion: reduce)",
  ));
}

function subscribe(notify: () => void) {
  const media = mediaQuery();
  media?.addEventListener("change", notify);
  return () => media?.removeEventListener("change", notify);
}

function getSnapshot() {
  return mediaQuery()?.matches ?? true;
}

function getServerSnapshot() {
  return true;
}

export function usePrefersReducedMotion() {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}
