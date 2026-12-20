import { useState, useSyncExternalStore } from "react";

let query: MediaQueryList | undefined;

function mediaQuery() {
  return (query ??= globalThis.matchMedia?.(
    "(prefers-reduced-motion: no-preference)",
  ));
}

function subscribe(notify: () => void) {
  const media = mediaQuery();
  media?.addEventListener("change", notify);
  return () => media?.removeEventListener("change", notify);
}

function getSnapshot() {
  return !mediaQuery()?.matches;
}

function getServerSnapshot() {
  return true;
}

export function usePrefersReducedMotion() {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}

// A preference change shouldn't replay the entrance of already visible content.
export function useRevealMotion(visible = true) {
  const reducedMotion = usePrefersReducedMotion();
  const shownWithoutMotion = reducedMotion && visible;
  const [hasShownWithoutMotion, setHasShownWithoutMotion] =
    useState(shownWithoutMotion);

  if (shownWithoutMotion && !hasShownWithoutMotion) {
    setHasShownWithoutMotion(true);
  }

  return { reducedMotion, animateInitial: !hasShownWithoutMotion };
}
