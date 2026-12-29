import { useSyncExternalStore } from "react";

export const pageSizes = [25, 50, 100] as const;
export type PageSize = (typeof pageSizes)[number];

const storageKey = "obsr:packages-per-page";
const defaultPageSize = 50;
const listeners = new Set<() => void>();
let current: PageSize | undefined;

export function parsePageSize(value: string | null) {
  return pageSizes.find((size) => String(size) === value);
}

function storedPageSize(): PageSize {
  try {
    return (
      parsePageSize(window.localStorage.getItem(storageKey)) ?? defaultPageSize
    );
  } catch {
    return defaultPageSize;
  }
}

export function readPageSize(): PageSize {
  if (typeof window === "undefined") return defaultPageSize;
  if (current === undefined) {
    current = storedPageSize();
    window.addEventListener("storage", handleStorage);
  }
  return current;
}

function publish(size: PageSize) {
  if (current === size) return;
  current = size;
  for (const listener of listeners) listener();
}

export function writePageSize(size: PageSize) {
  readPageSize();
  try {
    window.localStorage.setItem(storageKey, String(size));
  } catch {
    // The current tab still shares the preference when persistence is unavailable.
  }
  publish(size);
}

function handleStorage(event: StorageEvent) {
  try {
    if (event.storageArea !== null && event.storageArea !== window.localStorage)
      return;
  } catch {
    return;
  }
  if (event.key === null) publish(storedPageSize());
  else if (event.key === storageKey)
    publish(parsePageSize(event.newValue) ?? defaultPageSize);
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function usePageSize(): PageSize {
  return useSyncExternalStore<PageSize>(
    subscribe,
    readPageSize,
    () => defaultPageSize,
  );
}
