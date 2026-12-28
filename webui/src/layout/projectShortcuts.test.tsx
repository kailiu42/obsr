import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, test, vi } from "vitest";
import {
  ProjectShortcutsProvider,
  useProjectShortcuts,
} from "./projectShortcuts";

const favoritesKey = "obsr:project-shortcuts:user:ada:favorites";
const recentKey = "obsr:project-shortcuts:user:ada:recent";

function forAda({ children }: { children: ReactNode }) {
  return (
    <ProjectShortcutsProvider identity="user:ada">
      {children}
    </ProjectShortcutsProvider>
  );
}

afterEach(() => {
  vi.restoreAllMocks();
  window.localStorage.removeItem(favoritesKey);
  window.localStorage.removeItem(recentKey);
});

test("validates stored lists independently and keeps five distinct recent visits in MRU order", () => {
  window.localStorage.setItem(favoritesKey, "{invalid");
  window.localStorage.setItem(
    recentKey,
    JSON.stringify(["A", 4, "Bad/name", "A", "B", "home:ada", "C", "D", "E"]),
  );
  const { result, unmount } = renderHook(useProjectShortcuts, {
    wrapper: forAda,
  });
  expect(result.current.favorites).toEqual([]);
  expect(result.current.recent).toEqual(["A", "B", "home:ada", "C", "D"]);
  act(() => {
    result.current.recordVisit("C");
    result.current.recordVisit("New");
    result.current.toggleFavorite("C");
    result.current.toggleFavorite("New");
    result.current.toggleFavorite("C");
  });
  unmount();

  const restored = renderHook(useProjectShortcuts, { wrapper: forAda });
  expect(restored.result.current.favorites).toEqual(["New"]);
  expect(restored.result.current.recent).toEqual([
    "New",
    "C",
    "A",
    "B",
    "home:ada",
  ]);
});

test("keeps in-memory changes isolated by identity while storage writes fail", () => {
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new DOMException("Storage blocked", "QuotaExceededError");
  });
  let identity: string | undefined;
  function Wrapper({ children }: { children: ReactNode }) {
    return (
      <ProjectShortcutsProvider identity={identity}>
        {children}
      </ProjectShortcutsProvider>
    );
  }
  const { result, rerender } = renderHook(useProjectShortcuts, {
    wrapper: Wrapper,
  });
  act(() => result.current.recordVisit("Unresolved"));
  identity = "user:ada";
  rerender();
  act(() => {
    result.current.toggleFavorite("Private");
    result.current.recordVisit("Private");
    result.current.recordVisit("Second");
  });
  identity = "anonymous";
  rerender();
  expect(result.current.favorites).toEqual([]);
  expect(result.current.recent).toEqual([]);
  act(() => result.current.recordVisit("Public"));
  identity = "user:ada";
  rerender();
  expect(result.current.favorites).toEqual(["Private"]);
  expect(result.current.recent).toEqual(["Second", "Private"]);
  identity = undefined;
  rerender();
  expect(result.current.favorites).toEqual([]);
  expect(result.current.recent).toEqual([]);
});

test("applies current storage events without echoing and uses writes that have not emitted an event yet", () => {
  const storage = window.localStorage;
  const { result } = renderHook(useProjectShortcuts, { wrapper: forAda });
  storage.setItem(favoritesKey, '["Remote","Remote","/invalid"]');
  const writes = vi.spyOn(Storage.prototype, "setItem");
  act(() => {
    window.dispatchEvent(
      new StorageEvent("storage", {
        key: "obsr:project-shortcuts:user:other:favorites",
        newValue: '["Other"]',
        storageArea: storage,
      }),
    );
  });
  expect(result.current.favorites).toEqual([]);
  act(() => {
    window.dispatchEvent(
      new StorageEvent("storage", {
        key: favoritesKey,
        newValue: storage.getItem(favoritesKey),
        storageArea: storage,
      }),
    );
  });
  expect(result.current.favorites).toEqual(["Remote"]);
  expect(writes).not.toHaveBeenCalled();

  storage.setItem(favoritesKey, '["Remote","Newer"]');
  act(() => result.current.removeFavorite("Remote"));
  expect(result.current.favorites).toEqual(["Newer"]);
  expect(storage.getItem(favoritesKey)).toBe('["Newer"]');

  storage.removeItem(favoritesKey);
  act(() => {
    window.dispatchEvent(
      new StorageEvent("storage", { key: favoritesKey, storageArea: storage }),
    );
  });
  expect(result.current.favorites).toEqual([]);
});
