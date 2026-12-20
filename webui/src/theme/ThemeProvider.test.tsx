import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { ThemeProvider } from "./ThemeProvider";
import { installThemeTestEnvironment } from "./testEnvironment";
import { useTheme } from "./themeContext";

const storageKey = "obsr:theme";
let restoreTheme: (() => void) | undefined;

afterEach(() => {
  restoreTheme?.();
  restoreTheme = undefined;
  vi.restoreAllMocks();
  localStorage.removeItem(storageKey);
});

function startTheme(systemDark: boolean, stored: string | null = null) {
  if (stored !== null) localStorage.setItem(storageKey, stored);
  const media = Object.assign(new EventTarget(), { matches: systemDark });
  restoreTheme = installThemeTestEnvironment(media);
  return (dark: boolean) => {
    act(() => {
      media.matches = dark;
      media.dispatchEvent(new Event("change"));
    });
  };
}

function expectScheme(scheme: "light" | "dark", system = false) {
  const root = document.documentElement;
  expect(root.classList.contains("dark")).toBe(scheme === "dark");
  expect(root).toHaveAttribute("data-bs-theme", scheme);
  expect(document.querySelector('meta[name="color-scheme"]')).toHaveAttribute(
    "content",
    system ? "light dark" : scheme,
  );
}

function ThemeControl() {
  const { preference, selectPreference } = useTheme();
  return (
    <>
      <output>{preference}</output>
      <button onClick={() => selectPreference("light")}>Light</button>
      <button onClick={() => selectPreference("dark")}>Dark</button>
      <button onClick={() => selectPreference("system")}>System</button>
    </>
  );
}

function renderTheme() {
  return render(
    <ThemeProvider>
      <ThemeControl />
    </ThemeProvider>,
  );
}

test("a stored override sets the document before React mounts", () => {
  startTheme(false, "dark");
  expectScheme("dark");
});

test("an invalid stored choice follows the system from the first paint", () => {
  startTheme(true, "Dark");
  expectScheme("dark", true);
  renderTheme();
  expect(screen.getByRole("status")).toHaveTextContent("system");
});

test("only System follows OS changes, and returning to it removes the override", () => {
  const setSystemDark = startTheme(false);
  const { unmount } = renderTheme();
  expectScheme("light", true);

  setSystemDark(true);
  expectScheme("dark", true);

  fireEvent.click(screen.getByRole("button", { name: "Dark" }));
  expect(localStorage.getItem(storageKey)).toBe("dark");
  setSystemDark(false);
  expectScheme("dark");

  fireEvent.click(screen.getByRole("button", { name: "System" }));
  expect(localStorage.getItem(storageKey)).toBeNull();
  expectScheme("light", true);

  unmount();
  setSystemDark(true);
  expectScheme("light", true);
});

test("a change or clear of browser storage updates the open tab", () => {
  startTheme(true);
  renderTheme();

  act(() => {
    localStorage.setItem(storageKey, "light");
    window.dispatchEvent(
      new StorageEvent("storage", {
        key: storageKey,
        newValue: "light",
        storageArea: localStorage,
      }),
    );
  });
  expectScheme("light");
  expect(screen.getByRole("status")).toHaveTextContent("light");

  act(() => {
    localStorage.removeItem(storageKey);
    window.dispatchEvent(
      new StorageEvent("storage", { storageArea: localStorage }),
    );
  });
  expectScheme("dark", true);
  expect(screen.getByRole("status")).toHaveTextContent("system");
});

test("blocked storage falls back to System without disabling manual selection", () => {
  vi.spyOn(window, "localStorage", "get").mockImplementation(() => {
    throw new DOMException("Storage blocked", "SecurityError");
  });
  startTheme(true);
  expectScheme("dark", true);
  renderTheme();

  fireEvent.click(screen.getByRole("button", { name: "Light" }));
  expectScheme("light");
  expect(screen.getByRole("status")).toHaveTextContent("light");

  fireEvent.click(screen.getByRole("button", { name: "System" }));
  expectScheme("dark", true);
});
