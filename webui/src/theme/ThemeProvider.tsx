import { useLayoutEffect, useState } from "react";
import type { ReactNode } from "react";
import { ThemeContext } from "./themeContext";

export function ThemeProvider({ children }: { children: ReactNode }) {
  const theme = window.obsrTheme;
  const [preference, setPreference] = useState(theme.readPreference);

  useLayoutEffect(() => {
    theme.apply(preference);
    if (preference !== "system") return;

    const updateSystem = () => theme.apply("system");
    theme.systemScheme.addEventListener("change", updateSystem);
    return () => theme.systemScheme.removeEventListener("change", updateSystem);
  }, [preference, theme]);

  useLayoutEffect(() => {
    function syncStorage(event: StorageEvent) {
      if (event.key !== null && event.key !== theme.storageKey) return;

      try {
        if (event.storageArea !== window.localStorage) return;
      } catch {
        return;
      }
      setPreference(theme.readPreference());
    }

    window.addEventListener("storage", syncStorage);
    setPreference(theme.readPreference());
    return () => window.removeEventListener("storage", syncStorage);
  }, [theme]);

  function selectPreference(value: string) {
    const next = theme.parsePreference(value);
    setPreference(next);
    try {
      if (next === "system") window.localStorage.removeItem(theme.storageKey);
      else window.localStorage.setItem(theme.storageKey, next);
    } catch {
      // The selection applies in this tab even if it cannot be saved.
    }
  }

  return (
    <ThemeContext value={{ preference, selectPreference }}>
      {children}
    </ThemeContext>
  );
}
