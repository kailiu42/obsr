import { createContext, useContext } from "react";

type ThemePreference = "light" | "dark" | "system";

declare global {
  interface Window {
    obsrTheme: {
      storageKey: string;
      systemScheme: MediaQueryList;
      parsePreference: (value: unknown) => ThemePreference;
      readPreference: () => ThemePreference;
      apply: (preference: ThemePreference) => void;
    };
  }
}

export const ThemeContext = createContext<{
  preference: ThemePreference;
  selectPreference: (value: string) => void;
} | null>(null);

export function useTheme() {
  const theme = useContext(ThemeContext);
  if (!theme) throw new Error("useTheme requires a ThemeProvider");
  return theme;
}
