/* global document, window */

(() => {
  const storageKey = "obsr:theme";
  const systemScheme = window.matchMedia("(prefers-color-scheme: dark)");
  const root = document.documentElement;
  const colorScheme = document.querySelector('meta[name="color-scheme"]');

  function parsePreference(value) {
    return value === "light" || value === "dark" ? value : "system";
  }

  function readPreference() {
    try {
      return parsePreference(window.localStorage.getItem(storageKey));
    } catch {
      return "system";
    }
  }

  function apply(preference) {
    const dark =
      preference === "dark" ||
      (preference === "system" && systemScheme.matches);
    root.classList.toggle("dark", dark);
    root.dataset.bsTheme = dark ? "dark" : "light";
    colorScheme.content = preference === "system" ? "light dark" : preference;
  }

  apply(readPreference());
  // Keep the initial paint and React's updates on the same theme rules.
  window.obsrTheme = {
    storageKey,
    systemScheme,
    parsePreference,
    readPreference,
    apply,
  };
})();
