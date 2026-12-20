import { readFileSync } from "node:fs";

const runInitializer = new Function(
  "window",
  "document",
  readFileSync("public/theme-init.js", "utf8"),
);

export function installThemeTestEnvironment(
  media = Object.assign(new EventTarget(), { matches: false }),
) {
  const originalMedia = Object.getOwnPropertyDescriptor(window, "matchMedia");
  const previousTheme = window.obsrTheme;
  const root = document.documentElement;
  const wasDark = root.classList.contains("dark");
  const previousBootstrapTheme = root.dataset.bsTheme;
  const existingMeta = document.querySelector<HTMLMetaElement>(
    'meta[name="color-scheme"]',
  );
  const previousColorScheme = existingMeta?.content;
  const colorScheme = existingMeta ?? document.createElement("meta");
  if (!existingMeta) {
    colorScheme.name = "color-scheme";
    colorScheme.content = "light dark";
    document.head.append(colorScheme);
  }
  Object.defineProperty(window, "matchMedia", {
    configurable: true,
    value: () => media,
  });
  runInitializer(window, document);

  return () => {
    if (originalMedia) {
      Object.defineProperty(window, "matchMedia", originalMedia);
    } else {
      Reflect.deleteProperty(window, "matchMedia");
    }
    if (previousTheme) window.obsrTheme = previousTheme;
    else Reflect.deleteProperty(window, "obsrTheme");
    if (previousColorScheme === undefined) colorScheme.remove();
    else colorScheme.content = previousColorScheme;
    root.classList.toggle("dark", wasDark);
    if (previousBootstrapTheme === undefined) delete root.dataset.bsTheme;
    else root.dataset.bsTheme = previousBootstrapTheme;
  };
}
