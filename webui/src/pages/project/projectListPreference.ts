const storageKey = "obsr:show-all-projects";

export function parseProjectListAll(value: unknown): boolean | undefined {
  if (value === true || value === "true" || value === 1 || value === "1")
    return true;
  if (value === false || value === "false" || value === 0 || value === "0")
    return false;
}

export function readProjectListPreference(): boolean {
  try {
    return window.localStorage.getItem(storageKey) === "true";
  } catch {
    return false;
  }
}

export function writeProjectListPreference(all: boolean) {
  try {
    window.localStorage.setItem(storageKey, String(all));
  } catch {
    // The checkbox still works when browser storage is unavailable.
  }
}
