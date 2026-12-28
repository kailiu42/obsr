export const packagePageSizes = [25, 50, 100] as const;
export type PackagePageSize = (typeof packagePageSizes)[number];

const storageKey = "obsr:packages-per-page";

export function parsePackagePageSize(value: string | null) {
  return packagePageSizes.find((size) => String(size) === value);
}

export function readPackagePageSize(): PackagePageSize {
  try {
    return parsePackagePageSize(window.localStorage.getItem(storageKey)) ?? 50;
  } catch {
    return 50;
  }
}

export function writePackagePageSize(size: PackagePageSize): boolean {
  try {
    window.localStorage.setItem(storageKey, String(size));
    return true;
  } catch {
    return false;
  }
}
