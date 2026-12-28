import type { PackagePageSize } from "./packagePageSizePreference";

type PackageListSearch = {
  q: string;
  page: number;
};

export type PackageListRequest = PackageListSearch & {
  pageSize: PackagePageSize;
};

function integer(value: unknown) {
  return typeof value === "string" && /^\d+$/.test(value)
    ? Number(value)
    : value;
}

export function readPackageListSearch(
  search: Record<string, unknown>,
): PackageListSearch {
  const page = integer(search.page);
  const q = search.q;
  return {
    q:
      typeof q === "string" && !q.includes("\0")
        ? q.trim()
        : typeof q === "number" || typeof q === "boolean"
          ? String(q)
          : "",
    page:
      typeof page === "number" && Number.isSafeInteger(page) && page >= 1
        ? page
        : 1,
  };
}

export function packageListUrl({ q, page }: PackageListSearch) {
  return {
    q: q || undefined,
    page: page === 1 ? undefined : page,
  };
}

export function packageListRequest(
  search: Record<string, unknown>,
  pageSize: PackagePageSize,
): PackageListRequest {
  const { q, page } = readPackageListSearch(search);
  return {
    q,
    page: Number.isSafeInteger((page - 1) * pageSize) ? page : 1,
    pageSize,
  };
}

export function validatePackageListSearch(
  search: Record<string, unknown>,
): Partial<PackageListSearch> {
  return packageListUrl(readPackageListSearch(search));
}
