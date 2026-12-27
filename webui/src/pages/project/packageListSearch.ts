export const packagePageSizes = [25, 50, 100] as const;
type PageSize = (typeof packagePageSizes)[number];

export type PackageListSearch = {
  q: string;
  page: number;
  pageSize: PageSize;
};

function integer(value: unknown) {
  return typeof value === "string" && /^\d+$/.test(value)
    ? Number(value)
    : value;
}

export function readPackageListSearch(
  search: Record<string, unknown>,
): PackageListSearch {
  const size = integer(search.pageSize);
  const pageSize = packagePageSizes.find((option) => option === size) ?? 50;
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
      typeof page === "number" &&
      Number.isSafeInteger(page) &&
      page >= 1 &&
      Number.isSafeInteger((page - 1) * pageSize)
        ? page
        : 1,
    pageSize,
  };
}

export function packageListUrl({ q, page, pageSize }: PackageListSearch) {
  return {
    q: q || undefined,
    page: page === 1 ? undefined : page,
    pageSize: pageSize === 50 ? undefined : pageSize,
  };
}

export function validatePackageListSearch(
  search: Record<string, unknown>,
): Partial<PackageListSearch> {
  return packageListUrl(readPackageListSearch(search));
}
