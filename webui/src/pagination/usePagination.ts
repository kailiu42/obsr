import { useEffect, useMemo, useState } from "react";
import type { PaginationProps } from "../components/Pagination";
import { usePageSize, type PageSize } from "./pageSizePreference";

type Controls = Omit<PaginationProps, "label">;

function pageCountFor(total: number, size: PageSize) {
  return Math.max(1, Math.ceil(total / size));
}

function numberedControls(
  page: number,
  size: PageSize,
  total: number,
  onPageChange: (page: number) => void,
): Controls {
  const pageCount = pageCountFor(total, size);
  return {
    page,
    pageCount,
    total,
    start: total === 0 ? 0 : (page - 1) * size + 1,
    end: Math.min(page * size, total),
    onPageChange,
    onPrevious: page > 1 ? () => onPageChange(page - 1) : undefined,
    onNext: page < pageCount ? () => onPageChange(page + 1) : undefined,
  };
}

function useScopedPage(scope: string, total: number) {
  const pageSize = usePageSize();
  const [position, setPosition] = useState({ scope, pageSize, page: 1 });
  const sameList = position.scope === scope && position.pageSize === pageSize;
  const requestedPage = sameList ? position.page : 1;
  const page = Math.min(requestedPage, pageCountFor(total, pageSize));
  if (!sameList || page !== position.page)
    setPosition({ scope, pageSize, page });
  return {
    pageSize,
    page,
    setPage: (page: number) => setPosition({ scope, pageSize, page }),
  };
}

type ClientPage<Items> = {
  items: Items;
  page: number;
  pageSize: PageSize;
  goToPage: (page: number) => void;
  pagination: Controls;
};

export function useClientPagination<T>(
  items: T[],
  scope?: string,
): ClientPage<T[]>;
export function useClientPagination<T>(
  items: readonly T[],
  scope?: string,
): ClientPage<readonly T[]>;
export function useClientPagination<T>(
  items: readonly T[],
  scope = "",
): ClientPage<readonly T[]> {
  const { page, pageSize, setPage } = useScopedPage(scope, items.length);
  const offset = (page - 1) * pageSize;
  const visibleItems = useMemo(
    () =>
      items.length <= pageSize ? items : items.slice(offset, offset + pageSize),
    [items, offset, pageSize],
  );
  return {
    items: visibleItems,
    page,
    pageSize,
    goToPage: setPage,
    pagination: numberedControls(page, pageSize, items.length, setPage),
  };
}

type CursorPosition = {
  cursor: string | undefined;
  offset: number | undefined;
};

export function useCursorPagination(
  scope: string,
  initialCursor?: string,
  onCursorChange?: (cursor?: string, replace?: boolean) => void,
) {
  const pageSize = usePageSize();
  const [state, setState] = useState(() => ({
    scope,
    pageSize,
    initialCursor,
    positions: [
      { cursor: initialCursor, offset: initialCursor ? undefined : 0 },
    ] as CursorPosition[],
    index: 0,
    resetFrom: undefined as string | undefined,
  }));
  const sameScope = state.scope === scope;
  const sameSize = state.pageSize === pageSize;
  const resettingUrl = Boolean(
    onCursorChange &&
    initialCursor !== undefined &&
    (!sameSize || (sameScope && state.resetFrom === initialCursor)),
  );
  const urlCursor = resettingUrl ? undefined : initialCursor;
  const currentIndex = onCursorChange
    ? state.positions.findIndex(({ cursor }) => cursor === urlCursor)
    : state.initialCursor === initialCursor
      ? state.index
      : -1;
  const reuse = sameScope && sameSize && currentIndex >= 0;
  const root = !sameSize ? undefined : urlCursor;
  const positions = reuse
    ? state.positions
    : [{ cursor: root, offset: root ? undefined : 0 }];
  const index = reuse ? currentIndex : 0;
  const resetFrom = resettingUrl ? initialCursor : undefined;
  if (!reuse || resetFrom !== state.resetFrom) {
    setState({ scope, pageSize, initialCursor, positions, index, resetFrom });
  }
  useEffect(() => {
    if (resettingUrl) onCursorChange?.(undefined, true);
  }, [resettingUrl, onCursorChange]);

  const { cursor, offset } = positions[index]!;
  const navigate = (positions: CursorPosition[], index: number) => {
    setState({ scope, pageSize, initialCursor, positions, index, resetFrom });
    onCursorChange?.(positions[index]!.cursor);
  };

  return {
    cursor,
    pageSize,
    getPagination(
      count: number | undefined,
      nextCursor?: string | null,
    ): Controls {
      const knownPosition = offset !== undefined && count !== undefined;
      const hasNext =
        count !== undefined && nextCursor && nextCursor !== cursor;
      return {
        page: offset === undefined ? undefined : index + 1,
        start: knownPosition ? (count === 0 ? 0 : offset + 1) : undefined,
        end: knownPosition ? (count === 0 ? 0 : offset + count) : undefined,
        total: !hasNext && knownPosition ? offset + count : undefined,
        onPrevious:
          index > 0 ? () => navigate(positions, index - 1) : undefined,
        onNext: hasNext
          ? () => {
              const next = {
                cursor: nextCursor,
                offset: offset === undefined ? undefined : offset + count,
              };
              const trail =
                positions[index + 1]?.cursor === nextCursor
                  ? positions
                  : [...positions.slice(0, index + 1), next];
              navigate(trail, index + 1);
            }
          : undefined,
        onFirst:
          offset === undefined
            ? () =>
                navigate([{ cursor: undefined, offset: 0 }, ...positions], 0)
            : undefined,
      };
    },
  };
}
