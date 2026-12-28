import { tableFeatures, useTable } from "@tanstack/react-table";
import {
  measureElement,
  useWindowVirtualizer,
  windowScroll,
} from "@tanstack/react-virtual";
import {
  type ReactNode,
  useCallback,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";

const features = tableFeatures({});
const estimatedRowHeight = 40;

type DetailsWrapper = (content: ReactNode, open: boolean) => ReactNode;

interface VirtualTableProps<T> {
  data: T[];
  columns: { header: string; width?: string; cell: (item: T) => ReactNode }[];
  label: string;
  minWidth?: string;
  expandable?: {
    getKey: (item: T) => string;
    expandedKey: string | null;
    renderDetails: (item: T, wrap: DetailsWrapper) => ReactNode;
  };
}

function useTableLayout(minWidth: string | undefined) {
  const ref = useRef<HTMLTableElement>(null);
  const [scrollMargin, setScrollMargin] = useState(0);
  const [scrollable, setScrollable] = useState(false);

  useLayoutEffect(() => {
    const table = ref.current!;
    const head = table.tHead!;
    const wrapper = table.parentElement!;
    let tableTop: number;

    // The horizontal scroller is also the sticky containing block. Track the
    // window inside it without reading layout or rendering React on each pixel.
    function positionHeader() {
      head.style.setProperty(
        "--table-offset",
        `${window.scrollY - tableTop}px`,
      );
    }

    function measure() {
      tableTop = table.getBoundingClientRect().top + window.scrollY;
      setScrollMargin(tableTop + head.offsetHeight);
      setScrollable(table.scrollWidth > wrapper.clientWidth);
      positionHeader();
    }

    measure();
    const observer =
      typeof ResizeObserver === "undefined"
        ? undefined
        : new ResizeObserver(measure);
    observer?.observe(document.body);
    observer?.observe(wrapper);
    observer?.observe(head);
    window.addEventListener("scroll", positionHeader);
    return () => {
      observer?.disconnect();
      window.removeEventListener("scroll", positionHeader);
    };
  }, [minWidth]);

  return { ref, scrollMargin, scrollable };
}

export function VirtualTable<T>({
  data,
  columns,
  label,
  minWidth,
  expandable,
}: VirtualTableProps<T>) {
  const caption = useId();
  const { ref, scrollMargin, scrollable } = useTableLayout(minWidth);
  const getKey = expandable?.getKey;
  const expandedKey = expandable?.expandedKey;
  const getItemKey = useCallback(
    (index: number) => getKey?.(data[index]!) ?? index,
    [data, getKey],
  );
  const expandedIndex = useMemo(
    () =>
      getKey && expandedKey != null
        ? data.findIndex((item) => getKey(item) === expandedKey)
        : -1,
    [data, expandedKey, getKey],
  );
  const baseSizes = useRef(new Map<string | number | bigint, number>());
  const anchorAllowed = useRef(true);
  useLayoutEffect(() => {
    anchorAllowed.current = true;
  }, [expandedKey]);
  useLayoutEffect(() => {
    if (!getKey) return;
    const releaseAnchor = () => {
      anchorAllowed.current = false;
    };
    window.addEventListener("wheel", releaseAnchor, { passive: true });
    window.addEventListener("touchmove", releaseAnchor, { passive: true });
    window.addEventListener("pointerdown", releaseAnchor);
    window.addEventListener("keydown", releaseAnchor);
    return () => {
      window.removeEventListener("wheel", releaseAnchor);
      window.removeEventListener("touchmove", releaseAnchor);
      window.removeEventListener("pointerdown", releaseAnchor);
      window.removeEventListener("keydown", releaseAnchor);
    };
  }, [getKey]);
  const virtualizer = useWindowVirtualizer<
    HTMLTableRowElement | HTMLTableSectionElement
  >({
    count: data.length,
    ...(getKey ? { getItemKey } : {}),
    scrollMargin,
    overscan: 8,
    estimateSize: () => estimatedRowHeight,
    // Hidden rows and non-layout environments must not collapse the entire
    // list into the viewport while waiting for real measurements.
    measureElement: (row, entry, instance) => {
      if (row instanceof HTMLTableSectionElement && row.rows.length > 1) {
        const key = instance.options.getItemKey(instance.indexFromElement(row));
        baseSizes.current.set(
          key,
          row.rows[0]!.offsetHeight || estimatedRowHeight,
        );
      }
      return measureElement(row, entry, instance) || estimatedRowHeight;
    },
    scrollToFn: (offset, options, instance) => {
      if (offset + (options.adjustments ?? 0) !== window.scrollY) {
        windowScroll(offset, options, instance);
      }
    },
  });
  virtualizer.shouldAdjustScrollPositionOnItemSizeChange = getKey
    ? (item, delta, instance) => {
        const scrollOffset = instance.scrollOffset ?? window.scrollY;
        const baseSize = baseSizes.current.get(item.key);
        if (baseSize !== undefined && item.key !== expandedKey && delta < 0) {
          if (item.size + delta <= baseSize) baseSizes.current.delete(item.key);
          if (!anchorAllowed.current) return false;
          const anchor =
            expandedKey == null
              ? undefined
              : instance.elementsCache.get(expandedKey);
          // The old disclosure may be below the viewport top but above the
          // newly activated row. Keep that row still while the old one exits.
          if (
            anchor instanceof HTMLTableSectionElement &&
            item.index < expandedIndex
          ) {
            const rect = anchor.rows[0]!.getBoundingClientRect();
            if (rect.bottom > 0 && rect.top < window.innerHeight) return true;
          }
          return item.end <= scrollOffset;
        }
        return instance.itemSizeCache.has(item.key)
          ? item.end <= scrollOffset && instance.scrollDirection !== "backward"
          : item.start < scrollOffset;
      }
    : undefined;
  const items = virtualizer.getVirtualItems();
  const first = items[0];
  const last = items.at(-1);
  const before = first ? first.start - scrollMargin : 0;
  const after =
    virtualizer.getTotalSize() - (last ? last.end - scrollMargin : 0);

  useLayoutEffect(() => {
    if (!getKey) return;
    for (const [key, baseSize] of baseSizes.current) {
      if (key === expandedKey || items.some((item) => item.key === key))
        continue;
      // A virtualized-away exit can't report its collapsed height.
      const index = data.findIndex((item) => getKey(item) === key);
      if (index >= 0) virtualizer.resizeItem(index, baseSize);
      else virtualizer.itemSizeCache.delete(key);
      baseSizes.current.delete(key);
    }
  }, [data, expandedKey, getKey, items, virtualizer]);

  // Filtering happens upstream. Model only the window, so a streamed update
  // doesn't rebuild thousands of table rows. Keep the original absolute index.
  const definitions = useMemo(
    () => columns.map(({ header }, index) => ({ id: String(index), header })),
    [columns],
  );
  const table = useTable({ features, columns: definitions, data: items });

  function spacer(height: number) {
    return height > 0 ? (
      <tr aria-hidden="true" style={{ height }}>
        <td colSpan={columns.length} />
      </tr>
    ) : null;
  }

  const rows = table.getRowModel().rows.map((row) => {
    const { index, key } = row.original;
    const item = data[index]!;
    const rowIndex =
      index + 2 + Number(expandedIndex >= 0 && expandedIndex < index);
    const cells = row.getAllCells().map(({ column }, i) => {
      const content = columns[i]!.cell(item);
      return i === 0 ? (
        <th key={column.id} scope="row">
          {content}
        </th>
      ) : (
        <td key={column.id}>{content}</td>
      );
    });
    return expandable ? (
      <tbody key={key} data-index={index} ref={virtualizer.measureElement}>
        <tr aria-rowindex={rowIndex}>{cells}</tr>
        {expandable.renderDetails(item, (content, open) => (
          <tr
            className="build-inline-details-row"
            aria-hidden={!open || undefined}
            aria-rowindex={open ? rowIndex + 1 : undefined}
          >
            <td className="build-inline-details-cell" colSpan={columns.length}>
              {content}
            </td>
          </tr>
        ))}
      </tbody>
    ) : (
      <tr
        key={key}
        aria-rowindex={rowIndex}
        data-index={index}
        ref={virtualizer.measureElement}
      >
        {cells}
      </tr>
    );
  });

  return (
    <div
      className="virtual-table"
      style={expandable ? { overflowAnchor: "none" } : undefined}
      role="region"
      aria-labelledby={caption}
      tabIndex={scrollable ? 0 : undefined}
    >
      <table
        ref={ref}
        style={minWidth ? { minInlineSize: minWidth } : undefined}
        aria-rowcount={data.length + 1 + Number(expandedIndex >= 0)}
      >
        <caption className="tw:sr-only" id={caption}>
          {label}
        </caption>
        <colgroup>
          {definitions.map(({ id }, index) => (
            <col key={id} style={{ width: columns[index]!.width }} />
          ))}
        </colgroup>
        <thead>
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} aria-rowindex={1}>
              {group.headers.map((header) => (
                <th key={header.id} scope="col">
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        {expandable ? (
          <>
            {before > 0 && <tbody aria-hidden="true">{spacer(before)}</tbody>}
            {rows}
            {after > 0 && <tbody aria-hidden="true">{spacer(after)}</tbody>}
          </>
        ) : (
          <tbody>
            {spacer(before)}
            {rows}
            {spacer(after)}
          </tbody>
        )}
      </table>
    </div>
  );
}
