import { tableFeatures, useTable } from "@tanstack/react-table";
import {
  measureElement,
  useWindowVirtualizer,
  windowScroll,
} from "@tanstack/react-virtual";
import {
  type ReactNode,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";

const features = tableFeatures({});
const estimatedRowHeight = 40;

interface VirtualTableProps<T> {
  data: T[];
  columns: { header: string; cell: (item: T) => ReactNode }[];
  label: string;
}

function useTableLayout() {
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
  }, []);

  return { ref, scrollMargin, scrollable };
}

export function VirtualTable<T>({
  data,
  columns,
  label,
}: VirtualTableProps<T>) {
  const caption = useId();
  const { ref, scrollMargin, scrollable } = useTableLayout();
  const virtualizer = useWindowVirtualizer<HTMLTableRowElement>({
    count: data.length,
    scrollMargin,
    overscan: 8,
    estimateSize: () => estimatedRowHeight,
    // Hidden rows and non-layout environments must not collapse the entire
    // list into the viewport while waiting for real measurements.
    measureElement: (row, entry, instance) =>
      measureElement(row, entry, instance) || estimatedRowHeight,
    scrollToFn: (offset, options, instance) => {
      if (offset + (options.adjustments ?? 0) !== window.scrollY) {
        windowScroll(offset, options, instance);
      }
    },
  });
  const items = virtualizer.getVirtualItems();
  const first = items[0];
  const last = items.at(-1);
  const before = first ? first.start - scrollMargin : 0;
  const after =
    virtualizer.getTotalSize() - (last ? last.end - scrollMargin : 0);

  // Filtering happens upstream. Model only the window, so a streamed update
  // doesn't rebuild thousands of table rows. Keep the original absolute index.
  const definitions = useMemo(
    () => columns.map(({ header }, index) => ({ id: String(index), header })),
    [columns],
  );
  const table = useTable({ features, columns: definitions, data: items });

  return (
    <div
      className="virtual-table"
      role="region"
      aria-labelledby={caption}
      tabIndex={scrollable ? 0 : undefined}
    >
      <table ref={ref} aria-rowcount={data.length + 1}>
        <caption className="visually-hidden" id={caption}>
          {label}
        </caption>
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
        <tbody>
          {before > 0 && (
            <tr aria-hidden="true" style={{ height: before }}>
              <td colSpan={columns.length} />
            </tr>
          )}
          {table.getRowModel().rows.map((row) => {
            const { index, key } = row.original;
            const item = data[index]!;
            return (
              <tr
                key={key}
                aria-rowindex={index + 2}
                data-index={index}
                ref={virtualizer.measureElement}
              >
                {row.getAllCells().map(({ column }, i) => {
                  const content = columns[i]!.cell(item);
                  return i === 0 ? (
                    <th key={column.id} scope="row">
                      {content}
                    </th>
                  ) : (
                    <td key={column.id}>{content}</td>
                  );
                })}
              </tr>
            );
          })}
          {after > 0 && (
            <tr aria-hidden="true" style={{ height: after }}>
              <td colSpan={columns.length} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
