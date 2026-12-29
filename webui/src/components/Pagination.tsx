import { useId, useRef, useState } from "react";
import {
  pageSizes,
  parsePageSize,
  usePageSize,
  writePageSize,
  type PageSize,
} from "../pagination/pageSizePreference";

export interface PaginationProps {
  label: string;
  page?: number;
  start?: number;
  end?: number;
  total?: number;
  pageCount?: number;
  onPageChange?: (page: number) => void;
  onPrevious?: () => void;
  onNext?: () => void;
  onFirst?: () => void;
  onPageSizeChange?: (size: PageSize) => void;
}

const control =
  "tw:min-h-8 tw:rounded-md tw:border tw:border-button-outline tw:bg-background tw:px-2 tw:py-1 tw:text-foreground tw:enabled:hover:bg-accent tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus tw:disabled:opacity-50";

export function Pagination({
  label,
  page,
  start,
  end,
  total,
  pageCount,
  onPageChange,
  onPrevious,
  onNext,
  onFirst,
  onPageSizeChange = writePageSize,
}: PaginationProps) {
  const sizeId = useId();
  const pageId = useId();
  const pageInput = useRef<HTMLInputElement>(null);
  const pageSize = usePageSize();
  const [draft, setDraft] = useState({ page, value: String(page ?? "") });
  if (draft.page !== page) setDraft({ page, value: String(page ?? "") });
  function goToPage() {
    const input = pageInput.current;
    if (input?.reportValidity()) onPageChange?.(input.valueAsNumber);
  }
  return (
    <nav
      aria-label={`${label} pagination`}
      className="tw:my-3 tw:flex tw:flex-wrap tw:items-center tw:gap-x-4 tw:gap-y-2 tw:text-sm"
    >
      <span role="status" className="tw:text-muted-foreground tw:tabular-nums">
        {start === undefined || end === undefined
          ? "Position unknown"
          : end === 0
            ? total
              ? `0 of ${total}`
              : "0 results"
            : `${start}–${end}${total === undefined ? "" : ` of ${total}`}`}
      </span>
      <div className="tw:flex tw:flex-wrap tw:items-center tw:gap-2">
        {onFirst && (
          <button className={control} type="button" onClick={onFirst}>
            First page
          </button>
        )}
        <button
          className={control}
          type="button"
          disabled={!onPrevious}
          onClick={onPrevious}
        >
          Previous
        </button>
        {page !== undefined &&
          (onPageChange && pageCount && pageCount > 1 ? (
            <div className="tw:flex tw:items-center tw:gap-1">
              <label htmlFor={pageId}>Page</label>
              {/* This field must not participate in any enclosing editor form. */}
              <input
                ref={pageInput}
                className={`${control} tw:w-20 tw:tabular-nums`}
                id={pageId}
                form={`${pageId}-standalone`}
                type="number"
                min={1}
                max={pageCount}
                value={draft.value}
                onChange={(event) =>
                  setDraft({ page, value: event.currentTarget.value })
                }
                required
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault();
                    goToPage();
                  }
                }}
              />
              <span>of {pageCount}</span>
              <button className={control} type="button" onClick={goToPage}>
                Go
              </button>
            </div>
          ) : (
            <span className="tw:tabular-nums">
              Page {page}
              {pageCount ? ` of ${pageCount}` : ""}
            </span>
          ))}
        <button
          className={control}
          type="button"
          disabled={!onNext}
          onClick={onNext}
        >
          Next
        </button>
      </div>
      <div className="tw:flex tw:items-center tw:gap-2">
        <label htmlFor={sizeId}>Per page</label>
        <select
          className={control}
          id={sizeId}
          value={pageSize}
          onChange={(event) => {
            const size = parsePageSize(event.currentTarget.value);
            if (size !== undefined) onPageSizeChange(size);
          }}
        >
          {pageSizes.map((size) => (
            <option key={size} value={size}>
              {size}
            </option>
          ))}
        </select>
      </div>
    </nav>
  );
}
