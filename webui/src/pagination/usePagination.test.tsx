import {
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  within,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Pagination } from "../components/Pagination";
import { readPageSize, writePageSize } from "./pageSizePreference";
import { useClientPagination, useCursorPagination } from "./usePagination";

const key = "obsr:packages-per-page";
const data = Array.from({ length: 101 }, (_, index) => index + 1);

beforeEach(() => writePageSize(50));
afterEach(() => vi.restoreAllMocks());

function SampleList({ label }: { label: string }) {
  const { items, pagination } = useClientPagination(data);
  return (
    <section aria-label={label}>
      <p>
        {items[0]} to {items.at(-1)}
      </p>
      <Pagination label={label} {...pagination} />
    </section>
  );
}

describe("shared pagination", () => {
  it("keeps positions independent, resets both lists on a size change and persists it", () => {
    render(
      <>
        <SampleList label="Projects" />
        <SampleList label="Packages" />
      </>,
    );
    const projects = within(screen.getByRole("region", { name: "Projects" }));
    const packages = within(screen.getByRole("region", { name: "Packages" }));
    fireEvent.click(projects.getByRole("button", { name: "Next" }));
    expect(projects.getByText("51 to 100")).toBeVisible();
    expect(packages.getByText("1 to 50")).toBeVisible();

    fireEvent.change(packages.getByLabelText("Per page"), {
      target: { value: "25" },
    });
    expect(projects.getByText("1 to 25")).toBeVisible();
    expect(packages.getByText("1 to 25")).toBeVisible();
    expect(localStorage.getItem(key)).toBe("25");
    fireEvent.change(projects.getByLabelText("Page"), {
      target: { value: "5" },
    });
    fireEvent.click(projects.getByRole("button", { name: "Go" }));
    expect(projects.getByText("101 to 101")).toBeVisible();
    expect(projects.getByRole("status")).toHaveTextContent("101–101 of 101");
    expect(projects.getByRole("button", { name: "Next" })).toBeDisabled();
  });

  it("shares an in-memory preference if writes fail, and handles cross-tab updates", () => {
    const setItem = vi
      .spyOn(Storage.prototype, "setItem")
      .mockImplementation(() => {
        throw new Error("Storage unavailable");
      });
    render(
      <>
        <SampleList label="Projects" />
        <SampleList label="Packages" />
      </>,
    );
    fireEvent.change(
      within(screen.getByRole("region", { name: "Packages" })).getByLabelText(
        "Per page",
      ),
      {
        target: { value: "25" },
      },
    );
    expect(screen.getAllByText("1 to 25")).toHaveLength(2);
    expect(localStorage.getItem(key)).toBe("50");
    setItem.mockRestore();
    act(() =>
      window.dispatchEvent(
        new StorageEvent("storage", { key, newValue: "100" }),
      ),
    );
    expect(screen.getAllByText("1 to 100")).toHaveLength(2);
    act(() =>
      window.dispatchEvent(
        new StorageEvent("storage", {
          key,
          newValue: "25",
          storageArea: sessionStorage,
        }),
      ),
    );
    expect(screen.getAllByText("1 to 100")).toHaveLength(2);
    act(() =>
      window.dispatchEvent(
        new StorageEvent("storage", { key, newValue: "200" }),
      ),
    );
    expect(screen.getAllByText("1 to 50")).toHaveLength(2);
  });

  it("uses the default for blocked reads or an invalid stored value", () => {
    const getItem = vi.spyOn(Storage.prototype, "getItem");
    getItem.mockImplementation(() => {
      throw new Error("Storage blocked");
    });
    writePageSize(25);
    window.dispatchEvent(new StorageEvent("storage"));
    expect(readPageSize()).toBe(50);
    getItem.mockReturnValue("050");
    writePageSize(100);
    window.dispatchEvent(new StorageEvent("storage"));
    expect(readPageSize()).toBe(50);
  });

  it("clamps after a live shrink, keeps that page on growth, and resets on filtering", () => {
    const { result, rerender } = renderHook(
      ({ items, scope }) => useClientPagination(items, scope),
      { initialProps: { items: data, scope: "" } },
    );
    act(() => result.current.goToPage(3));
    expect(result.current.items).toEqual([101]);
    rerender({ items: data.slice(0, 52), scope: "" });
    expect(result.current.items).toEqual([51, 52]);
    rerender({ items: data, scope: "" });
    expect(result.current.items[0]).toBe(51);
    rerender({ items: data.slice(20), scope: "filtered" });
    expect(result.current.items[0]).toBe(21);
    rerender({ items: [], scope: "empty" });
    expect(result.current.pagination).toMatchObject({
      start: 0,
      end: 0,
      total: 0,
    });
  });

  it("tracks real cursor ranges and discards visited cursors when the scope or size changes", () => {
    const { result, rerender } = renderHook(
      ({ scope }) => useCursorPagination(scope),
      {
        initialProps: { scope: "a" },
      },
    );
    expect(result.current.getPagination(50, "next").total).toBeUndefined();
    act(() => result.current.getPagination(50, "next").onNext!());
    expect(result.current.cursor).toBe("next");
    expect(result.current.getPagination(undefined).total).toBeUndefined();
    expect(result.current.getPagination(undefined).onPrevious).toBeDefined();
    expect(result.current.getPagination(12)).toMatchObject({
      page: 2,
      start: 51,
      end: 62,
      total: 62,
    });
    act(() => result.current.getPagination(12).onPrevious!());
    expect(result.current.cursor).toBeUndefined();
    act(() => result.current.getPagination(50, "stale").onNext!());
    rerender({ scope: "b" });
    expect(result.current.cursor).toBeUndefined();
    act(() => result.current.getPagination(50, "another").onNext!());
    act(() => writePageSize(25));
    expect(result.current.cursor).toBeUndefined();
  });

  it("does not invent an absolute range for a cursor deep link", () => {
    const { result } = renderHook(() =>
      useCursorPagination("history", "deep-link"),
    );
    expect(result.current.cursor).toBe("deep-link");
    const controls = result.current.getPagination(3);
    expect(controls.page).toBeUndefined();
    expect(controls.total).toBeUndefined();
    act(() => controls.onFirst!());
    expect(result.current.cursor).toBeUndefined();
    expect(result.current.getPagination(50, "more").page).toBe(1);
  });

  it("does not let page validation block an enclosing editor form", () => {
    render(
      <form aria-label="Editor">
        <SampleList label="Repositories" />
      </form>,
    );
    fireEvent.change(screen.getByLabelText("Page"), { target: { value: "0" } });
    expect(screen.getByLabelText("Page")).toBeInvalid();
    expect(screen.getByRole("form", { name: "Editor" })).toBeValid();
  });
});
