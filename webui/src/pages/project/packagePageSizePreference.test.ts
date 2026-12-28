import { afterEach, expect, test, vi } from "vitest";
import {
  readPackagePageSize,
  writePackagePageSize,
} from "./packagePageSizePreference";

const key = "obsr:packages-per-page";

afterEach(() => {
  vi.restoreAllMocks();
  localStorage.removeItem(key);
});

test.each([null, "", "025", " 25", "25.0", "75", "invalid"])(
  "falls back to 50 for stored value %s",
  (value) => {
    if (value !== null) localStorage.setItem(key, value);
    expect(readPackagePageSize()).toBe(50);
  },
);

test.each([25, 50, 100] as const)("remembers the selected size %s", (size) => {
  writePackagePageSize(size);
  expect(readPackagePageSize()).toBe(size);
  expect(localStorage.getItem(key)).toBe(String(size));
});

test("falls back when storage access throws and reports the failed write", () => {
  vi.spyOn(window, "localStorage", "get").mockImplementation(() => {
    throw new DOMException("Storage is blocked", "SecurityError");
  });
  expect(readPackagePageSize()).toBe(50);
  expect(writePackagePageSize(25)).toBe(false);
});

test("keeps the previous preference when a write fails", () => {
  writePackagePageSize(100);
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
    throw new DOMException("Storage is full", "QuotaExceededError");
  });
  expect(writePackagePageSize(25)).toBe(false);
  expect(readPackagePageSize()).toBe(100);
});
