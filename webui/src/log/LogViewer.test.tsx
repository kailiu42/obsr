import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { liveLog } from "../test/fixtures/logs";
import { appendChunk, appendSnapshot, restartLog } from "./logBuffer";
import { LogViewer } from "./LogViewer";
import { useLiveLog } from "./useLiveLog";

vi.mock("./useLiveLog");

const target = {
  project: "Factory",
  package: "example",
  repository: "standard",
  arch: "x86_64",
};
const rowHeight = 22;
const initialViewportHeight = 5 * rowHeight;
const errorRow = 8;
const text =
  Array.from({ length: 39 }, (_, row) =>
    row === errorRow ? "error: build failed\n" : `Compiling file ${row}\n`,
  ).join("") + "Partial line";
const snapshot = {
  ...liveLog,
  start_offset: 0,
  end_offset: text.length,
  text,
  truncated_before: false,
};

let hidden: boolean;
let viewportHeight: number;
const elementPrototype = Element.prototype;
const originalScrollTo = Object.getOwnPropertyDescriptor(
  elementPrototype,
  "scrollTo",
);

beforeEach(() => {
  hidden = false;
  viewportHeight = initialViewportHeight;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  vi.useFakeTimers({
    toFake: ["requestAnimationFrame", "cancelAnimationFrame"],
  });

  // Give the real virtualizer layout in jsdom. The spacer's rendered height
  // governs clamping; scroll events are delivered separately from writes.
  const geometry = {
    clientWidth: () => 640,
    clientHeight: () => viewportHeight,
    scrollHeight: (element: Element) =>
      Number.parseFloat(
        element.querySelector<HTMLElement>(".log-lines")?.style.height ?? "",
      ) || 0,
  };
  for (const key of ["clientWidth", "clientHeight", "scrollHeight"] as const) {
    const original = Object.getOwnPropertyDescriptor(
      elementPrototype,
      key,
    )!.get!;
    vi.spyOn(elementPrototype, key, "get").mockImplementation(function (
      this: Element,
    ) {
      return this.classList.contains("log-viewport")
        ? geometry[key](this)
        : original.call(this);
    });
  }
  Object.defineProperty(elementPrototype, "scrollTo", {
    configurable: true,
    value(this: Element, { top }: ScrollToOptions) {
      this.scrollTop = Math.max(
        0,
        Math.min(top ?? this.scrollTop, this.scrollHeight - this.clientHeight),
      );
    },
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  if (originalScrollTo) {
    Object.defineProperty(elementPrototype, "scrollTo", originalScrollTo);
  } else {
    Reflect.deleteProperty(elementPrototype, "scrollTo");
  }
});

function frame() {
  act(() => {
    vi.advanceTimersToNextFrame();
  });
}

function visibilityChange(isHidden: boolean) {
  hidden = isHidden;
  fireEvent(document, new Event("visibilitychange"));
}

function followButton(name: "Pause" | "Follow") {
  return screen.getByRole("button", { name });
}

function mountLog() {
  let buffer = appendSnapshot(restartLog(snapshot.attempt), snapshot);
  const viewer = <LogViewer target={target} snapshot={snapshot} />;
  const publish = () => {
    vi.mocked(useLiveLog).mockReturnValue({
      buffer,
      job: snapshot.job,
      mode: "live",
    });
  };
  publish();
  const { rerender } = render(viewer);
  const viewport = screen.getByRole("log", { name: "Build output" });
  const scroll = () => fireEvent.scroll(viewport);
  const end = () => viewport.scrollHeight - viewport.clientHeight;

  expect(viewport.scrollTop).toBe(40 * rowHeight - initialViewportHeight);
  scroll();
  frame();
  frame();

  return {
    viewport,
    end,
    append(text: string) {
      const offset = buffer.offset;
      buffer = appendChunk(
        buffer,
        { attempt: snapshot.attempt, offset, text },
        offset + text.length,
      );
      publish();
      rerender(<LogViewer target={target} snapshot={snapshot} />);
    },
    moveTo(top: number) {
      viewport.scrollTop = top;
      scroll();
    },
    scroll,
  };
}

test("recovers at visibility regain without a new log batch", () => {
  const { viewport, end, moveTo, append } = mountLog();
  visibilityChange(true);
  moveTo(220);
  append("\nOutput while hidden\n");

  expect(followButton("Pause")).toBeVisible();
  expect(viewport.scrollTop).toBe(220);
  visibilityChange(false);
  expect(viewport.scrollTop).toBe(220);
  frame();

  expect(viewport.scrollTop).toBe(end());
  expect(followButton("Pause")).toBeVisible();
});

test("recovers on window focus without a visibility change", () => {
  const { viewport, end } = mountLog();
  // The browser can retain a stale scroll position without delivering a scroll
  // or visibility event to the viewer.
  viewport.scrollTop = 220;
  fireEvent.focus(window);
  expect(viewport.scrollTop).toBe(220);
  frame();

  expect(viewport.scrollTop).toBe(end());
  expect(followButton("Pause")).toBeVisible();
});

test("follows consecutive reconnect batches before the recovery frame", () => {
  const { viewport, end, moveTo, append, scroll } = mountLog();
  visibilityChange(true);
  moveTo(220);
  visibilityChange(false);

  append("\nFirst reconnect batch\n");
  const firstEnd = end();
  expect(viewport.scrollTop).toBe(firstEnd);
  append("Second reconnect batch\n");
  expect(viewport.scrollTop).toBe(firstEnd + rowHeight);
  scroll();
  frame();

  expect(viewport.scrollTop).toBe(end());
  expect(followButton("Pause")).toBeVisible();
});

test("follows an offset-only append that extends the partial last row", () => {
  const { viewport, end, append } = mountLog();
  const previousEnd = end();
  viewport.scrollTop = 220;
  append(" continued");

  expect(end()).toBe(previousEnd);
  expect(viewport.scrollTop).toBe(previousEnd);
  expect(followButton("Pause")).toBeVisible();
});

test("does not pause on a backward read-back of a programmatic scroll", () => {
  const { viewport, end, scroll } = mountLog();
  const previousEnd = end();
  viewportHeight += 2 * rowHeight;
  fireEvent.focus(window);
  frame();
  expect(viewport.scrollTop).toBe(previousEnd - 2 * rowHeight);

  // Restore the geometry before the browser delivers the scroll event: the
  // write reads back at its target, but that target is no longer at the end.
  viewportHeight = initialViewportHeight;
  scroll();
  expect(viewport.scrollTop).toBeLessThan(end());
  expect(followButton("Pause")).toBeVisible();
});

test("visible user upscroll pauses even before a programmatic write reads back", () => {
  const { viewport, end, moveTo, append } = mountLog();
  append("\nMore output\n");
  expect(viewport.scrollTop).toBe(end());
  fireEvent.focus(window);
  moveTo(220);
  frame();

  expect(followButton("Follow")).toBeVisible();
  expect(viewport.scrollTop).toBe(220);
});

test.each([
  { button: "Pause", top: 220 },
  {
    button: "Previous error",
    top: (errorRow + 0.5) * rowHeight - initialViewportHeight / 2,
  },
])(
  "$button wins over queued recovery until Follow is clicked",
  ({ button, top }) => {
    const { viewport, end, append, scroll } = mountLog();
    viewport.scrollTop = 220;
    fireEvent.focus(window);
    fireEvent.click(screen.getByRole("button", { name: button }));

    expect(followButton("Follow")).toBeVisible();
    expect(viewport.scrollTop).toBe(top);
    scroll();
    frame();
    expect(viewport.scrollTop).toBe(top);

    append("\nMore output while paused\n");
    fireEvent.focus(window);
    frame();
    expect(viewport.scrollTop).toBe(top);
    expect(followButton("Follow")).toBeVisible();

    fireEvent.click(followButton("Follow"));
    expect(viewport.scrollTop).toBe(end());
    expect(followButton("Pause")).toBeVisible();
  },
);
