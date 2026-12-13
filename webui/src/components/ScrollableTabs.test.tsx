import { lazyRouteComponent } from "@tanstack/react-router";
import { expect, test, vi } from "vitest";
import { withTabs } from "./ScrollableTabs";

test("tabbed routes preload a lazy page only until it is ready", async () => {
  const importer = vi.fn(async () => ({ default: () => null }));
  const layout = withTabs(lazyRouteComponent(importer));

  expect(importer).not.toHaveBeenCalled();
  await layout.preload?.();
  expect(importer).toHaveBeenCalledOnce();
  expect(layout.preload?.()).toBeUndefined();
  expect(withTabs(() => null).preload?.()).toBeUndefined();
});
