import { QueryClient } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { server } from "../../test/server";
import type { Schema } from "../client";
import { yoctoPlansOptions, yoctoUnitsOptions } from "./yoctoPlans";

const target = { project: "Factory", repository: "standard", arch: "x86_64" };
const plansPath = "/ui-api/v1/projects/Factory/yocto/plans";
const unitsPath = `${plansPath}/standard/x86_64/units`;
const sessionKey = "session";
const list = yoctoPlansOptions(target.project, sessionKey);
const oldPage = yoctoUnitsOptions(target, sessionKey, 1, "old-cursor", 50);

function plans(id: number): Schema["YoctoTargetPlan"][] {
  return [
    {
      repository: target.repository,
      arch: target.arch,
      installed: { id, generation: id, created_at: "2026-12-21T00:00:00Z" },
      requested_generation: id,
      phase: "idle",
    },
  ];
}

const newPage: Schema["YoctoUnitPage"] = {
  units: [{ unit: "new:target", pn: "new", layer: "Base", status: "failed" }],
  next_cursor: null,
};

test("discards new-plan units requested under an old plan cursor", async () => {
  const client = new QueryClient();
  client.setQueryData(list.queryKey, plans(1));
  const requests: string[] = [];
  server.use(
    http.get(unitsPath, ({ request }) => {
      expect(new URL(request.url).searchParams.get("cursor")).toBe(
        "old-cursor",
      );
      requests.push("units");
      return HttpResponse.json(newPage);
    }),
    http.get(plansPath, () => {
      requests.push("plans");
      return HttpResponse.json(plans(2));
    }),
  );

  try {
    await expect(client.fetchQuery(oldPage)).rejects.toThrow(
      "The installed plan changed",
    );
    expect(requests).toEqual(["units", "plans"]);
    expect(client.getQueryData(oldPage.queryKey)).toBeUndefined();
    expect(client.getQueryData(list.queryKey)).toEqual(plans(2));
  } finally {
    client.clear();
  }
});

test("cancelling the units query also cancels its plan check without publishing", async () => {
  const client = new QueryClient();
  client.setQueryData(list.queryKey, plans(1));
  let begin!: (signal: AbortSignal) => void;
  let finish!: () => void;
  const started = new Promise<AbortSignal>((resolve) => {
    begin = resolve;
  });
  const response = new Promise<void>((resolve) => {
    finish = resolve;
  });
  server.use(
    http.get(unitsPath, () => HttpResponse.json(newPage)),
    http.get(plansPath, async ({ request }) => {
      begin(request.signal);
      await response;
      return HttpResponse.json(plans(2));
    }),
  );

  const rejection = expect(client.fetchQuery(oldPage)).rejects.toThrow(
    "CancelledError",
  );
  try {
    const signal = await started;
    await client.cancelQueries({ queryKey: oldPage.queryKey, exact: true });
    finish();
    await rejection;
    expect(signal.aborted).toBe(true);
    expect(client.getQueryData(oldPage.queryKey)).toBeUndefined();
    expect(client.getQueryData(list.queryKey)).toEqual(plans(1));
  } finally {
    finish();
    client.clear();
  }
});
