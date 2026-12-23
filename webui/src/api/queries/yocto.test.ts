import { http } from "msw";
import { expect, test } from "vitest";
import { problemResponse, server } from "../../test/server";
import { queryClient } from "../client";
import { documentOptions } from "./meta";

const path = "/ui-api/v1/projects/Factory/yocto/config";

test.each([
  [undefined, 404, "unknown_yocto_config", true],
  ["1", 404, "unknown_yocto_config", false],
  [undefined, 404, "unknown_project", false],
  [undefined, 403, "unknown_yocto_config", false],
] as const)(
  "revision %s, response %s %s: initialize a new document only for an absent head",
  async (revision, status, code, empty) => {
    server.use(
      http.get(path, ({ request }) => {
        expect(new URL(request.url).searchParams.get("rev")).toBe(
          revision ?? null,
        );
        return problemResponse({
          type: "about:blank",
          status,
          code,
          title: code,
        });
      }),
    );
    const result = queryClient.fetchQuery(
      documentOptions("Factory", undefined, "yocto", revision),
    );
    if (empty) {
      await expect(result).resolves.toEqual({ content: "", etag: '"0"' });
    } else {
      await expect(result).rejects.toMatchObject({ status, code });
    }
  },
);
