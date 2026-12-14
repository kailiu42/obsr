import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { server } from "../../test/server";
import { fetchBinary } from "./binaries";

test("a successful zero-byte binary is an empty file, not a missing response", async () => {
  const target = {
    project: "Factory",
    package: "hello",
    repository: "standard",
    arch: "x86_64",
  };
  server.use(
    http.get(
      "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/binaries/empty",
      () =>
        new HttpResponse(null, {
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Length": "0",
          },
        }),
    ),
  );
  const artifact = await fetchBinary(target, "empty");
  expect(artifact.size).toBe(0);
  expect(artifact.type).toBe("application/octet-stream");
});
