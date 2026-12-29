import { QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import {
  queryClient,
  sessionOptions,
  sessionPath,
  type Schema,
} from "../../api/client";
import { sccPolicyOptions } from "../../api/queries/sccPolicy";
import {
  anonymous,
  authenticated,
  csrfFailed,
  sessionExpired,
} from "../../test/fixtures";
import { project } from "../../test/fixtures/p1";
import { defaultSccPolicy, problemResponse, server } from "../../test/server";
import { SccPolicySettings } from "./SccPolicySettings";

const title = "SCC convergence policy";
const policyPath = (name: string) => `/ui-api/v1/projects/${name}/scc-policy`;
const path = policyPath(project.name);
const originalTag = '"opaque-policy:first"';
const newTag = '"opaque-policy:second"';
const edge = {
  target: `${project.name}/standard/x86_64`,
  producer: "libdemo:bootstrap",
  binary: "libdemo-devel",
  consumer: "demo-tools",
};
const bob = {
  ...authenticated,
  user: { ...authenticated.user, login: "bob" },
  csrf_token: "bob-csrf-token",
};

type Options = Schema["SccPolicyOptions"];

function response(explicit: Options = {}, etag: string | null = originalTag) {
  return HttpResponse.json(
    {
      ...defaultSccPolicy,
      explicit,
      effective: {
        ...defaultSccPolicy.effective,
        ...Object.fromEntries(
          Object.entries(explicit).filter(([, value]) => value != null),
        ),
      },
    },
    { headers: etag === null ? {} : { ETag: etag } },
  );
}

function watchWrites(
  reply: (body: Options) => Response = (body) => response(body, newTag),
  endpoint = path,
) {
  const writes = vi.fn();
  server.use(
    http.put(endpoint, async ({ request }) => {
      const body = (await request.json()) as Options;
      writes(
        body,
        request.headers.get("If-Match"),
        request.headers.get("X-CSRF-Token"),
      );
      return reply(body);
    }),
  );
  return writes;
}

function settings(name: string, canEdit: boolean) {
  return (
    <QueryClientProvider client={queryClient}>
      <SccPolicySettings
        project={name}
        canEdit={canEdit}
        repositories={project.repositories}
      />
    </QueryClientProvider>
  );
}

function open(canEdit = true) {
  server.use(http.get(sessionPath, () => HttpResponse.json(authenticated)));
  const view = render(settings(project.name, canEdit));
  return {
    user: userEvent.setup(),
    switchProject(name: string) {
      view.rerender(settings(name, canEdit));
    },
  };
}

const save = () => screen.getByRole("button", { name: "Save SCC policy" });
const mode = () => screen.getByLabelText("Mode");
const waves = () => screen.getByLabelText("Maximum waves");
const ready = () => screen.findByRole("form", { name: title });

async function confirmed(action: () => Promise<void>) {
  const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
  try {
    await action();
    expect(confirm).toHaveBeenCalledOnce();
  } finally {
    confirm.mockRestore();
  }
}

test("preserves explicit defaults and sends an explicit empty list when its last row is removed", async () => {
  server.use(
    http.get(path, () => response({ max_waves: 2, internal_edges: [edge] })),
  );
  const writes = watchWrites();
  const { user } = open();
  await ready();

  await user.selectOptions(mode(), "observe");
  await user.selectOptions(mode(), "legacy");
  await user.click(
    within(screen.getByRole("group", { name: "Internal edges" })).getByRole(
      "button",
      { name: "Remove row" },
    ),
  );
  await user.click(save());

  await waitFor(() =>
    expect(writes).toHaveBeenCalledExactlyOnceWith(
      { mode: "legacy", max_waves: 2, internal_edges: [] },
      originalTag,
      authenticated.csrf_token,
    ),
  );
});

test("only stores edited overrides, then restores defaults using the latest ETag", async () => {
  server.use(http.get(path, () => response()));
  const writes = watchWrites();
  const { user } = open();
  await ready();
  expect(save()).toBeDisabled();

  await user.selectOptions(mode(), "observe");
  await user.click(save());
  await waitFor(() =>
    expect(writes).toHaveBeenCalledExactlyOnceWith(
      { mode: "observe" },
      originalTag,
      authenticated.csrf_token,
    ),
  );
  await waitFor(() => expect(save()).toBeDisabled());

  const reset = () => screen.getByRole("button", { name: "Restore defaults" });
  await waitFor(() => expect(reset()).toBeEnabled());
  await confirmed(() => user.click(reset()));
  await waitFor(() =>
    expect(writes).toHaveBeenNthCalledWith(
      2,
      {},
      newTag,
      authenticated.csrf_token,
    ),
  );
  await waitFor(() => expect(mode()).toHaveValue("legacy"));
});

test.each([
  ["0", false],
  ["1", true],
  ["16", true],
  ["17", false],
  ["1.5", false],
])("validates a wave budget of %s before writing", async (value, valid) => {
  server.use(http.get(path, () => response()));
  const writes = watchWrites();
  const { user } = open();
  await ready();
  await user.clear(waves());
  await user.type(waves(), value);
  await user.click(save());

  if (valid) {
    await waitFor(() =>
      expect(writes).toHaveBeenCalledExactlyOnceWith(
        { max_waves: Number(value) },
        originalTag,
        authenticated.csrf_token,
      ),
    );
  } else {
    expect(screen.getByRole("alert")).toBeVisible();
    expect(waves()).toHaveAttribute("aria-invalid", "true");
    expect(writes).not.toHaveBeenCalled();
  }
});

test("does not write an edge whose target is no longer configured", async () => {
  server.use(
    http.get(path, () =>
      response({
        internal_edges: [{ ...edge, target: "Other/standard/x86_64" }],
      }),
    ),
  );
  const writes = watchWrites();
  const { user } = open();
  await ready();
  await user.selectOptions(mode(), "observe");
  await user.click(save());
  expect(
    screen.getByText("Select a build target in this project."),
  ).toBeVisible();
  expect(writes).not.toHaveBeenCalled();
});

test.each([
  ["libdemo*.rpm", "Enter an exact RPM header name."],
  [edge.binary, "Remove the duplicate row."],
])("rejects invalid internal edge binary %s", async (binary, message) => {
  server.use(http.get(path, () => response({ internal_edges: [edge] })));
  const writes = watchWrites();
  const { user } = open();
  await ready();
  await user.click(
    within(screen.getByRole("group", { name: "Internal edges" })).getByRole(
      "button",
      { name: "Add row" },
    ),
  );
  const row = within(screen.getByRole("group", { name: "Entry 2" }));
  await user.selectOptions(row.getByLabelText("Target"), edge.target);
  await user.type(row.getByLabelText("Producer"), edge.producer);
  await user.type(row.getByLabelText("Binary"), binary);
  await user.type(row.getByLabelText("Consumer"), edge.consumer);
  await user.click(save());
  expect(screen.getByText(message)).toBeVisible();
  expect(writes).not.toHaveBeenCalled();
});

test("rejects a change to internal scope with downstream edges still present", async () => {
  server.use(
    http.get(path, () =>
      response({ downstream_edges: [edge], scope: "internal-and-downstream" }),
    ),
  );
  const writes = watchWrites();
  const { user } = open();
  await ready();
  await user.selectOptions(screen.getByLabelText("Scope"), "internal");
  await user.click(save());
  expect(
    screen.getByText("Downstream edges require internal-and-downstream scope."),
  ).toBeVisible();
  expect(writes).not.toHaveBeenCalled();
});

test.each([
  [400, "invalid_scc_policy", "Invalid policy"],
  [403, "update_project_not_authorized", "Project update denied"],
  [409, "scc_capability_unavailable", "Requested capability unavailable"],
  [413, "request_too_large", "Request too large"],
  [428, "precondition_required", "Precondition required"],
  [503, "service_unavailable", "Service unavailable"],
])(
  "keeps the draft when the write returns %i (%s)",
  async (status, code, problemTitle) => {
    server.use(http.get(path, () => response()));
    const writes = watchWrites(() =>
      problemResponse({
        type: "about:blank",
        status,
        code,
        title: problemTitle,
      }),
    );
    const { user } = open();
    await ready();
    await user.selectOptions(mode(), "observe");
    await user.click(save());
    expect(await screen.findByRole("alert")).toBeVisible();
    expect(mode()).toHaveValue("observe");
    expect(writes).toHaveBeenCalledExactlyOnceWith(
      { mode: "observe" },
      originalTag,
      authenticated.csrf_token,
    );
  },
);

test("stops showing the policy when the project is no longer visible", async () => {
  server.use(http.get(path, () => response()));
  const writes = watchWrites(() =>
    problemResponse({
      type: "about:blank",
      status: 404,
      code: "unknown_project",
      title: "Unknown project",
    }),
  );
  const { user } = open();
  await ready();
  await user.selectOptions(mode(), "observe");
  await user.click(save());
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "Project policy not found.",
  );
  expect(screen.queryByLabelText("Mode")).not.toBeInTheDocument();
  expect(writes).toHaveBeenCalledOnce();
});

test("does not keep the authenticated editor after a write expires the session", async () => {
  let expired = false;
  const writes = watchWrites(() => {
    expired = true;
    return problemResponse(sessionExpired);
  });
  const { user } = open();
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json(expired ? anonymous : authenticated),
    ),
    http.get(path, () =>
      expired ? problemResponse(sessionExpired) : response(),
    ),
  );
  await ready();
  await user.selectOptions(mode(), "observe");
  await user.click(save());
  expect(await screen.findByRole("alert")).toHaveTextContent(/sign in again/i);
  expect(
    screen.queryByRole("button", { name: "Save SCC policy" }),
  ).not.toBeInTheDocument();
  expect(writes).toHaveBeenCalledOnce();
});

test("a refreshed cache does not replace the draft baseline until explicit reload after a conflict", async () => {
  let stale = false;
  server.use(
    http.get(path, () =>
      stale ? response({ max_waves: 7 }, newTag) : response(),
    ),
  );
  let conflicted = false;
  const writes = watchWrites((body) => {
    if (conflicted) return response(body, '"third"');
    conflicted = true;
    return problemResponse({
      type: "about:blank",
      status: 412,
      code: "scc_policy_conflict",
      title: "Policy changed",
    });
  });
  const { user } = open();
  await ready();
  await user.selectOptions(mode(), "observe");
  stale = true;
  await act(() =>
    queryClient.refetchQueries({
      queryKey: sccPolicyOptions(project.name, authenticated.user.login)
        .queryKey,
      exact: true,
    }),
  );
  await user.click(save());
  expect(await screen.findByRole("alert")).toBeVisible();
  expect(mode()).toHaveValue("observe");
  expect(waves()).toHaveValue(2);
  expect(writes).toHaveBeenCalledExactlyOnceWith(
    { mode: "observe" },
    originalTag,
    authenticated.csrf_token,
  );
  expect(save()).toBeDisabled();

  await confirmed(() =>
    user.click(screen.getByRole("button", { name: "Reload policy" })),
  );
  await waitFor(() => expect(waves()).toHaveValue(7));
  expect(mode()).not.toHaveValue("observe");
  await user.selectOptions(mode(), "bounded");
  await user.click(save());
  await waitFor(() =>
    expect(writes).toHaveBeenNthCalledWith(
      2,
      { mode: "bounded", max_waves: 7 },
      newTag,
      authenticated.csrf_token,
    ),
  );
});

test("switching projects discards the draft and uses only the new project's baseline", async () => {
  const other = "Other";
  server.use(
    http.get(path, () => response()),
    http.get(policyPath(other), () => response({ max_waves: 7 }, newTag)),
  );
  const firstWrites = watchWrites();
  const otherWrites = watchWrites(undefined, policyPath(other));
  const { user, switchProject } = open();
  await ready();
  await user.selectOptions(mode(), "observe");

  switchProject(other);
  await waitFor(() => expect(waves()).toHaveValue(7));
  expect(mode()).not.toHaveValue("observe");
  await user.selectOptions(mode(), "bounded");
  await user.click(save());
  await waitFor(() =>
    expect(otherWrites).toHaveBeenCalledExactlyOnceWith(
      { mode: "bounded", max_waves: 7 },
      newTag,
      authenticated.csrf_token,
    ),
  );
  expect(firstWrites).not.toHaveBeenCalled();
});

test("switching identity discards the draft and reads the baseline for the new login", async () => {
  server.use(
    http.get(path, () =>
      queryClient.getQueryData(sessionOptions.queryKey)?.user?.login === "bob"
        ? response({ max_waves: 7 }, newTag)
        : response(),
    ),
  );
  const writes = watchWrites();
  const { user } = open();
  await ready();
  await user.selectOptions(mode(), "observe");

  act(() => {
    queryClient.setQueryData(sessionOptions.queryKey, bob);
  });
  await waitFor(() => expect(waves()).toHaveValue(7));
  expect(mode()).not.toHaveValue("observe");
  await user.selectOptions(mode(), "bounded");
  await user.click(save());
  await waitFor(() =>
    expect(writes).toHaveBeenCalledExactlyOnceWith(
      { mode: "bounded", max_waves: 7 },
      newTag,
      bob.csrf_token,
    ),
  );
});

test("a CSRF refresh never replays a stale draft under a different login", async () => {
  let switched = false;
  const writes = watchWrites(() => {
    switched = true;
    return problemResponse(csrfFailed);
  });
  const { user } = open();
  server.use(
    http.get(sessionPath, () =>
      HttpResponse.json(switched ? bob : authenticated),
    ),
    http.get(path, () =>
      switched ? response({ max_waves: 7 }, newTag) : response(),
    ),
  );
  await ready();
  await user.selectOptions(mode(), "observe");
  await user.click(save());
  await waitFor(() => expect(waves()).toHaveValue(7));
  expect(mode()).toHaveValue("legacy");
  expect(writes).toHaveBeenCalledExactlyOnceWith(
    { mode: "observe" },
    originalTag,
    authenticated.csrf_token,
  );
});

test("a reader sees the policy without write controls", async () => {
  open(false);
  expect(await screen.findByRole("heading", { name: title })).toBeVisible();
  expect(await screen.findByText("Read-only policy.")).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Save SCC policy" }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole("button", { name: "Restore defaults" }),
  ).not.toBeInTheDocument();
});

test.each([null, 'W/"weak"'])(
  "does not allow writes without a strong validator (%s)",
  async (etag) => {
    server.use(http.get(path, () => response({}, etag)));
    const writes = watchWrites();
    const { user } = open();
    await ready();
    expect(screen.getByRole("alert")).toHaveTextContent(
      /strong policy version/i,
    );
    expect(save()).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Restore defaults" }));
    expect(writes).not.toHaveBeenCalled();
  },
);
