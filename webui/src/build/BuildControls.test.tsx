import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import type { ComponentProps } from "react";
import { expect, test, vi } from "vitest";
import { queryClient, sessionOptions } from "../api/client";
import { authenticated } from "../test/fixtures";
import { problemResponse, server } from "../test/server";
import { BuildControls } from "./BuildControls";

const path = "/ui-api/v1/projects/Factory/packages/:pkg";
const target = { repository: "standard", arch: "x86_64" };
const accepted = "Request accepted. The operation may still be in progress.";

function controls(props: Partial<ComponentProps<typeof BuildControls>> = {}) {
  return (
    <BuildControls
      project="Factory"
      packageName="hello:flavor"
      target={target}
      canWrite
      running
      wipe
      {...props}
    />
  );
}

function setup(
  props?: Partial<ComponentProps<typeof BuildControls>>,
  sibling = false,
) {
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
  const user = userEvent.setup();
  function view(nextProps = props) {
    return (
      <QueryClientProvider client={queryClient}>
        {controls(nextProps)}
        {sibling &&
          controls({ target: { ...target, arch: "aarch64" }, running: false })}
      </QueryClientProvider>
    );
  }
  const { rerender } = render(view());
  return {
    user,
    update: (nextProps: Partial<ComponentProps<typeof BuildControls>>) =>
      rerender(view({ ...props, ...nextProps })),
    async open(name: string) {
      await user.click(screen.getByRole("button", { name }));
      return within(await screen.findByRole("dialog", { name }));
    },
  };
}

test.each([
  { command: "abortbuild", name: "Abort build", scope: target },
  { command: "restartbuild", name: "Restart build", scope: target },
  { command: "wipebinaries", name: "Wipe binaries", scope: target },
  { command: "wipebinaries", name: "Wipe binaries", scope: undefined },
])(
  "confirms $command for scope $scope before submitting",
  async ({ command, name, scope }) => {
    const post = vi.fn();
    server.use(
      http.post(`${path}/${command}`, async ({ request, params }) => {
        post(
          params.pkg,
          request.headers.get("X-CSRF-Token"),
          await request.json(),
        );
        return new HttpResponse(null, { status: 202 });
      }),
    );
    const { user, open } = setup({
      target: scope,
      running: command !== "wipebinaries",
    });
    const dialog = await open(name);
    expect(post).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toHaveAccessibleDescription(
      command === "wipebinaries"
        ? `Delete built binaries for hello:flavor in Factory ${
            scope
              ? "for standard / x86_64"
              : "across all repositories and architectures"
          }? This cannot be undone and will not cancel builds.`
        : `${name} for hello:flavor in Factory for standard / x86_64?`,
    );
    await user.click(dialog.getByRole("button", { name }));
    expect(await screen.findByText(accepted)).toBeVisible();
    expect(screen.getByRole("status")).toHaveTextContent(accepted);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(post).toHaveBeenCalledExactlyOnceWith(
      "hello:flavor",
      authenticated.csrf_token,
      scope ?? {},
    );
  },
);

test("hides every command without write permission", () => {
  setup({ canWrite: false });
  expect(screen.queryByRole("button")).not.toBeInTheDocument();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

test("Cancel and Escape dismiss without posting and return focus to the trigger", async () => {
  const post = vi.fn(() => new HttpResponse(null, { status: 202 }));
  server.use(
    http.post(`${path}/abortbuild`, post),
    http.post(`${path}/restartbuild`, post),
  );
  const { user, open } = setup();
  const abort = await open("Abort build");
  const cancel = abort.getByRole("button", { name: "Cancel" });
  await waitFor(() => expect(cancel).toHaveFocus());
  await user.click(cancel);
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Abort build" })).toHaveFocus(),
  );

  const restart = await open("Restart build");
  await waitFor(() =>
    expect(restart.getByRole("button", { name: "Cancel" })).toHaveFocus(),
  );
  await user.keyboard("{Escape}");
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Restart build" })).toHaveFocus(),
  );
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(post).not.toHaveBeenCalled();
});

test.each([
  {
    change: { running: false },
    reason: "This build is no longer reported as running.",
    remaining: ["Wipe binaries"],
  },
  {
    change: { canWrite: false },
    reason: "You no longer have permission to perform this action.",
    remaining: [],
  },
])(
  "blocks a stale confirmation: $reason",
  async ({ change, reason, remaining }) => {
    const post = vi.fn(() => new HttpResponse(null, { status: 202 }));
    server.use(http.post(`${path}/abortbuild`, post));
    const { user, open, update } = setup();
    const dialog = await open("Abort build");
    update(change);
    expect(dialog.getByRole("alert")).toHaveTextContent(reason);
    const confirm = dialog.getByRole("button", { name: "Abort build" });
    expect(confirm).toBeDisabled();
    await user.click(confirm);
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(
      screen.queryAllByRole("button").map((button) => button.textContent),
    ).toEqual(remaining);
    expect(post).not.toHaveBeenCalled();
  },
);

test("submits once and blocks sibling controls until the pending request settles", async () => {
  let release!: () => void;
  const response = new Promise<void>((resolve) => {
    release = resolve;
  });
  const post = vi.fn(async () => {
    await response;
    return new HttpResponse(null, { status: 202 });
  });
  server.use(http.post(`${path}/restartbuild`, post));
  const { user, open, update } = setup(undefined, true);
  const dialog = await open("Restart build");

  try {
    await user.dblClick(dialog.getByRole("button", { name: "Restart build" }));
    await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
    expect(
      dialog.getByRole("button", { name: "Restart build" }),
    ).toBeDisabled();
    const wipeButtons = screen.getAllByText("Wipe binaries", {
      selector: "button",
    });
    expect(wipeButtons).toHaveLength(2);
    for (const button of wipeButtons) expect(button).toBeDisabled();
    update({ running: false });
    expect(screen.queryByText(accepted)).not.toBeInTheDocument();
  } finally {
    release();
  }

  expect(await screen.findByText(accepted)).toBeVisible();
  expect(
    screen.queryByRole("button", { name: "Restart build" }),
  ).not.toBeInTheDocument();
  for (const button of screen.getAllByRole("button", {
    name: "Wipe binaries",
  })) {
    expect(button).toBeEnabled();
  }
  expect(post).toHaveBeenCalledTimes(1);
});

test("keeps the confirmation open and explains a server permission denial", async () => {
  server.use(
    http.post(`${path}/wipebinaries`, () =>
      problemResponse({
        type: "about:blank",
        title: "Forbidden",
        status: 403,
        code: "forbidden",
      }),
    ),
  );
  const { user, open } = setup();
  const dialog = await open("Wipe binaries");
  await user.click(dialog.getByRole("button", { name: "Wipe binaries" }));
  expect(await dialog.findByRole("alert")).toHaveTextContent(
    "You do not have permission to perform this action. Ask a maintainer for access.",
  );
  expect(screen.queryByText(accepted)).not.toBeInTheDocument();
  await user.click(dialog.getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});
