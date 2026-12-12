import { act, renderHook, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { expect, it } from "vitest";
import { api, logoutPath, sessionPath } from "../api/client";
import { anonymous, authenticated, sessionExpired } from "../test/fixtures";
import { problemResponse, server } from "../test/server";
import {
  requireSession,
  useLogout,
  useSession,
  useSessionExpired,
  type Session,
} from ".";

it("blocks a protected route without navigating an anonymous browser", async () => {
  const currentUrl = window.location.href;

  await expect(requireSession()).rejects.toMatchObject({
    status: 401,
    code: "authentication_required",
  });
  expect(window.location.href).toBe(currentUrl);
});

it.each(["session_expired", "authentication_required"])(
  "flags %s, reloads the session and stays on the current page",
  async (code) => {
    const currentUrl = window.location.href;
    let currentSession: Session = authenticated;
    let reads = 0;
    server.use(
      http.get(sessionPath, () => {
        reads++;
        return HttpResponse.json(currentSession);
      }),
      http.post(logoutPath, () => problemResponse({ ...sessionExpired, code })),
    );
    const { result } = renderHook(() => ({
      session: useSession().data,
      expired: useSessionExpired(),
    }));
    await waitFor(() => {
      expect(result.current.session?.user?.login).toBe("alice");
    });

    currentSession = anonymous;
    await act(async () => {
      await expect(api.POST(logoutPath)).rejects.toMatchObject({ code });
    });

    await waitFor(() => {
      expect(reads).toBe(2);
      expect(result.current.session).toEqual(anonymous);
      expect(result.current.expired).toBe(true);
    });
    expect(window.location.href).toBe(currentUrl);
  },
);

it("clears the displayed user after logout even if its redirect is unsafe", async () => {
  const currentUrl = window.location.href;
  server.use(
    http.get(sessionPath, () => HttpResponse.json(authenticated)),
    http.post(logoutPath, () =>
      HttpResponse.json({ logout_url: "http://example.test/logout" }),
    ),
  );
  const { result } = renderHook(() => ({
    session: useSession().data,
    logout: useLogout(),
  }));
  await waitFor(() => {
    expect(result.current.session?.user?.login).toBe("alice");
  });

  await act(async () => {
    await expect(result.current.logout.mutateAsync()).rejects.toThrow(
      "Invalid logout destination",
    );
  });

  await waitFor(() => {
    expect(result.current.session).toEqual(anonymous);
  });
  expect(window.location.href).toBe(currentUrl);
});
