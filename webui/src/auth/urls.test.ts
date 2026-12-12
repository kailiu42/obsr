import { expect, it } from "vitest";
import { loginHref, logoutDestination } from "./urls";

const origin = "http://localhost:5173";

it("encodes the whole return path as one BFF parameter", () => {
  const returnTo = "/project/show/项目?tab=one+two&choice=a=b#latest";
  const url = new URL(loginHref(returnTo), origin);

  expect(url.pathname).toBe("/ui-api/v1/auth/login");
  expect([...url.searchParams]).toEqual([["return_to", returnTo]]);
  expect(url.hash).toBe("");
});

it.each([
  "project",
  "https://example.test/project",
  "//example.test/project",
  "/\\example.test/project",
  "/project\n",
  "/project\u0085",
  `/${"界".repeat(683)}`,
])("returns to the app root rather than accepting %j", (returnTo) => {
  const url = new URL(loginHref(returnTo), origin);
  expect(url.searchParams.get("return_to")).toBe("/");
});

it.each([
  [
    "/ui-api/v1/auth/logout/redirect",
    `${origin}/ui-api/v1/auth/logout/redirect`,
  ],
  [`${origin}/`, `${origin}/`],
  [
    "https://idp.example.test/end-session",
    "https://idp.example.test/end-session",
  ],
])("permits the logout destination %s", (destination, expected) => {
  expect(logoutDestination(destination, origin)).toBe(expected);
});

it.each([
  "http://idp.example.test/end-session",
  "http://localhost:5174/",
  "//idp.example.test/end-session",
  "javascript:void(0)",
  "data:text/plain,logout",
  `blob:${origin}/example`,
  "https://user@idp.example.test/logout",
  "http://[",
  "",
  null,
])("rejects the unsafe logout destination %j", (destination) => {
  expect(() => logoutDestination(destination, origin)).toThrow(
    "Invalid logout destination",
  );
});
