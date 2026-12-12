import { loginPath } from "../api/client";

const encoder = new TextEncoder();

export function loginHref(returnTo: string): string {
  // Keep the same root-relative and UTF-8 byte limits as the BFF.
  const valid =
    returnTo.startsWith("/") &&
    returnTo[1] !== "/" &&
    returnTo[1] !== "\\" &&
    returnTo.length <= 2048 &&
    !/\p{Cc}/u.test(returnTo) &&
    encoder.encode(returnTo).length <= 2048;
  return `${loginPath}?${new URLSearchParams({ return_to: valid ? returnTo : "/" })}`;
}

export function logoutDestination(
  raw: unknown,
  origin = window.location.origin,
): string {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error("Invalid logout destination");
  }
  let destination: URL;
  try {
    destination = new URL(raw, origin);
  } catch (cause) {
    throw new Error("Invalid logout destination", { cause });
  }
  if (
    destination.username ||
    destination.password ||
    (destination.protocol !== "https:" &&
      (destination.protocol !== "http:" || destination.origin !== origin))
  ) {
    throw new Error("Invalid logout destination");
  }
  return destination.href;
}
