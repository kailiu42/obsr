import type { components } from "../api/schema.gen";

type Session = components["schemas"]["Session"];
type Logout = components["schemas"]["Logout"];
type Problem = components["schemas"]["Problem"];

export const anonymous = {
  user: null,
  csrf_token: null,
  expires_at: null,
  login_url: "/ui-api/v1/auth/login",
} satisfies Session;

export const authenticated = {
  user: {
    login: "alice",
    home_project: "home:alice",
    realname: "Alice Example",
    email: "alice@example.test",
    global_roles: ["User"],
  },
  csrf_token: "alice-csrf-token",
  expires_at: "2099-01-01T00:00:00Z",
  login_url: null,
} satisfies Session;

export const logout = {
  logout_url: "/ui-api/v1/auth/logout/redirect",
} satisfies Logout;

export const csrfFailed = {
  type: "about:blank",
  title: "CSRF validation failed",
  status: 403,
  code: "csrf_failed",
} satisfies Problem;

export const sessionExpired = {
  type: "about:blank",
  title: "Session expired",
  status: 401,
  code: "session_expired",
} satisfies Problem;
