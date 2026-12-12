# Web UI

Use Node 24 and the pnpm version in `package.json`. From `webui/`:

```sh
pnpm install --frozen-lockfile
pnpm dev
```

Open `http://localhost:5173/`. The dev server proxies `/ui-api` to
`http://localhost:8080` (override with `OBSR_API_URL`). Use the same browser
origin throughout login. For split domains, configure `public.ui_url` on
`obsr-api` as `http://localhost:5173/`, configure its `oidc.web_client` and
register `http://localhost:5173/ui-api/v1/auth/callback` and the root URL
as the redirect and post-logout URLs with the identity provider. Keep client
secrets and session keys on the API server. Without a web client the session
endpoint reports login as unavailable.

## Contracts and checks

`pnpm gen:api` regenerates `src/api/schema.gen.ts` from
`openapi/ui-api-v1.json`, exported by `obsr-api`. Development, lint,
typecheck and build regenerate the types. Vitest checks the published
operation IDs used by the project, package, editor and build pages.

Set `OBSR_LIVE_URL` to run the anonymous smoke against a deployed UI
with a trusted certificate, public projects and archived logs:

```sh
OBSR_LIVE_URL=https://build.obsr.localhost:8443 pnpm exec playwright test e2e/live/
```

```sh
pnpm lint && pnpm typecheck && pnpm test
pnpm build && pnpm licenses:check && pnpm audit --prod --audit-level high
pnpm exec playwright install --with-deps chromium
pnpm test:e2e
```

Vitest uses MSW. Playwright starts a production preview on port 4173 with
`security-headers.json` and intercepts API calls; neither requires an IdP.
Playwright emulates `prefers-reduced-motion: reduce` so axe scans settled styles.
For animation tests, override it with `test.use({ reducedMotion: "no-preference" })`.
Run `pnpm licenses:notice` after building to generate the image notices.

## Serving

From the repository root, run `cargo run -p obsr-webui -- serve --root webui/dist`
to serve the build on port 8080 (admin port 9464). In production, route
`https://build.<domain>/ui-api/` to `obsr-api` and `/` to `obsr-webui`.
See the [Helm chart](../deploy/helm/obsr/README.md) and
[container targets](../deploy/container/README.md).
