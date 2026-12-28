import { useQuery } from "@tanstack/react-query";
import { getRouteApi, Link, useLinkProps } from "@tanstack/react-router";
import { useId, useState } from "react";
import { api, unwrap } from "../api/client";
import { useSession } from "../auth";
import { Button, buttonVariants } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { places } from "../layout/places";

const route = getRouteApi(places.search.to);
const pageSize = 50;
const maxPage = Math.floor(Number.MAX_SAFE_INTEGER / pageSize) + 1;
const categories = [
  { kind: "project", label: "Projects" },
  { kind: "package", label: "Packages" },
] as const;

function invalidName(q: string): boolean {
  return q.includes("\0") || new TextEncoder().encode(q).length > 256;
}

function CategoryLink({
  category,
  current,
  q,
}: {
  category: (typeof categories)[number];
  current: boolean;
  q?: string;
}) {
  const link = useLinkProps({
    to: places.search.to,
    search: { q, kind: category.kind === "package" ? "package" : undefined },
  });
  return (
    <a {...link} aria-current={current ? "page" : undefined}>
      {category.label}
    </a>
  );
}

export function SearchPage() {
  const { q = "", kind = "project", page: urlPage = 1 } = route.useSearch();
  const page = urlPage <= maxPage ? urlPage : 1;
  const offset = (page - 1) * pageSize;
  const navigate = route.useNavigate();
  const field = useId();
  const [draft, setDraft] = useState({ q, value: q, invalid: false });
  if (draft.q !== q) setDraft({ q, value: q, invalid: false });
  const invalid = invalidName(q);
  const session = useSession();
  const results = useQuery({
    queryKey: [
      "globalSearch",
      session.data?.user?.login,
      session.data?.expires_at,
      q,
      kind,
      offset,
    ],
    enabled: Boolean(q) && !invalid && session.isSuccess,
    // Drop inactive results rather than retaining data from a prior session.
    gcTime: 0,
    retry: false,
    queryFn: async ({ signal }) =>
      unwrap(
        await api.GET("/ui-api/v1/search", {
          params: { query: { q, kind, limit: pageSize, offset } },
          signal,
        }),
      ),
  });
  const search = {
    q: q || undefined,
    kind: kind === "package" ? kind : undefined,
  };
  const data = results.data;
  const outOfRange = page > 1 && data?.items.length === 0;
  let status: string;
  if (!q) status = "Enter part of a project or package name.";
  else if (invalid) status = "Edit the search term to see results.";
  else if (session.isError) status = "Could not check your session.";
  else if (results.isError) status = "Could not load search results.";
  else if (!data) status = "Searching…";
  else if (outOfRange) status = "This page no longer has results.";
  else if (data.total === 0)
    status =
      kind === "project" ? "No matching projects." : "No matching packages.";
  else
    status = `${offset + 1}–${offset + data.items.length} of ${data.total} ${kind === "project" ? "projects" : "packages"}`;

  return (
    <section className="search-page" aria-labelledby="search-heading">
      <h1 id="search-heading">Search</h1>
      <search aria-label="Project and package names">
        <form
          action={places.search.to}
          method="get"
          onSubmit={(event) => {
            event.preventDefault();
            const value = draft.value.trim();
            if (invalidName(value)) {
              setDraft({ ...draft, invalid: true });
              event.currentTarget
                .querySelector<HTMLInputElement>("input[type=search]")
                ?.focus();
              return;
            }
            void navigate({ search: { ...search, q: value || undefined } });
          }}
        >
          <label htmlFor={field}>Name</label>
          <div className="search-controls">
            <Input
              id={field}
              name="q"
              type="search"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              enterKeyHint="search"
              value={draft.value}
              aria-invalid={draft.invalid || (invalid && draft.value === q)}
              aria-describedby={`${field}-help`}
              onChange={(event) =>
                setDraft({ q, value: event.target.value, invalid: false })
              }
              onKeyDown={(event) => {
                // Older WebKit can end composition before firing keydown.
                if (
                  event.key === "Enter" &&
                  (event.nativeEvent.isComposing || event.keyCode === 229)
                )
                  event.preventDefault();
              }}
            />
            <input type="hidden" name="kind" value={kind} />
            <Button type="submit">Search</Button>
          </div>
          <p id={`${field}-help`} role="status" className="search-hint">
            {draft.invalid || (invalid && draft.value === q)
              ? "Enter a name up to 256 UTF-8 bytes, without null characters."
              : "Matches any part of a name, regardless of case."}
          </p>
        </form>
      </search>
      <nav className="search-categories" aria-label="Search categories">
        {categories.map((category) => (
          <CategoryLink
            key={category.kind}
            category={category}
            current={category.kind === kind}
            q={search.q}
          />
        ))}
      </nav>
      <p className="search-status" role="status">
        {status}
      </p>
      {q && !invalid && (session.isError || results.isError) ? (
        <Button
          type="button"
          variant="outline"
          onClick={() =>
            void (session.isError ? session.refetch() : results.refetch())
          }
        >
          Retry
        </Button>
      ) : outOfRange ? (
        <Link to={places.search.to} search={search}>
          Back to first page
        </Link>
      ) : data?.items.length ? (
        <>
          <ul className="search-results" aria-label="Search results">
            {data.items.map(({ name, project }) => (
              <li key={JSON.stringify([project, name])}>
                {project == null ? (
                  <Link to="/project/show/$project" params={{ project: name }}>
                    {name}
                  </Link>
                ) : (
                  <>
                    <Link
                      to="/package/show/$project/$package"
                      params={{ project, package: name }}
                    >
                      {name}
                    </Link>
                    <span>{project}</span>
                  </>
                )}
              </li>
            ))}
          </ul>
          {(page > 1 || offset + data.items.length < data.total) && (
            <nav className="search-pagination" aria-label="Search pages">
              {page > 1 && (
                <Link
                  className={buttonVariants({ variant: "outline" })}
                  to={places.search.to}
                  search={{ ...search, page: page > 2 ? page - 1 : undefined }}
                >
                  Previous
                </Link>
              )}
              <span>Page {page}</span>
              {page < maxPage && offset + data.items.length < data.total && (
                <Link
                  className={buttonVariants({ variant: "outline" })}
                  to={places.search.to}
                  search={{ ...search, page: page + 1 }}
                >
                  Next
                </Link>
              )}
            </nav>
          )}
        </>
      ) : null}
    </section>
  );
}
