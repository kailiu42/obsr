import { useMutation, useSuspenseQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useId } from "react";
import type { Schema } from "../../api/client";
import { downloadBlob } from "../../api/download";
import { ProblemError } from "../../api/problem";
import {
  invalidatePermissions,
  problemMessage,
} from "../../api/problemMessage";
import { binariesOptions, fetchBinary } from "../../api/queries/binaries";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import {
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "../../components/ui/table";
import { useClientPagination } from "../../pagination/usePagination";

const from = "/package/binaries/$project/$package/$repository/$arch";
const bytes = new Intl.NumberFormat();
const modified = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

function downloadMessage(error: Error) {
  if (error instanceof ProblemError) {
    if (error.status === 403)
      return "You do not have permission to download this file.";
    if (error.status === 404)
      return "This file is no longer available. Reload the page to check the current list.";
  }
  return problemMessage(error);
}

type BuildTarget = Parameters<typeof fetchBinary>[0];

function BinaryRow({
  target,
  binary: { filename, size, mtime },
}: {
  target: BuildTarget;
  binary: Schema["BuildBinary"];
}) {
  const statusId = useId();
  const date = new Date(mtime * 1000);
  const download = useMutation({
    async mutationFn() {
      const blob = await fetchBinary(target, filename);
      downloadBlob(blob, filename);
    },
    onError: (error) => invalidatePermissions(error),
  });

  return (
    <TableRow className="tw:[&>*]:align-top">
      <TableHead
        scope="row"
        className="tw:h-auto tw:min-w-40 tw:px-4 tw:py-3 tw:font-mono tw:wrap-anywhere tw:whitespace-normal"
      >
        {filename}
      </TableHead>
      <TableCell className="tw:px-4 tw:py-3 tw:text-right tw:tabular-nums">
        {bytes.format(size)}
      </TableCell>
      <TableCell className="tw:px-4 tw:py-3 tw:text-muted-foreground">
        <time dateTime={date.toISOString()}>{modified.format(date)}</time>
      </TableCell>
      <TableCell className="tw:px-4 tw:whitespace-normal">
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="tw:aria-disabled:opacity-60"
          aria-label={`Download ${filename}`}
          aria-disabled={download.isPending || undefined}
          aria-describedby={download.isError ? statusId : undefined}
          onClick={() => {
            if (!download.isPending) download.mutate();
          }}
        >
          Download
        </Button>
        <div role="status" id={statusId}>
          {download.isPending && (
            <p className="tw:mt-2 tw:mb-0 tw:text-xs tw:whitespace-nowrap tw:text-muted-foreground">
              Downloading<span className="tw:sr-only"> {filename}</span>…
            </p>
          )}
          {download.isError && (
            <p className="tw:mt-2 tw:mb-0 tw:w-48 tw:text-sm tw:wrap-anywhere tw:text-status-failed-foreground">
              <span className="tw:sr-only">{filename}: </span>
              Could not download. {downloadMessage(download.error)}
            </p>
          )}
        </div>
      </TableCell>
    </TableRow>
  );
}

function BinaryList({
  target,
  binaries,
}: {
  target: BuildTarget;
  binaries: readonly Schema["BuildBinary"][];
}) {
  const captionId = useId();
  return (
    <div
      className="tw:overflow-x-auto tw:rounded-lg tw:border tw:border-border tw:bg-card tw:text-card-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
      tabIndex={0}
      role="region"
      aria-labelledby={captionId}
    >
      <table className="tw:w-full tw:border-collapse tw:text-sm">
        <TableCaption id={captionId} className="tw:sr-only">
          Build artifacts
        </TableCaption>
        <TableHeader className="tw:bg-muted tw:[&_th]:px-4">
          <TableRow className="tw:hover:bg-muted">
            <TableHead scope="col">File</TableHead>
            <TableHead scope="col" className="tw:text-right">
              Bytes
            </TableHead>
            <TableHead scope="col">Modified</TableHead>
            <TableHead scope="col">Actions</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {binaries.map((binary) => (
            <BinaryRow key={binary.filename} target={target} binary={binary} />
          ))}
        </TableBody>
      </table>
    </div>
  );
}

export function BinariesPage() {
  const target = useParams({ from });
  const options = binariesOptions(target);
  const { data: binaries } = useSuspenseQuery(options);
  const scope = JSON.stringify(options.queryKey);
  const { items, pagination } = useClientPagination(binaries, scope);
  return (
    <section className="tw:grid tw:min-w-0 tw:gap-4 tw:text-foreground">
      <header>
        <h2 className="tw:mb-1 tw:text-xl tw:font-semibold">Binaries</h2>
        <p className="tw:mb-0 tw:text-sm tw:text-muted-foreground">
          Download the files produced for this build target.
        </p>
      </header>
      <dl className="tw:mb-0 tw:flex tw:flex-wrap tw:gap-x-10 tw:gap-y-3 tw:rounded-lg tw:border tw:border-border tw:bg-muted/50 tw:px-4 tw:py-3 tw:text-sm">
        <div className="tw:min-w-0">
          <dt className="tw:font-medium tw:text-muted-foreground">
            Repository
          </dt>
          <dd className="tw:mb-0 tw:font-mono tw:wrap-anywhere">
            {target.repository}
          </dd>
        </div>
        <div className="tw:min-w-0">
          <dt className="tw:font-medium tw:text-muted-foreground">
            Architecture
          </dt>
          <dd className="tw:mb-0 tw:font-mono tw:wrap-anywhere">
            {target.arch}
          </dd>
        </div>
      </dl>
      {binaries.length ? (
        <>
          <BinaryList key={scope} target={target} binaries={items} />
          <Pagination {...pagination} label="Binaries" />
        </>
      ) : (
        <Card size="sm">
          <CardContent>
            <p className="tw:mb-0 tw:text-muted-foreground">
              No binaries are available for this build target.
            </p>
          </CardContent>
        </Card>
      )}
    </section>
  );
}
