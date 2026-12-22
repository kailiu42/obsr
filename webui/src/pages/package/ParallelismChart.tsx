import { useId } from "react";
import type { Schema } from "../../api/client";
import { formatDuration, formatNumber } from "../../resources/format";

export function ParallelismChart({
  builds,
  profile,
  historyId,
}: {
  builds: Schema["CompletedAttempt"][];
  profile: Schema["ProfileSummary"] | null;
  historyId: string;
}) {
  const headingId = useId();
  const captionId = useId();
  const points = [];
  let maxJobs = 2;
  let maxMs = 1;
  for (const build of builds) {
    const jobs = build.grant?.jobs;
    const ms = build.main_wall_ms;
    if (
      (build.outcome !== "succeeded" && build.outcome !== "unchanged") ||
      jobs == null ||
      jobs < 1 ||
      ms == null
    ) {
      continue;
    }
    points.push({ jobs, ms, jobId: build.job_id, attempt: build.attempt });
    maxJobs = Math.max(maxJobs, jobs);
    maxMs = Math.max(maxMs, ms);
  }
  const serial = profile?.serial_ms;
  const parallel = profile?.parallel_ms;
  const estimate =
    serial != null && parallel != null
      ? (jobs: number) => serial + parallel / jobs
      : null;
  if (estimate) maxMs = Math.max(maxMs, estimate(1), estimate(maxJobs));

  const left = 90;
  const right = 504;
  const top = 16;
  const bottom = 188;
  const x = (jobs: number) =>
    left + ((jobs - 1) / (maxJobs - 1)) * (right - left);
  const y = (ms: number) => bottom - (ms / maxMs) * (bottom - top);
  const xTicks = Math.min(maxJobs, 6) - 1;
  let curve: string | undefined;
  if (estimate) {
    curve = "";
    // Sample uniformly in 1/j, where the fitted time is linear.
    for (let i = 0; i <= 64; i++) {
      const jobs = 1 / (1 - (i / 64) * (1 - 1 / maxJobs));
      curve += `${i === 0 ? "M" : " L"}${x(jobs)},${y(estimate(jobs))}`;
    }
  }

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-2">
      <h3 id={headingId} className="tw:m-0">
        Parallelism and build time
      </h3>
      {!points.length && !estimate ? (
        <p className="core-muted tw:m-0">
          No successful or unchanged builds with known parallelism and time yet.
        </p>
      ) : (
        <figure className="tw:m-0 tw:min-w-0 tw:max-w-3xl">
          <div
            aria-labelledby={headingId}
            role="region"
            tabIndex={0}
            className="core-panel core-scroll tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
          >
            <svg
              role="img"
              aria-label="Main build duration by granted parallelism"
              aria-describedby={captionId}
              viewBox="0 0 528 232"
              className="tw:block tw:w-full tw:min-w-[32rem] tw:text-sm"
            >
              {[0, 1, 2, 3, 4].map((tick) => {
                const ms = (maxMs * tick) / 4;
                return (
                  <g key={tick}>
                    <line
                      x1={left}
                      x2={right}
                      y1={y(ms)}
                      y2={y(ms)}
                      className="tw:stroke-border"
                    />
                    <text
                      x={left - 10}
                      y={y(ms)}
                      textAnchor="end"
                      dominantBaseline="middle"
                      className="tw:fill-muted-foreground"
                    >
                      {formatDuration(ms)}
                    </text>
                  </g>
                );
              })}
              <path
                d={`M${left},${top} V${bottom} H${right}`}
                fill="none"
                className="tw:stroke-muted-foreground"
              />
              {Array.from({ length: xTicks + 1 }, (_, tick) => {
                const jobs = 1 + Math.round((tick / xTicks) * (maxJobs - 1));
                return (
                  <text
                    key={jobs}
                    x={x(jobs)}
                    y={bottom + 18}
                    textAnchor="middle"
                    className="tw:fill-muted-foreground"
                  >
                    {formatNumber(jobs)}
                  </text>
                );
              })}
              <text
                x={(left + right) / 2}
                y={bottom + 39}
                textAnchor="middle"
                className="tw:fill-foreground"
              >
                Granted -j
              </text>
              {curve && (
                <path
                  d={curve}
                  fill="none"
                  strokeWidth="2"
                  strokeDasharray="5 4"
                  className="tw:stroke-foreground"
                />
              )}
              {points.map(({ jobs, ms, jobId, attempt }) => (
                <circle
                  key={`${jobId}/${attempt}`}
                  cx={x(jobs)}
                  cy={y(ms)}
                  r={4}
                  className="tw:fill-primary tw:stroke-card"
                >
                  <title>
                    {`Job ${jobId}, attempt ${attempt}: -j${jobs}, ${formatDuration(ms)}`}
                  </title>
                </circle>
              ))}
            </svg>
          </div>
          <figcaption id={captionId} className="core-muted tw:mt-2 tw:text-sm">
            {points.length ? (
              <>
                Dots show successful or unchanged attempts.{" "}
                <a href={`#${historyId}`} className="body-link tw:underline!">
                  See the build history for exact values.
                </a>
              </>
            ) : (
              "No successful or unchanged builds with known parallelism and time yet."
            )}
            {estimate && (
              <>
                {" "}
                The dashed line estimates main duration as{" "}
                {formatDuration(serial)} + {formatDuration(parallel)} ÷ -j.
              </>
            )}
          </figcaption>
        </figure>
      )}
    </section>
  );
}
