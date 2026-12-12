import type { Schema } from "../../api/client";

const text = Array.from(
  { length: 200 },
  (_, i) => `Compiling file ${i}\n`,
).join("");
const start = 8192;

export const liveLog = {
  attempt: 1,
  state: "live",
  start_offset: start,
  end_offset: start + text.length,
  text,
  truncated_before: true,
  job: {
    code: "building",
    details: null,
    worker: "builder-1",
    started_at: 1_700_000_000,
  },
} satisfies Schema["BuildLog"];
