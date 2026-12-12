import type { Schema } from "../../api/draft";

const text = Array.from(
  { length: 200 },
  (_, i) => `Compiling file ${i}\n`,
).join("");
const start = 8192;

export const liveLog = {
  attempt: "attempt-1",
  state: "live",
  start_offset: start,
  end_offset: start + text.length,
  text,
  truncated_before: true,
  job: { code: "building", details: "", worker: "builder-1" },
} satisfies Schema["Log"];
