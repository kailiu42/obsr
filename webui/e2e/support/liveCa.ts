import { execFileSync } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";

export const liveHome = resolve("node_modules/.cache/obsr-live-home");

export default function setup() {
  const ca = process.env.OBSR_LIVE_CA;
  if (!ca) return;
  const db = join(liveHome, ".pki", "nssdb");
  rmSync(db, { recursive: true, force: true });
  mkdirSync(db, { recursive: true, mode: 0o700 });
  try {
    execFileSync("certutil", ["-d", `sql:${db}`, "-N", "--empty-password"]);
  } catch (cause) {
    if ((cause as NodeJS.ErrnoException).code !== "ENOENT") throw cause;
    throw new Error(
      "OBSR_LIVE_CA requires certutil: install mozilla-nss-tools (openSUSE) or libnss3-tools (Debian).",
      { cause },
    );
  }
  execFileSync("certutil", [
    "-d",
    `sql:${db}`,
    "-A",
    "-t",
    "C,,",
    "-n",
    "obsr-dev-ca",
    "-i",
    resolve(ca),
  ]);
}
