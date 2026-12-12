import { readFileSync, writeFileSync } from "node:fs";

const read = (path) => readFileSync(path, "utf8");
const packages = JSON.parse(read("dist/.vite/licenses.json"));
if (!packages.length) throw new Error("No JS license metadata in the build");

// Sass inlines Bootstrap before Vite collects the JavaScript modules.
if (!packages.some(({ name }) => name === "bootstrap")) {
  const { name, version, license } = JSON.parse(
    read("node_modules/bootstrap/package.json"),
  );
  packages.push({
    name,
    version,
    identifier: license,
    text: read("node_modules/bootstrap/LICENSE"),
  });
}

const allowed = new Set([
  "MIT",
  "ISC",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "Apache-2.0",
  "0BSD",
]);
for (const { name, version, identifier, text } of packages) {
  const icons =
    name === "@fortawesome/free-solid-svg-icons" &&
    identifier === "(CC-BY-4.0 AND MIT)";
  if (!allowed.has(identifier) && !icons) {
    throw new Error(`Unapproved license: ${name}@${version} (${identifier})`);
  }
  if (!text?.trim())
    throw new Error(`Missing license text: ${name}@${version}`);
}

if (process.argv.includes("--notice")) {
  const notices = packages.map(
    ({ name, version, identifier, text }) =>
      `${name}@${version} (${identifier})\n\n${text.trim()}\n`,
  );
  writeFileSync("THIRD-PARTY-NOTICES.txt", notices.join("\n"));
}
console.log(`Checked ${packages.length} bundled licenses`);
