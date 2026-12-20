import { readFileSync, writeFileSync } from "node:fs";

const read = (path) => readFileSync(path, "utf8");
const packages = JSON.parse(read("dist/.vite/licenses.json"));
if (!packages.length) throw new Error("No JS license metadata in the build");

// Vite's JavaScript metadata does not cover stylesheet or font assets.
const assets = [
  ["bootstrap"],
  ["tailwindcss"],
  ["tw-animate-css"],
  ["@fontsource-variable/inter"],
  ["shadcn", "licenses/shadcn.txt"],
];
for (const [name, licensePath = `node_modules/${name}/LICENSE`] of assets) {
  const { version, license: identifier } = JSON.parse(
    read(`node_modules/${name}/package.json`),
  );
  const bundled = packages.some(
    (entry) => entry.name === name && entry.version === version,
  );
  if (!bundled) {
    packages.push({ name, version, identifier, text: read(licensePath) });
  }
}

packages.push({
  name: "Motion Primitives (registry source)",
  identifier: "MIT",
  text: read("licenses/motion-primitives.txt"),
});

const label = ({ name, version }) => (version ? `${name}@${version}` : name);

const allowed = new Set([
  "MIT",
  "ISC",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "Apache-2.0",
  "0BSD",
]);
for (const entry of packages) {
  const { name, identifier, text } = entry;
  const icons =
    name === "@fortawesome/free-solid-svg-icons" &&
    identifier === "(CC-BY-4.0 AND MIT)";
  const font =
    name === "@fontsource-variable/inter" && identifier === "OFL-1.1";
  if (!allowed.has(identifier) && !icons && !font) {
    throw new Error(`Unapproved license: ${label(entry)} (${identifier})`);
  }
  if (!text?.trim()) throw new Error(`Missing license text: ${label(entry)}`);
}

if (process.argv.includes("--notice")) {
  const sections = packages.map(
    (entry) =>
      `${label(entry)} (${entry.identifier})\n\n${entry.text.trim()}\n`,
  );
  writeFileSync("THIRD-PARTY-NOTICES.txt", sections.join("\n"));
}
console.log(`Checked ${packages.length} bundled licenses`);
