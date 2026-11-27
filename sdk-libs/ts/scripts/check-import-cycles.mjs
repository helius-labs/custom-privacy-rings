import { readFileSync, readdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { SourceTextModule } from "node:vm";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
const done = new Set();
const visiting = new Set();

function check(file) {
  if (done.has(file)) return;
  if (visiting.has(file)) {
    const path = [...visiting];
    const cycle = path.slice(path.indexOf(file)).concat(file);
    throw new Error(cycle.map((entry) => entry.slice(dist.length)).join(" -> "));
  }
  visiting.add(file);
  const module = new SourceTextModule(readFileSync(file, "utf8"));
  for (const specifier of module.dependencySpecifiers) {
    if (specifier.startsWith(".")) check(resolve(dirname(file), specifier));
  }
  visiting.delete(file);
  done.add(file);
}

for (const file of readdirSync(dist, { recursive: true })) {
  if (file.endsWith(".js")) check(resolve(dist, file));
}
