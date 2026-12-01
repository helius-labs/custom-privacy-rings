import { copyFile, mkdir, readdir, readFile, writeFile } from "node:fs/promises";

const licenseSource = new URL("../../../LICENSE", import.meta.url);
const distDirectory = new URL("../dist/", import.meta.url);

await mkdir(distDirectory, { recursive: true });
await copyFile(licenseSource, new URL("LICENSE", distDirectory));

function stripInternalJsComments(source) {
  let output = "";
  let cursor = 0;
  let index = 0;
  while (index < source.length) {
    const ch = source[index];
    const next = source[index + 1];
    if (ch === '"' || ch === "'" || ch === "`") {
      index += 1;
      while (index < source.length && source[index] !== ch) {
        index += source[index] === "\\" ? 2 : 1;
      }
      index += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      const nl = source.indexOf("\n", index + 2);
      index = nl < 0 ? source.length : nl + 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const close = source.indexOf("*/", index + 2);
      if (close < 0) break;
      const comment = source.slice(index, close + 2);
      let end = close + 2;
      if (comment.startsWith("/**") && comment.includes("@internal")) {
        if (source[end] === "\r") end += 1;
        if (source[end] === "\n") end += 1;
        output += source.slice(cursor, index);
        cursor = end;
      }
      index = end;
      continue;
    }
    index += 1;
  }
  return cursor === 0 ? source : output + source.slice(cursor);
}

for (const entry of await readdir(distDirectory, { recursive: true })) {
  if (!entry.endsWith(".js")) continue;
  const file = new URL(entry, distDirectory);
  const source = await readFile(file, "utf8");
  if (!source.includes("@internal")) continue;
  const stripped = stripInternalJsComments(source);
  if (stripped !== source) await writeFile(file, stripped);
}
