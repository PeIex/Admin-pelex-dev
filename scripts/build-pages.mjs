import { build } from "esbuild";
import { mkdir, writeFile } from "node:fs/promises";

await mkdir("dist", { recursive: true });
await build({
  entryPoints: ["scripts/pages-entry.mjs"],
  outfile: "dist/_worker.js",
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  sourcemap: false,
  legalComments: "none"
});
await writeFile(
  "dist/index.html",
  "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Pelex Preview API</title><body><main><h1>Pelex Preview API</h1><p>Backend deployment is running. Use <a href=\"/health\">/health</a> to inspect service configuration.</p></main></body></html>\n"
);
console.log("Built Pelex Pages backend in dist/");
