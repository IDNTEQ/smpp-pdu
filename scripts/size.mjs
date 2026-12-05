// Bundle size of each entry point: esbuild bundle, minified, then gzip -9.
// Every export of the entry is kept (worst case: `import * as smpp`).
// Run `pnpm run build` first.
import { build } from "esbuild";
import { gzipSync } from "node:zlib";

const entries = {
  "@idnteq/smpp-pdu": "./dist/index.js",
  "@idnteq/smpp-pdu/text": "./dist/text/index.js",
  "@idnteq/smpp-pdu/inspect": "./dist/inspect/index.js",
  "smpp-pdu + smpp-pdu/text": null,
};

const kb = (n) => `${(n / 1024).toFixed(2)} kB`;
for (const [name, file] of Object.entries(entries)) {
  const contents = file
    ? `export * from ${JSON.stringify(file)};`
    : `export * from "./dist/index.js"; export * from "./dist/text/index.js";`;
  const out = await build({
    stdin: { contents, resolveDir: process.cwd(), loader: "js" },
    bundle: true,
    minify: true,
    format: "esm",
    write: false,
    platform: "neutral",
  });
  const code = out.outputFiles[0].contents;
  console.log(`${name.padEnd(26)} min ${kb(code.length).padStart(9)}   min+gz ${kb(gzipSync(code, { level: 9 }).length).padStart(8)}`);
}

// What an app that only encodes and decodes PDUs ships, after tree-shaking.
{
  const out = await build({
    stdin: { contents: `export { decodePdu, encodePdu, splitPdus } from "./dist/index.js";`, resolveDir: process.cwd(), loader: "js" },
    bundle: true, minify: true, format: "esm", write: false, platform: "neutral",
  });
  const code = out.outputFiles[0].contents;
  console.log(`${"{ decodePdu, encodePdu, splitPdus }".padEnd(26)} min ${kb(code.length).padStart(9)}   min+gz ${kb(gzipSync(code, { level: 9 }).length).padStart(8)}`);
}
