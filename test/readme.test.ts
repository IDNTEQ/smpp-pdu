// Every ```js example in README.md runs here. Imports from "@idnteq/smpp-pdu" and its
// subpaths are pointed at the sources, and each `expr; // => value` line
// becomes an assertion that expr deep-equals value.
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";

import * as core from "../src/index.js";
import * as inspect from "../src/inspect/index.js";
import * as text from "../src/text/index.js";

const modules: Record<string, unknown> = { "@idnteq/smpp-pdu": core, "@idnteq/smpp-pdu/text": text, "@idnteq/smpp-pdu/inspect": inspect };
const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
const blocks = [...readme.matchAll(/```js\n([\s\S]*?)```/g)].map((m) => m[1]);

function transform(code: string): { js: string; checks: number } {
  let checks = 0;
  const js = code
    .split("\n")
    .map((line) => {
      const imp = line.match(/^import \{([^}]+)\} from "([^"]+)";$/);
      if (imp) {
        if (!(imp[2] in modules)) throw new Error(`README imports unknown module ${imp[2]}`);
        return `const {${imp[1].replace(/\bas\b/g, ":")}} = __m[${JSON.stringify(imp[2])}];`;
      }
      const check = line.match(/^(\s*)(.+?);\s*\/\/ => (.+)$/);
      if (check && !/^(const|let|var)\s/.test(check[2])) {
        checks++;
        return `${check[1]}__eq((${check[2]}), (${check[3]}));`;
      }
      return line;
    })
    .join("\n");
  return { js, checks };
}

describe("README examples", () => {
  test("there are examples to run", () => {
    expect(blocks.length).toBeGreaterThanOrEqual(7);
  });

  blocks.forEach((code, i) => {
    const title = code.split("\n").find((l) => !l.startsWith("import") && l.trim() !== "") ?? "";
    test(`example ${i + 1}: ${title.slice(0, 60)}`, () => {
      const { js, checks } = transform(code);
      expect(checks).toBeGreaterThan(0);
      let ran = 0;
      const eq = (actual: unknown, wanted: unknown) => {
        ran++;
        expect(actual).toEqual(wanted);
      };
      new Function("__m", "__eq", js)(modules, eq);
      expect(ran).toBe(checks);
    });
  });
});
