import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isBundle } from "../src/engines/opengrep.js";

describe("isBundle", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "hagstone-bundle-"));
    await writeFile(join(dir, "app.js"), "const a = 1;\n".repeat(50));
    await writeFile(join(dir, "packed.js"), `var a=${"1+".repeat(2000)}1;`);
    await writeFile(join(dir, "huge.js"), "x();\n".repeat(150_000));
    await writeFile(join(dir, "big.py"), "x()\n".repeat(200_000));
    await writeFile(join(dir, "data.py"), `BLOB = "${"a".repeat(3000)}"\n`);
  });
  afterAll(() => rm(dir, { recursive: true, force: true }));

  it("spots minified and very large files, not ordinary source", () => {
    expect(isBundle(join(dir, "packed.js"))).toBe(true);
    expect(isBundle(join(dir, "huge.js"))).toBe(true);
    expect(isBundle("lib/semantic.min.js")).toBe(true);
    expect(isBundle("assets/chat-lib-dist.js")).toBe(true);
    expect(isBundle(join(dir, "app.js"))).toBe(false);
    expect(isBundle(join(dir, "data.py"))).toBe(false);
    expect(isBundle(join(dir, "big.py"))).toBe(false);
    expect(isBundle(join(dir, "missing.js"))).toBe(false);
  });
});
