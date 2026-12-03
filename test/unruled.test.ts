import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_IGNORES } from "../src/core/ignore.js";
import { unruledSources } from "../src/core/unruled.js";
import { toText } from "../src/report/text.js";
import { toSarif } from "../src/report/sarif.js";
import type { ScanResult } from "../src/scan.js";

describe("unruledSources", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-unruled-"));
    for (const p of ["a.php", "src/b.PHP", "main.go", "app.ts", "x.py", "vendor/v.php", "skip/s.rb", "tests/t.php", "README.md"]) {
      await mkdir(dirname(join(root, p)), { recursive: true });
      await writeFile(join(root, p), "x");
    }
  });
  afterAll(() => rm(root, { recursive: true, force: true }));

  it("counts files per language, skipping ignored and test paths", async () => {
    const line = await unruledSources(root, [...DEFAULT_IGNORES, "skip/"], false);
    expect(line).toContain("code in 2 PHP files, 1 Go file (");
    expect(line).not.toContain("Ruby");
  });
  it("counts test files when they are asked for", async () => {
    expect(await unruledSources(root, DEFAULT_IGNORES, true)).toContain("3 PHP files");
  });
  it("says nothing when every source language has rules", async () => {
    expect(await unruledSources(root, [...DEFAULT_IGNORES, "a.php", "src/", "main.go", "skip/", "tests/"], false)).toBeUndefined();
  });

  const result: ScanResult = {
    root: "/repo", findings: [], ignores: [], warnings: [],
    engines: [{ engine: "opengrep", ok: true, findings: 0, ms: 1, unchecked: ["code in 1 PHP file"] }],
  };
  it("never reads as a bare 'No findings.'", () => {
    const text = toText(result, { color: false });
    expect(text).toContain("Not checked: code in 1 PHP file");
    expect(text).toContain("No findings from the checks that ran.");
  });
  it("reaches SARIF, which the Action reports from", () => {
    expect((toSarif(result) as any).runs[0].properties.hagstone.notChecked).toEqual(["code in 1 PHP file"]);
  });
});
