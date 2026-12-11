/**
 * The same promise through every way in. Each test here is a case where the CLI, the pre-commit hook,
 * the MCP server or a baseline command once disagreed.
 */
import { execFile } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { baselineCreate, baselinePrune, type CommandDeps } from "../src/commands/baseline.js";
import { BASELINE_FILE, parseBaseline } from "../src/core/baseline.js";
import type { Finding } from "../src/core/finding.js";
import { shouldBlock } from "../src/hook/run.js";
import { scan, type ScanResult } from "../src/scan.js";

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "abc123abc123",
  engine: "opengrep",
  category: "code",
  ruleId: "js-xss",
  title: "t",
  message: "m",
  severity: "high",
  location: { path: "a.js", startLine: 1, snippet: "res.send(q)" },
  cwe: [],
  owasp: [],
  ...over,
});

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "hagstone-same-"));
});
afterEach(async () => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  await rm(dir, { recursive: true, force: true });
});

describe("hook and --fail-on", () => {
  it("a finding lowered for context still blocks the commit, as it fails the scan", () => {
    const lowered = finding({ severity: "medium", lowered: { reason: "r", originalSeverity: "high" } });
    expect(shouldBlock([lowered], "high")).toBe(true);
    expect(shouldBlock([lowered], "critical")).toBe(false);
  });
});

describe("--offline", () => {
  it("never downloads a missing engine; it fails and says how to install it", async () => {
    const fetched = vi.fn(async () => {
      throw new Error("network used");
    });
    vi.stubGlobal("fetch", fetched);
    vi.stubEnv("HAGSTONE_HOME", join(dir, "empty-cache"));
    for (const name of ["OPENGREP", "GITLEAKS"]) vi.stubEnv(`HAGSTONE_${name}_BIN`, "");
    const result = await scan(dir, { engines: ["opengrep", "gitleaks"], offline: true });
    expect(fetched).not.toHaveBeenCalled();
    expect(result.engines.map((e) => e.ok)).toEqual([false, false]);
    expect(result.engines[0]!.error).toMatch(/engines install/);
    expect(await readdir(dir)).toEqual([]);
  });
});

describe("baseline prune and partly checked files", () => {
  it("keeps a decision for a file the engine didn't finish, and drops it once the file is checked", async () => {
    let findings = [finding()];
    let partial: string[] = [];
    const deps: CommandDeps = {
      version: "9.9.9",
      scan: async (root): Promise<ScanResult> => ({
        root,
        findings,
        ignores: [],
        warnings: [],
        engines: [{ engine: "opengrep", ok: true, findings: findings.length, ms: 1, ...(partial.length ? { partial } : {}) }],
      }),
    };
    const entries = async () => parseBaseline(await readFile(join(dir, BASELINE_FILE), "utf8")).entries;
    await baselineCreate(dir, { force: false }, deps);

    findings = [];
    partial = ["a.js"];
    const held = await baselinePrune(dir, deps);
    expect(held.message).toMatch(/removed 0 stale entries.*kept 1/);
    expect(held.message).toMatch(/wasn't fully checked/);
    expect(await entries()).toHaveLength(1);

    partial = [];
    expect((await baselinePrune(dir, deps)).message).toMatch(/removed 1 stale entry/);
    expect(await entries()).toHaveLength(0);
  });

  it("keeps decisions about findings a default scan hides, and about paths .hagstoneignore skips", async () => {
    const dep = finding({
      id: "dep123dep123",
      engine: "osv-scanner",
      category: "dependency",
      ruleId: "vulnerable-dependency",
      location: { path: "package-lock.json", startLine: 1 },
      dependency: { name: "left-pad", version: "1.0.0", ecosystem: "npm", advisories: ["GHSA-1"], fixedVersions: [] },
    });
    const vendored = finding({ id: "ven123ven123", location: { path: "vendor/x.js", startLine: 1, snippet: "res.send(v)" } });
    let devOnly = false;
    let ignores: string[] = [];
    const deps: CommandDeps = {
      version: "9.9.9",
      // As the real scan does: dev-only dependencies are left out unless asked for.
      scan: async (root, opts): Promise<ScanResult> => ({
        root,
        findings: [...(!devOnly || opts.includeDevDeps ? [dep] : []), ...(ignores.length ? [] : [vendored])],
        ignores,
        warnings: [],
        engines: [],
      }),
    };
    await baselineCreate(dir, { force: false }, deps);
    devOnly = true;
    ignores = ["vendor/"];
    const res = await baselinePrune(dir, deps);
    expect(res.message).toMatch(/removed 0 stale entries.*kept 2/);
  });
});

describe("sbom --offline", () => {
  it("never downloads Syft", async () => {
    // Port 9 refuses connections, so a download attempt shows up as a different error.
    const run = promisify(execFile)(process.execPath, ["--import", "tsx", "src/cli.ts", "sbom", dir, "--offline"], {
      env: { ...process.env, HAGSTONE_HOME: join(dir, "empty-cache"), HAGSTONE_SYFT_BIN: "" },
    });
    await expect(run).rejects.toMatchObject({ stderr: expect.stringMatching(/syft is not installed.*engines install/) });
  }, 30_000);
});
