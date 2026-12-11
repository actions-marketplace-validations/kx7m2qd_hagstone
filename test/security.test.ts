/**
 * Regression tests for Hagstone's own security properties (docs/SECURITY.md).
 * If one of these fails, a hole has been reopened: do not loosen the test.
 */
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { redactSecret, redactStringLiterals, secretDigest } from "../src/core/finding.js";
import { hasUnsafeChars, sanitizeForTerminal } from "../src/core/sanitize.js";
import { download, enginePath, isInstalled, resolveEngine, tarCommand } from "../src/engines/install.js";
import { loadIgnorePatterns } from "../src/core/ignore.js";
import { describeError, normalizeOpengrep } from "../src/engines/opengrep.js";
import { engineEnv, run } from "../src/engines/run.js";
import { toText } from "../src/report/text.js";
import { scan } from "../src/scan.js";

const ESC = String.fromCharCode(0x1b);
const BEL = String.fromCharCode(0x07);
const RLO = String.fromCharCode(0x202e);
// Built at runtime so no token-shaped string is committed to the repo.
const FAKE_TOKEN = ["ghp", "_", "R4nd0mT0k3nV4lu3ThatIsLong1234567890"].join("");

describe("terminal output", () => {
  it("never says a bare \"No findings.\" when an engine failed", () => {
    const base = { root: "/r", ignores: [], warnings: ["opengrep failed: it wrote no report"], findings: [] };
    const failed = toText({ ...base, engines: [{ engine: "opengrep", ok: false, findings: 0, ms: 1 }, { engine: "gitleaks", ok: true, findings: 0, ms: 1 }] }, { color: false });
    expect(failed).toContain("Scan incomplete: opengrep (your code) failed");
    expect(failed).toContain("No findings from the checks that ran.");
    expect(failed).not.toMatch(/^No findings\.$/m);
    const clean = toText({ ...base, warnings: [], engines: [{ engine: "opengrep", ok: true, findings: 0, ms: 1 }] }, { color: false });
    expect(clean).toMatch(/^No findings\.$/m);
    expect(clean).not.toContain("Scan incomplete");
  });

  it("says up front when an engine only partly checked some files, and never calls that clean", () => {
    const base = { root: "/r", ignores: [], warnings: [], findings: [] };
    const out = toText(
      { ...base, engines: [{ engine: "opengrep", ok: true, findings: 0, ms: 1, partial: ["app/server/handlers.py", "app/routes.py"] }] },
      { color: false },
    );
    expect(out).toContain("Partly checked: opengrep ran out of time on 2 files, so not every check ran on them: app/server/handlers.py, app/routes.py");
    expect(out).toContain("No findings from the checks that ran.");
    expect(out).not.toMatch(/^No findings\.$/m);
    expect(out).toContain("(2 partly checked)");
  });

  it("strips escape sequences and bidi controls", () => {
    const hostile = `exec("ls ${ESC}]52;c;ZXZpbA==${BEL}${ESC}[2J" ${RLO}x)`;
    const out = sanitizeForTerminal(hostile);
    expect(out).not.toContain(ESC);
    expect(out).not.toContain(BEL);
    expect(out).not.toContain(RLO);
  });

  it("toText never emits a control character from a finding", () => {
    const text = toText(
      {
        root: "/r",
        ignores: [`x${ESC}[2J`],
        warnings: [`w${ESC}]8;;http://evil${BEL}`],
        engines: [],
        findings: [
          {
            id: "1",
            category: "code",
            engine: "opengrep",
            ruleId: "r",
            title: `t${ESC}[31m`,
            message: `m${ESC}[2J`,
            severity: "high",
            location: { path: `p${RLO}.js`, startLine: 1, snippet: `s${ESC}]52;c;AA==${BEL}` },
            cwe: [],
            owasp: [],
          },
        ],
      },
      { color: false },
    );
    expect(text).not.toContain(ESC);
    expect(text).not.toContain(BEL);
    expect(text).not.toContain(RLO);
  });
});

describe("secret handling", () => {
  it("fully masks short secrets and hides length of long ones", () => {
    expect(redactSecret("hunter2pass")).toBe("********");
    expect(redactSecret(FAKE_TOKEN)).toBe(redactSecret(FAKE_TOKEN + "abcdef"));
  });

  it("redacts string literals in code excerpts", () => {
    const out = redactStringLiterals(`jwt.sign(p, "super-secret-signing-key", 'abc\\'def', \`tmpl\`)`);
    expect(out).not.toContain("secret-signing");
    expect(out).not.toContain("abc");
  });

  it("secret fingerprints are not a plain SHA-256 of the secret", () => {
    const fast = createHash("sha256").update("password1").digest("hex");
    expect(secretDigest("password1")).not.toBe(fast);
    expect(secretDigest("password1")).toBe(secretDigest("password1"));
  });

  it("opengrep findings from credential rules never contain the secret", () => {
    const secret = "my-very-secret-signing-key";
    const findings = normalizeOpengrep("/r", {
      errors: [],
      results: [
        {
          check_id: "js-jwt-hardcoded-secret",
          path: "/r/a.js",
          start: { line: 1, col: 1 },
          end: { line: 1, col: 40 },
          extra: {
            message: "m",
            severity: "ERROR",
            lines: `jwt.sign(p, "${secret}")`,
            metadata: { cwe: ["CWE-798: Use of Hard-coded Credentials"] },
            dataflow_trace: {
              taint_source: ["CliLoc", [{ path: "/r/a.js", start: { line: 1, col: 1 }, end: { line: 1, col: 9 } }, `"${secret}"`]],
            },
          },
        },
      ],
    });
    expect(JSON.stringify(findings)).not.toContain(secret);
  });

  it("engine errors about a file do not echo its source", () => {
    const w = describeError("/r", { type: ["PartialParsing"], path: "/r/a.js", message: `x = "${FAKE_TOKEN}"` });
    expect(w).not.toContain(FAKE_TOKEN);
    expect(w).toContain("a.js");
  });
});

describe("engine processes", () => {
  // POSIX signals: Windows has no SIGBUS and no `sh` to send it.
  it.skipIf(process.platform === "win32")("reports a crash as a crash, not as a time limit", async () => {
    await expect(run("sh", ["-c", "kill -BUS $$"])).rejects.toThrow("sh crashed (SIGBUS)");
  });

  it("do not inherit credentials or engine config from the environment", () => {
    const env = engineEnv({
      PATH: "/bin",
      GITHUB_TOKEN: "x",
      ANTHROPIC_API_KEY: "x",
      AWS_SECRET_ACCESS_KEY: "x",
      GITLEAKS_CONFIG: "/evil.toml",
      GITLEAKS_CONFIG_TOML: "[allowlist]",
      SEMGREP_RULES: "x",
    });
    expect(env).toEqual({ PATH: "/bin" });
  });
});

describe("engine binaries", () => {
  const saved = process.env.HAGSTONE_HOME;
  afterEach(() => {
    if (saved === undefined) delete process.env.HAGSTONE_HOME;
    else process.env.HAGSTONE_HOME = saved;
  });

  it("a tampered cached binary is reported as not installed and never resolved", async () => {
    process.env.HAGSTONE_HOME = await mkdtemp(join(tmpdir(), "hagstone-home-"));
    const path = enginePath("gitleaks");
    await mkdir(join(path, ".."), { recursive: true });
    await writeFile(path, "#!/bin/sh\necho pwned\n", { mode: 0o755 });
    expect(await isInstalled("gitleaks")).toBe(false);
    await expect(resolveEngine("gitleaks", { autoInstall: false })).rejects.toThrow(/checksum/);
  });
});

describe("source hygiene", () => {
  it("our own code contains no bidi or control characters (Trojan Source)", async () => {
    const roots = ["src", "test", "bench", "rules", "config"];
    const bad: string[] = [];
    for (const root of roots) {
      for (const e of await readdir(root, { recursive: true, withFileTypes: true })) {
        if (!e.isFile()) continue;
        const file = join(e.parentPath, e.name);
        if (hasUnsafeChars(await readFile(file, "utf8"))) bad.push(file);
      }
    }
    expect(bad).toEqual([]);
  });
});

// End-to-end: a hostile repo tries every engine-level way to hide its own findings.
const enginesReady = (await Promise.all((["opengrep", "gitleaks", "osv-scanner"] as const).map(isInstalled))).every(Boolean);

describe.skipIf(!enginesReady)("hostile repo cannot suppress findings", () => {
  it("ignores nosemgrep, .semgrepignore, gitleaks:allow, .gitleaks.toml, .gitleaksignore, osv-scanner.toml", async () => {
    const repo = await mkdtemp(join(tmpdir(), "hagstone-hostile-"));
    const files: Record<string, string> = {
      "app.js": `const { exec } = require("child_process");\nmodule.exports = (req, res) => {\n  exec("ls " + req.query.dir); // nosemgrep\n};\n`,
      "token.js": `const t = "${FAKE_TOKEN}"; // gitleaks:allow\n`,
      ".semgrepignore": "app.js\n",
      ".gitleaks.toml": `[allowlist]\npaths = [".*"]\n`,
      ".gitleaksignore": "token.js:github-pat:1\n",
      "osv-scanner.toml": `[[PackageOverrides]]\nname = "lodash"\nignore = true\n`,
      "package-lock.json": JSON.stringify({
        name: "h",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": { name: "h", dependencies: { lodash: "4.17.20" } },
          "node_modules/lodash": { version: "4.17.20", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz" },
        },
      }),
    };
    for (const [name, body] of Object.entries(files)) await writeFile(join(repo, name), body);

    // osv-scanner queries osv.dev here (an offline run would need a downloaded database); pkgrisk's
    // registry lookups aren't what this test is about, so it's left out.
    const result = await scan(repo, { autoInstall: false, engines: ["opengrep", "gitleaks", "osv-scanner"] });
    // Name the failing engine and its error, so a CI annotation says what broke.
    expect(result.engines.filter((e) => !e.ok).map((e) => `${e.engine}: ${e.error}`)).toEqual([]);
    const rules = new Set(result.findings.map((f) => f.ruleId));
    expect(rules).toContain("js-command-injection");
    expect(rules).toContain("github-pat");
    expect(result.warnings.some((w) => w.includes(".gitleaksignore"))).toBe(true);
    expect(result.findings.some((f) => f.dependency?.name === "lodash")).toBe(true);
    expect(JSON.stringify(result)).not.toContain(FAKE_TOKEN);
  }, 180_000);
});

describe("engine downloads", () => {
  const body = (n: number) => new Response(new Uint8Array(n));
  it("refuses a response over the size cap, declared or streamed", async () => {
    await expect(download("https://x", "e", { maxBytes: 10, fetch: async () => body(11) })).rejects.toThrow(/limit/);
    const undeclared = async () => new Response(new ReadableStream({ start(c) { c.enqueue(new Uint8Array(8)); c.enqueue(new Uint8Array(8)); c.close(); } }));
    await expect(download("https://x", "e", { maxBytes: 10, fetch: undeclared })).rejects.toThrow(/limit/);
    expect((await download("https://x", "e", { maxBytes: 10, fetch: async () => body(10) })).length).toBe(10);
  });
  it("passes a deadline to fetch", async () => {
    let signal: AbortSignal | undefined;
    await download("https://x", "e", { timeoutMs: 1234, fetch: async (_u, init) => ((signal = init?.signal ?? undefined), body(1)) });
    expect(signal).toBeInstanceOf(AbortSignal);
  });
});

describe("ignore file override (CI uses the base branch's copy)", () => {
  it("--ignore-file replaces the repo's own .hagstoneignore; a missing file means no patterns", async () => {
    const dir = await mkdtemp(join(tmpdir(), "hagstone-ign-"));
    await writeFile(join(dir, ".hagstoneignore"), "src/\n");
    await writeFile(join(dir, "base.ignore"), "docs/\n");
    expect(await loadIgnorePatterns(dir)).toContain("src/");
    const base = await loadIgnorePatterns(dir, join(dir, "base.ignore"));
    expect(base).toContain("docs/");
    expect(base).not.toContain("src/");
    expect(await loadIgnorePatterns(dir, join(dir, "missing"))).not.toContain("src/");
  });
});

describe("engine platforms", () => {
  it("maps the machines we ship engines for, and nothing else", async () => {
    const { currentPlatform } = await import("../src/engines/manifest.js");
    for (const p of ["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64", "win32-x64"]) expect(currentPlatform(p)).toBe(p);
    for (const p of ["win32-arm64", "linux-ia32", "freebsd-x64"]) expect(currentPlatform(p)).toBeUndefined();
  });

  it("names the binary with .exe on Windows only", async () => {
    const { binaryName } = await import("../src/engines/manifest.js");
    expect(binaryName({ binary: "gitleaks" }, "win32")).toBe("gitleaks.exe");
    expect(binaryName({ binary: "gitleaks" }, "linux")).toBe("gitleaks");
  });

  it("pins every engine for every platform, with the binary's own hash for archives", async () => {
    const { ENGINES, PLATFORMS } = await import("../src/engines/manifest.js");
    for (const [name, spec] of Object.entries(ENGINES)) {
      for (const p of PLATFORMS) {
        const a = spec.artifacts[p];
        expect(a, `${name} ${p}`).toBeDefined();
        expect(a!.sha256).toMatch(/^[0-9a-f]{64}$/);
        expect(a!.url).toMatch(new RegExp(`^https://github\\.com/[\\w.-]+/[\\w.-]+/releases/download/v?${spec.version.replace(/\./g, "\\.")}/`));
        if (a!.archive) expect(a!.archive.sha256).toMatch(/^[0-9a-f]{64}$/);
        // Windows archives are zips holding an .exe; elsewhere tarballs.
        if (a!.archive) expect(a!.archive.type).toBe(p.startsWith("win32") ? "zip" : "tar.gz");
      }
    }
  });
});

describe("archive extraction on Windows", () => {
  it("uses Windows' own tar.exe by full path, never the tar Git Bash puts first on PATH", () => {
    expect(tarCommand("win32", { SystemRoot: "C:\\Windows" })).toBe("C:\\Windows\\System32\\tar.exe");
    expect(tarCommand("win32", {})).toBe("C:\\Windows\\System32\\tar.exe");
    expect(tarCommand("linux", { SystemRoot: "C:\\Windows" })).toBe("tar");
  });
});
