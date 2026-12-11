import { describe, expect, it } from "vitest";
import { normalizeGitleaks, notASecret, type GitleaksLeak } from "../src/engines/gitleaks.js";
import { chunkTargets, INTRAFILE_RULE_DIRS, parseReport, normalizeOpengrep, ruleIdOf, rulePasses, type OgOutput } from "../src/engines/opengrep.js";
import { normalizeOsv, pomCoordinates, severityFromScore, type OsvOutput } from "../src/engines/osv.js";

const ROOT = "/repo";

describe("opengrep timeouts", () => {
  it("recognises Opengrep's per-file Timeout errors, and nothing else", async () => {
    const { isTimeout } = await import("../src/engines/opengrep.js");
    expect(isTimeout({ type: "Timeout", path: "a.py" })).toBe(true);
    expect(isTimeout({ type: ["Timeout", []] as unknown as string, path: "a.py" })).toBe(true);
    expect(isTimeout({ type: "Timeout" })).toBe(false); // no file: not a partly checked file
    expect(isTimeout({ type: "PartialParsing", path: "a.py" })).toBe(false);
  });
});

describe("opengrep normalizer", () => {
  const result = (line: number, lines: string): OgOutput["results"][number] => ({
    check_id: "Users.x.rules.javascript.js-sql-injection",
    path: "/repo/src/db.js",
    start: { line, col: 3 },
    end: { line, col: 40 },
    extra: {
      message: "  SQL built from request input.  ",
      severity: "ERROR",
      lines,
      metadata: {
        title: "SQL injection",
        cwe: ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"],
        owasp: "A03:2021 - Injection",
        confidence: "HIGH",
      },
      dataflow_trace: {
        taint_source: ["CliLoc", [{ path: "/repo/src/db.js", start: { line: 1, col: 1 }, end: { line: 1, col: 9 } }, "req.query.id"]],
        taint_sink: ["CliLoc", [{ path: "/repo/src/db.js", start: { line, col: 3 }, end: { line, col: 9 } }, "db.query(sql)"]],
      },
    },
  });

  it("strips the config path from rule ids", () => {
    expect(ruleIdOf("a.b.c.js-sql-injection")).toBe("js-sql-injection");
  });

  it("maps fields into a Finding", () => {
    const [f] = normalizeOpengrep(ROOT, { results: [result(5, "db.query(sql)")], errors: [] });
    expect(f).toMatchObject({
      category: "code",
      engine: "opengrep",
      ruleId: "js-sql-injection",
      title: "SQL injection",
      message: "SQL built from request input.",
      severity: "high",
      confidence: "high",
      location: { path: "src/db.js", startLine: 5, startColumn: 3 },
      cwe: ["CWE-89"],
      owasp: ["A03:2021 - Injection"],
    });
    expect(f?.dataflow?.map((s) => s.line)).toEqual([1, 5]);
  });

  it("keeps only the innermost of nested matches of one rule", () => {
    const outer = { ...result(5, "return db.query(sql)"), start: { line: 5, col: 1 }, end: { line: 5, col: 50 } };
    const other = { ...result(5, "db.query(sql)"), check_id: "x.js-other" };
    const fs = normalizeOpengrep(ROOT, { results: [outer, result(5, "db.query(sql)"), other], errors: [] });
    expect(fs.map((f) => [f.ruleId, f.location.startColumn])).toEqual([["js-sql-injection", 3], ["js-other", 3]]);
  });

  it("keeps fingerprints stable across line moves and reformatting", () => {
    const [a] = normalizeOpengrep(ROOT, { results: [result(5, "db.query(sql)")], errors: [] });
    const [b] = normalizeOpengrep(ROOT, { results: [result(42, "db.query(  sql )")], errors: [] });
    expect(a?.id).toBe(b?.id);
  });

  it("gives identical code on different lines distinct fingerprints", () => {
    const fs = normalizeOpengrep(ROOT, { results: [result(5, "db.query(sql)"), result(9, "db.query(sql)")], errors: [] });
    expect(new Set(fs.map((f) => f.id)).size).toBe(2);
  });

  it("reports a sink once when several taint sources reach the same range", () => {
    const fs = normalizeOpengrep(ROOT, { results: [result(5, "db.query(sql)"), result(5, "db.query(sql)")], errors: [] });
    expect(fs).toHaveLength(1);
  });
});

describe("opengrep rule passes", () => {
  it("runs Java in the intrafile pass and every other language in the default one", () => {
    const { plain, intrafile } = rulePasses();
    const names = (dirs: string[]) => dirs.map((d) => d.split(/[\\/]/).pop());
    expect(names(intrafile)).toEqual(["java"]);
    expect(names(plain)).toEqual(expect.arrayContaining(["javascript", "python"]));
    expect(names(plain).some((d) => INTRAFILE_RULE_DIRS.has(d!))).toBe(false);
  });
});

describe("osv normalizer", () => {
  const out: OsvOutput = {
    results: [
      {
        source: { path: "/repo/package-lock.json", type: "lockfile" },
        packages: [
          {
            package: { name: "lodash", version: "4.17.20", ecosystem: "npm" },
            vulnerabilities: [
              {
                id: "GHSA-35jh-r3h4-6jhm",
                summary: "Command Injection in lodash",
                aliases: ["CVE-2021-23337"],
                affected: [{ package: { name: "lodash" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
                database_specific: { severity: "HIGH", cwe_ids: ["CWE-77"] },
              },
            ],
            groups: [{ ids: ["GHSA-35jh-r3h4-6jhm"], aliases: ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"], max_severity: "7.2" }],
          },
        ],
      },
    ],
  };

  it("emits one finding per package version with fix versions", () => {
    const [f, ...rest] = normalizeOsv(ROOT, out);
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({
      category: "dependency",
      ruleId: "vulnerable-dependency",
      severity: "high",
      location: { path: "package-lock.json", startLine: 1 },
      cwe: ["CWE-77"],
      dependency: { name: "lodash", version: "4.17.20", advisories: ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"], fixedVersions: ["4.17.21"] },
    });
    expect(f?.message).toContain("Upgrade to 4.17.21");
  });

  it("maps CVSS scores, then labels, to severity", () => {
    expect(severityFromScore("9.8", undefined)).toBe("critical");
    expect(severityFromScore("4.0", "HIGH")).toBe("medium");
    expect(severityFromScore(undefined, "LOW")).toBe("low");
    expect(severityFromScore("", undefined)).toBe("medium");
  });

  it("reports RustSec 'unmaintained' notices as their own low finding, apart from vulnerabilities", () => {
    const notice = { id: "RUSTSEC-2024-0370", summary: "proc-macro-error is unmaintained", affected: [{ package: { name: "proc-macro-error" }, database_specific: { informational: "unmaintained" } }] };
    const bug = { id: "RUSTSEC-2026-0009", summary: "Denial of Service", affected: [{ package: { name: "proc-macro-error" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "1.0.5" }] }] }] };
    const mk = (vulns: object[]): OsvOutput => ({
      results: [{ source: { path: "/repo/Cargo.lock", type: "lockfile" }, packages: [{ package: { name: "proc-macro-error", version: "1.0.4", ecosystem: "crates.io" }, vulnerabilities: vulns as never }] }],
    });
    const only = normalizeOsv(ROOT, mk([notice]));
    expect(only.map((f) => [f.ruleId, f.severity])).toEqual([["unmaintained-dependency", "low"]]);
    const both = normalizeOsv(ROOT, mk([notice, bug]));
    expect(both.map((f) => f.ruleId).sort()).toEqual(["unmaintained-dependency", "vulnerable-dependency"]);
    expect(both.find((f) => f.ruleId === "vulnerable-dependency")?.dependency?.advisories).toEqual(["RUSTSEC-2026-0009"]);
  });

  it("reads the coordinates a pom.xml builds, inheriting the parent's groupId", () => {
    const pom = `<project><parent><groupId>com.ruoyi</groupId><artifactId>ruoyi</artifactId></parent>
      <artifactId>ruoyi-system</artifactId>
      <dependencies><dependency><groupId>com.ruoyi</groupId><artifactId>ruoyi-common</artifactId></dependency></dependencies></project>`;
    expect(pomCoordinates(pom)).toBe("com.ruoyi:ruoyi-system");
    expect(pomCoordinates("<project><groupId>${g}</groupId><artifactId>x</artifactId></project>")).toBeUndefined();
  });

  it("reports one package version once across a monorepo's lockfiles, naming the others", () => {
    const bug = { id: "RUSTSEC-2026-0009", summary: "Denial of Service", affected: [{ package: { name: "time" } }] };
    const lock = (path: string) => ({ source: { path, type: "lockfile" }, packages: [{ package: { name: "time", version: "0.3.37", ecosystem: "crates.io" }, vulnerabilities: [bug] }] });
    const fs = normalizeOsv(ROOT, { results: [lock("/repo/a/Cargo.lock"), lock("/repo/b/Cargo.lock"), lock("/repo/c/Cargo.lock")] });
    expect(fs).toHaveLength(1);
    expect(fs[0]!.message).toContain("Also in 2 other lockfiles: b/Cargo.lock, c/Cargo.lock");
    // npm and PyPI stay per lockfile: each project's imports are traced separately.
    const npm = (path: string) => ({ ...out.results![0]!, source: { path, type: "lockfile" } });
    expect(normalizeOsv(ROOT, { results: [npm("/repo/a/package-lock.json"), npm("/repo/b/package-lock.json")] })).toHaveLength(2);
  });
});

describe("gitleaks normalizer", () => {
  // Built at runtime so this fake token is not itself a literal secret in the repo.
  const secret = ["ghp", "R4nd0mT0k3nV4lu3ThatIsLong1234567890"].join("_");
  const leak: GitleaksLeak = {
    RuleID: "github-pat",
    Description: "GitHub Personal Access Token.",
    StartLine: 3,
    EndLine: 3,
    StartColumn: 14,
    Match: `const token = "${secret}";`,
    Secret: secret,
    File: "/repo/src/config.js",
  };

  it("never puts the raw secret into the Finding", () => {
    const findings = normalizeGitleaks(ROOT, [leak]);
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain(secret);
    expect(serialized).not.toContain(secret.slice(4, 20));
    expect(findings[0]?.location.snippet).toContain("ghp_");
  });

  it("rates generic heuristics lower than provider-specific rules", () => {
    const [specific] = normalizeGitleaks(ROOT, [leak]);
    const [generic] = normalizeGitleaks(ROOT, [{ ...leak, RuleID: "generic-api-key" }]);
    expect(specific).toMatchObject({ severity: "high", confidence: "high" });
    expect(generic).toMatchObject({ severity: "medium", confidence: "medium" });
  });

  it("leaves out generic matches that aren't credentials, by value or file type", () => {
    const g = (Secret: string, file = "src/a.ts"): [GitleaksLeak, string] => [{ ...leak, RuleID: "generic-api-key", Secret }, file];
    expect(notASecret(...g("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"))).toMatch(/UUID/);
    // base64 of "my-secret-key-which-should-be-changed-in-production"
    expect(notASecret(...g(Buffer.from("my-secret-key-which-should-be-changed-in-production").toString("base64")))).toMatch(/placeholder/);
    expect(notASecret(...g("a8F3kQ9zL2mX7vB4nR6tY1wE5uI0oP3s", "docs/config.rst"))).toBe("documentation");
    expect(notASecret(...g("a8F3kQ9zL2mX7vB4nR6tY1wE5uI0oP3s", ".env.example"))).toMatch(/template/);
    expect(notASecret(...g("a8F3kQ9zL2mX7vB4nR6tY1wE5uI0oP3s", "config/application-secret-samples.yml"))).toMatch(/template/);
    // A random-looking value in source stays.
    expect(notASecret(...g("a8F3kQ9zL2mX7vB4nR6tY1wE5uI0oP3s"))).toBeUndefined();
    expect(notASecret(...g("0018_remove_ping_body", "hc/api/migrations/0019_x.py"))).toBe("migration name");
    expect(notASecret(...g("20240618201908-add-lastActiveAt-to-apikey.js", "server/migrations.json"))).toBe("migration name");
    expect(notASecret(...g("phc_a8F3kQ9zL2mX7vB4nR6tY1wE5uI0oP3s"))).toMatch(/publishable/);
    expect(notASecret({ ...leak, RuleID: "generic-api-key", Secret: "a8F3kQ9zL2mX7vB4", Match: "FALLBACK_DUMMY_PASSWORD_HASH = 'a8F3kQ9zL2mX7vB4'" }, "src/a.ts")).toMatch(/placeholder/);
    // Provider formats are never dropped for where they are.
    expect(notASecret(leak, "README.md")).toBeUndefined();
  });

  it("leaves out expired JWTs only", () => {
    const jwt = (payload: object) => ["eyJhbGciOiJIUzI1NiJ9", Buffer.from(JSON.stringify(payload)).toString("base64url"), "sig"].join(".");
    const now = Date.UTC(2026, 10, 30);
    expect(notASecret({ ...leak, RuleID: "jwt", Secret: jwt({ exp: 1_600_000_000 }) }, "a.json", now)).toBe("expired JWT");
    expect(notASecret({ ...leak, RuleID: "jwt", Secret: jwt({ exp: 2_000_000_000 }) }, "a.json", now)).toBeUndefined();
    expect(notASecret({ ...leak, RuleID: "jwt", Secret: jwt({ sub: "x" }) }, "a.json", now)).toBeUndefined();
  });

  it("leaves out curl credentials in docs aimed at local or placeholder hosts, not at real ones", () => {
    const curl = (Match: string, file = "docs/rest-api.md", context?: string) =>
      notASecret({ ...leak, RuleID: "curl-auth-header", Match, Secret: "nbt_4F9DAouzURLb" }, file, Date.now(), context);
    // NetBox: the URL is on the next line, after a `\` continuation.
    const netbox = 'curl -H "Authorization: Bearer nbt_4F9DAouzURLb" \\\n-H "Accept: application/json" \\\nhttps://netbox/api/dcim/sites/';
    expect(curl('curl -H "Authorization: Bearer nbt_4F9DAouzURLb"', "docs/rest-api.md", netbox)).toBe("documentation");
    expect(curl('curl -u "admin:P@88w0rd" http://localhost:8090/api/v1alpha1/users')).toBe("documentation");
    expect(curl("curl -u verify-user:'<password>' .../users/-")).toBe("documentation");
    expect(curl('curl -H "Authorization: Bearer $API_TOKEN" https://api.example.com/v1')).toBe("documentation");
    // A token sent to a real host in a README is a leak; the same command in code is too.
    expect(curl('curl -H "Authorization: Bearer nbt_4F9DAouzURLb" https://netbox.acme-corp.com/api/')).toBeUndefined();
    expect(curl('curl -u "admin:P@88w0rd" http://localhost:8090/api/users', "scripts/seed.sh")).toBeUndefined();
  });

  it("leaves out JWTs pasted into documentation, not into code or config", () => {
    const token = ["eyJhbGciOiJIUzI1NiJ9", Buffer.from('{"sub":"x"}').toString("base64url"), "sig"].join(".");
    expect(notASecret({ ...leak, RuleID: "jwt", Secret: token }, "docs/JWT_libraries.adoc")).toBe("documentation");
    expect(notASecret({ ...leak, RuleID: "jwt", Secret: token }, "src/auth.ts")).toBeUndefined();
  });

  it("rates Stripe test-mode keys low", () => {
    const key = ["rk", "test", "51Hx9aBcDeFgHiJkLmNoPqRsTuV"].join("_");
    const [f] = normalizeGitleaks(ROOT, [{ ...leak, RuleID: "stripe-access-token", Secret: key, Match: key }]);
    expect(f?.severity).toBe("low");
  });

  it("fingerprints on the secret, not its line", () => {
    const [a] = normalizeGitleaks(ROOT, [leak]);
    const [b] = normalizeGitleaks(ROOT, [{ ...leak, StartLine: 80, EndLine: 80 }]);
    expect(a?.id).toBe(b?.id);
  });
});

describe("chunkTargets", () => {
  it("keeps a short list in one run", () => expect(chunkTargets(["a.java", "b.java"])).toEqual([["a.java", "b.java"]]));
  it("splits a long list without losing or reordering a file", () => {
    const files = Array.from({ length: 50 }, (_, i) => `src/main/java/File${i}.java`);
    const chunks = chunkTargets(files, 200);
    expect(chunks.length).toBeGreaterThan(1);
    expect(chunks.flat()).toEqual(files);
    for (const c of chunks) expect(c.join(" ").length).toBeLessThan(200);
  });
  it("still runs a single path longer than the limit", () => expect(chunkTargets(["x".repeat(300)], 200)).toEqual([["x".repeat(300)]]));
});

describe("parseReport", () => {
  it("reads a report", () => expect(parseReport('{"results":[],"errors":[]}')).toEqual({ results: [], errors: [] }));
  // An empty or cut-off report must be a failure (retried, then reported), never "no findings".
  it("rejects empty output", () => expect(parseReport("")).toBeUndefined());
  it("rejects a report cut short", () => expect(parseReport('{"results":[{"check_id":')).toBeUndefined());
  it("rejects JSON that is not a report", () => expect(parseReport('{"error":"oom"}')).toBeUndefined());
});
