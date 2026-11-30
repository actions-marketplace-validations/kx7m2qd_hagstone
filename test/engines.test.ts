import { describe, expect, it } from "vitest";
import { normalizeGitleaks, notASecret, type GitleaksLeak } from "../src/engines/gitleaks.js";
import { INTRAFILE_RULE_DIRS, normalizeOpengrep, ruleIdOf, rulePasses, type OgOutput } from "../src/engines/opengrep.js";
import { normalizeOsv, severityFromScore, type OsvOutput } from "../src/engines/osv.js";

const ROOT = "/repo";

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
