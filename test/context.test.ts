import { describe, expect, it } from "vitest";
import { applyContext, isDocsPath, isMigrationPath } from "../src/core/context.js";
import { gateSeverity, type Finding } from "../src/core/finding.js";

const finding = (over: Partial<Finding>): Finding => ({
  id: "x",
  category: "code",
  engine: "opengrep",
  ruleId: "js-sql-formatted-query",
  title: "t",
  message: "m",
  severity: "medium",
  location: { path: "src/app.ts", startLine: 1 },
  cwe: [],
  owasp: [],
  ...over,
});

describe("location context", () => {
  it("recognises migration directories, not files that merely mention migrations", () => {
    expect(isMigrationPath("packages/@n8n/db/src/migrations/postgresdb/1646992772331-CreateUser.ts")).toBe(true);
    expect(isMigrationPath("airflow/migrations/versions/0041_rename.py")).toBe(true);
    expect(isMigrationPath("db/migrate/20240101_add_users.rb")).toBe(true);
    expect(isMigrationPath("alembic/versions/abc.py")).toBe(true);
    expect(isMigrationPath("src/services/migrationService.ts")).toBe(false);
    expect(isMigrationPath("migrations.ts")).toBe(false);
    expect(isMigrationPath("packages/drizzle/src/sqlite/predefinedMigrations/localize-status/index.ts")).toBe(true);
    expect(isMigrationPath("server/src/migration-helpers/component-key-moves.ts")).toBe(true);
    expect(isMigrationPath("packages/medusa/src/migration-scripts/migrate-ids.ts")).toBe(true);
    expect(isMigrationPath("src/services/migrationService/index.ts")).toBe(false);
  });

  it("recognises documentation", () => {
    expect(isDocsPath("docs/guides/setup.yaml")).toBe(true);
    expect(isDocsPath("providers/slack/README.rst")).toBe(true);
    expect(isDocsPath("src/docsService.ts")).toBe(false);
  });

  it("lowers formatted SQL in a migration one level and says why, keeping the gate at the original", () => {
    const f = finding({ location: { path: "src/migrations/1700-Init.ts", startLine: 3 } });
    applyContext([f]);
    expect(f.severity).toBe("low");
    expect(f.lowered?.originalSeverity).toBe("medium");
    expect(f.lowered?.reason).toMatch(/migration/);
    expect(gateSeverity(f)).toBe("medium");
    expect(gateSeverity(f, true)).toBe("medium");
  });

  it("never lowers a traced injection (request → query) in a migration", () => {
    const f = finding({ ruleId: "js-sql-injection", severity: "high", location: { path: "src/migrations/x.ts", startLine: 1 } });
    applyContext([f]);
    expect(f.severity).toBe("high");
    expect(f.lowered).toBeUndefined();
  });

  it("lowers secrets in docs and tests, not in app code", () => {
    const docs = finding({ category: "secret", engine: "gitleaks", ruleId: "slack-bot-token", severity: "high", location: { path: "docs/slack.rst", startLine: 1 } });
    const test = finding({ category: "secret", engine: "gitleaks", ruleId: "aws-access-token", severity: "high", scope: "test", location: { path: "test/aws.test.ts", startLine: 1 } });
    const app = finding({ category: "secret", engine: "gitleaks", ruleId: "aws-access-token", severity: "high", location: { path: "src/config.ts", startLine: 1 } });
    applyContext([docs, test, app]);
    expect([docs.severity, test.severity, app.severity]).toEqual(["medium", "medium", "high"]);
    expect(app.lowered).toBeUndefined();
  });

  it("lowers secrets in CI and test configuration and in placeholder text", () => {
    const sec = (path: string, snippet = "KEY: ****") =>
      finding({ category: "secret", engine: "gitleaks", ruleId: "generic-api-key", severity: "medium", location: { path, startLine: 1, snippet } });
    const ci = sec(".ci/compose.ci.yaml");
    const envTest = sec(".env.test");
    const placeholder = sec("src/ApiKey.vue", 'placeholder="sk_l****"');
    const app = sec("src/config.ts");
    const github = sec("src/github/client.ts");
    applyContext([ci, envTest, placeholder, app, github]);
    expect([ci, envTest, placeholder, app, github].map((f) => f.severity)).toEqual(["low", "low", "low", "medium", "medium"]);
    expect(placeholder.lowered?.reason).toMatch(/placeholder/);
  });

  it("applies once", () => {
    const f = finding({ location: { path: "migrations/a.py", startLine: 1 }, ruleId: "py-sql-formatted-query" });
    applyContext([f]);
    applyContext([f]);
    expect(f.severity).toBe("low");
  });
});

describe("pathScope test directories", () => {
  it("recognises tests-next/ and *-test-utils/ but not words that merely contain 'test'", async () => {
    const { pathScope } = await import("../src/core/scope.js");
    expect(pathScope("tests-next/shared/test-plugin/lib/sqlite-snapshot.js")).toBe("test");
    expect(pathScope("packages/@n8n/backend-test-utils/src/test-db.ts")).toBe("test");
    expect(pathScope("e2e-tests/login.ts")).toBe("test");
    expect(pathScope("src/contest/results.ts")).toBe("prod");
    expect(pathScope("src/latest/index.ts")).toBe("prod");
    expect(pathScope("packages/attestation/index.ts")).toBe("prod");
  });
});
