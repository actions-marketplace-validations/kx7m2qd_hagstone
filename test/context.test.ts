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

describe("calls that only look like database calls", () => {
  const sink = (ruleId: string, snippet: string, flow: string[] = []) => {
    const f = finding({ ruleId, severity: "critical", location: { path: "src/a.js", startLine: 1, snippet }, dataflow: flow.map((s, i) => ({ path: "src/a.js", line: i + 1, snippet: s })) });
    applyContext([f]);
    return f;
  };

  it("lists them as low with the reason, still gating at the original severity", () => {
    for (const [rule, code] of [
      ["js-sql-injection", "const w = await activitypub.helpers.query(handle);"],
      ["js-nosql-injection", "if (!await file.exists(pathToFile)) {"],
      ["js-nosql-injection", "const exists = await posts.exists(pid);"],
      ["js-nosql-injection", "return await db.exists(keys);"],
      ["js-nosql-injection", "new Prometheus(monitor, tags).update(bean, undefined);"],
    ] as const) {
      const f = sink(rule, code);
      expect(f.severity, code).toBe("low");
      expect(f.lowered?.reason).toMatch(/may not be a database call/);
      expect(gateSeverity(f)).toBe("critical");
    }
  });

  it("keeps real database calls at full severity", () => {
    for (const [rule, code] of [
      ["js-sql-injection", "db.query(req.body.sql);"],
      ["js-sql-injection", "await this.dataSource.query(sql);"],
      ["js-sql-injection", "await getPool().query(sql);"],
      ["js-sql-injection", "await prisma.$queryRawUnsafe(sql);"],
      ["js-nosql-injection", "await User.exists(req.body.filter);"],
      ["js-nosql-injection", "await db.users.remove(req.body);"],
      ["js-nosql-injection", "await db.collection('u').count(req.body);"],
      ["js-nosql-injection", "await userModel.update(req.body.filter, patch);"],
      ["js-nosql-injection", "await posts.find(req.body.filter);"],
    ] as const)
      expect(sink(rule, code).severity, code).toBe("critical");
  });

  it("keeps an unusual receiver when the flow carries SQL text", () => {
    expect(sink("js-sql-injection", "store.query(q);", ["const q = 'SELECT * FROM u WHERE id=' + id"]).severity).toBe("critical");
  });
});

describe("redirects to URLs the app names as its own", () => {
  const redirect = (snippet: string) => {
    const f = finding({ ruleId: "py-open-redirect", severity: "medium", location: { path: "app/views.py", startLine: 1, snippet } });
    applyContext([f]);
    return f.severity;
  };
  it("lowers model URL methods, not raw targets", () => {
    expect(redirect("return HttpResponseRedirect(ticket.get_absolute_url())")).toBe("low");
    expect(redirect("return redirect(crawl.admin_change_url)")).toBe("low");
    expect(redirect('return redirect(request.GET.get("next"))')).toBe("medium");
    expect(redirect("return HttpResponseRedirect(return_url)")).toBe("medium");
  });
});

describe("values that are probably not credentials", () => {
  const secret = (path: string) => {
    const f = finding({ category: "secret", engine: "gitleaks", ruleId: "jwt", severity: "high", location: { path, startLine: 1 } });
    applyContext([f]);
    return f.severity;
  };
  it("lowers translation lock files and test data files one level", () => {
    expect(secret("i18n/lock/landing/cs/common.json")).toBe("medium");
    expect(secret("app/gst/data/test_e_invoice.json")).toBe("medium");
    expect(secret("config/locales/en.json")).toBe("high");
    expect(secret("src/latest_keys.json")).toBe("high");
  });
});

describe("hashes that guard nothing", () => {
  it("lowers MD5 in a consistent-hash class, not in a password helper", () => {
    const hash = (path: string) => {
      const f = finding({ ruleId: "java-weak-hash", severity: "medium", location: { path, startLine: 1 } });
      applyContext([f]);
      return f.severity;
    };
    expect(hash("src/main/java/x/ExecutorRouteConsistentHash.java")).toBe("low");
    expect(hash("src/main/java/x/MD5Util.java")).toBe("medium");
  });
});

describe("commands in maintenance scripts", () => {
  it("lowers them one level, not the same code in the app", () => {
    const command = (path: string, ruleId = "js-shell-formatted-command") => {
      const f = finding({ ruleId, severity: "medium", location: { path, startLine: 1 } });
      applyContext([f]);
      return f.severity;
    };
    expect(command("extra/release/merge-pr.mjs")).toBe("low");
    expect(command("extra/rebase-pr.js")).toBe("low");
    expect(command("server/monitor-types/browser.js")).toBe("medium");
    expect(command("src/extra/run.js")).toBe("medium");
    expect(command("extra/server.js", "js-shell-command-injection")).toBe("medium");
  });
});
