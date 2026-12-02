import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { normalizeGitleaks, notASecret, type GitleaksLeak } from "../src/engines/gitleaks.js";
import { isInstalled } from "../src/engines/install.js";
import { scan } from "../src/scan.js";

// Values are built at runtime so this file holds no literal password for any scanner to find.
const pw = (n: number) => ["Qz", "nms", String(n), "v"].join("");
const hit = (RuleID: string, Secret: string, File = "/repo/config/db.php", Match = `$pass = '${Secret}';`): GitleaksLeak => ({
  RuleID, Description: "Database password.", StartLine: 6, EndLine: 6, StartColumn: 1, Match, Secret, File,
});

describe("database password findings", () => {
  it("never puts the raw password into the finding and names the rule's meaning", () => {
    const [f] = normalizeGitleaks("/repo", [hit("php-db-config-password", pw(1))]);
    expect(JSON.stringify(f)).not.toContain(pw(1));
    expect(f).toMatchObject({ title: "Hardcoded database password", severity: "high", confidence: "medium", cwe: ["CWE-798"] });
    expect(normalizeGitleaks("/repo", [hit("db-connect-hardcoded-password", pw(1))])[0]?.confidence).toBe("high");
  });

  it("says when the password is a common default", () => {
    const common = ["wel", "come"].join("");
    expect(normalizeGitleaks("/repo", [hit("db-password-variable", common)])[0]?.message).toMatch(/common default/);
    expect(normalizeGitleaks("/repo", [hit("db-password-variable", pw(2))])[0]?.message).not.toMatch(/common default/);
  });

  it("rates stand-in values from examples low, and says why", () => {
    const [f] = normalizeGitleaks("/repo", [hit("db-connect-hardcoded-password", ["pass", "word"].join(""), "/repo/src/sequelize.ts")]);
    expect(f?.severity).toBe("low");
    expect(f?.message).toMatch(/stand-in from an example/);
  });

  it("rates a password for a container the compose file creates low, and says why", () => {
    const [f] = normalizeGitleaks("/repo", [hit("db-password-config", pw(3), "/repo/docker-compose.yml")]);
    expect(f?.severity).toBe("low");
    expect(f?.message).toMatch(/container this file creates/);
  });

  it("reports one value in several files once, naming the other places, and never counts a line twice", () => {
    const value = pw(4);
    const findings = normalizeGitleaks("/repo", [
      hit("php-db-config-password", value, "/repo/config/db.php"),
      hit("db-connect-hardcoded-password", value, "/repo/config/db.php"),
      hit("db-password-variable", value, "/repo/api/db_connect.php"),
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.location.path).toBe("api/db_connect.php");
    expect(findings[0]?.message).toMatch(/also appears in 1 other place: config\/db\.php:6\./);
  });

  it("leaves out what isn't a password, with a reason", () => {
    const why = (Secret: string, path = "config/db.php", rule = "db-password-config") => notASecret(hit(rule, Secret), path);
    expect(why("yes", "docker-compose.yml")).toMatch(/on\/off setting/);
    expect(why("1", "docker-compose.yml")).toMatch(/on\/off setting/);
    expect(why("(.*?)", "lib/parse.rb", "db-password-variable")).toMatch(/pattern/);
    expect(why("password_here", "wp-config.php")).toBe("placeholder value");
    expect(why("your_db_password")).toBe("placeholder value");
    expect(why("ENC(G6N718UuyPE5bHyWKyuLQSm02auQPUtm)", "application.properties")).toBe("placeholder value");
    expect(why(pw(5), ".github/workflows/ci.yml")).toMatch(/CI service database/);
    expect(why(pw(5), "README.md")).toBe("documentation");
    expect(why(pw(5), "wp-config-sample.php")).toMatch(/template/);
    // Real-looking values in code and config stay.
    expect(why(pw(5))).toBeUndefined();
    expect(why(pw(5), ".env")).toBeUndefined();
    expect(why(pw(5), "docker-compose.yml")).toBeUndefined();
  });
});

const gitleaksReady = await isInstalled("gitleaks");

describe.skipIf(!gitleaksReady)("database password rules (real gitleaks)", () => {
  it("finds literal DB passwords in connect calls, DB-named variables and config, and nothing else", async () => {
    const repo = await mkdtemp(join(tmpdir(), "hagstone-dbpw-"));
    const files: Record<string, string> = {
      // found
      "config/db.php": `<?php\n$host = "127.0.0.1";\n$pass = '${pw(10)}';\n$conn = mysqli_connect("127.0.0.1", "user", "${pw(11)}", "nms");\n`,
      "api/hub_api_db_connect.php": `<?php\n$g_db_pass = "${pw(12)}";\n`,
      "wp-config.php": `<?php\ndefine( 'DB_PASSWORD', '${pw(13)}' );\n`,
      "src/db.js": `const mysql = require("mysql2");\nmodule.exports = mysql.createConnection({\n  host: "db.internal",\n  user: "app",\n  password: "${pw(14)}",\n});\n`,
      "app/db.py": `import psycopg2\nconn = psycopg2.connect(host="db", user="app", password="${pw(15)}")\n`,
      "src/Db.java": `class Db {\n  java.sql.Connection c() throws Exception {\n    return java.sql.DriverManager.getConnection(URL, "app", "${pw(16)}");\n  }\n}\n`,
      ".env": `DB_HOST=db\nDB_PASSWORD=${pw(17)}\n`,
      "src/main/resources/application.properties": `spring.datasource.password=${pw(18)}\n`,
      // not found: values read at run time, interpolation, and a $pass outside a DB file
      "config/database.php": `<?php\n$pass = getenv('DB_PASS');\n$conn = mysqli_connect($host, $user, $pass, $db);\n`,
      "src/pool.js": `const { Pool } = require("pg");\nmodule.exports = new Pool({ user: "app", password: process.env.DB_PASSWORD });\n`,
      "app/settings.py": `import os\nDB_PASSWORD = os.environ["DB_PASSWORD"]\n`,
      ".env.production": "DB_PASSWORD=${DB_PASSWORD}\n",
      "views/login.php": `<?php\n$pass = 'Password';\n`,
      // dropped with a reason
      ".github/workflows/ci.yml": `jobs:\n  t:\n    services:\n      pg:\n        env:\n          POSTGRES_PASSWORD: ${pw(19)}\n`,
      "docker-compose.yml": `services:\n  db:\n    environment:\n      MYSQL_ALLOW_EMPTY_PASSWORD: "yes"\n      POSTGRES_PASSWORD: ${pw(20)}\n`,
    };
    try {
      for (const [name, body] of Object.entries(files)) {
        await mkdir(dirname(join(repo, name)), { recursive: true });
        await writeFile(join(repo, name), body);
      }
      const result = await scan(repo, { autoInstall: false, engines: ["gitleaks"] });
      expect(result.engines.filter((e) => !e.ok).map((e) => `${e.engine}: ${e.error}`)).toEqual([]);
      const db = result.findings.filter((f) => f.title === "Hardcoded database password");
      const where = db.map((f) => `${f.location.path}:${f.location.startLine}`).sort();
      expect(where).toEqual([
        ".env:2",
        "api/hub_api_db_connect.php:2",
        "app/db.py:2",
        "config/db.php:3",
        "config/db.php:4",
        "docker-compose.yml:5",
        "src/Db.java:3",
        "src/db.js:2",
        "src/main/resources/application.properties:1",
        "wp-config.php:2",
      ]);
      expect(db.find((f) => f.location.path === "docker-compose.yml")?.severity).toBe("low");
      expect(result.warnings.join("\n")).toMatch(/CI service database/);
      expect(result.warnings.join("\n")).toMatch(/on\/off setting/);
      expect(JSON.stringify(result)).not.toMatch(/Qznms\d+v/);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  }, 120_000);
});
