import { describe, expect, it } from "vitest";
import type { Finding } from "../src/core/finding.js";
import { pathScope } from "../src/core/scope.js";
import { hiddenByScope, splitDevOnly } from "../src/scan.js";

describe("pathScope", () => {
  it("doesn't take a word that merely starts with mock for test data", () => {
    expect(pathScope("src/mockingbird/index.ts")).toBe("prod");
  });

  it("recognises JS and Python tests", () => {
    for (const p of ["src/a.test.ts", "__tests__/x.js", "tests/test_api.py", "pkg/api_test.py", "conftest.py", "src/jobs/at-import/engine/mockResponses/initialize.ts", "api/mock-data/users.json"]) {
      expect(pathScope(p), p).toBe("test");
    }
  });

  it("recognises Java and Kotlin tests by directory and class name", () => {
    for (const p of [
      "src/test/java/com/acme/UserServiceTest.java",
      "app/src/main/java/com/acme/OrderControllerTests.java",
      "core/OrderRepositoryIT.java",
      "core/TestFixtures.java",
      "core/PaymentTest.kt",
    ]) {
      expect(pathScope(p), p).toBe("test");
    }
  });

  it("doesn't mistake ordinary class names for tests", () => {
    for (const p of ["src/main/java/com/acme/Contest.java", "src/main/java/com/acme/Latest.java", "src/main/java/com/acme/AUDIT.java", "src/main/java/com/acme/Testimonial.java"]) {
      expect(pathScope(p), p).toBe("prod");
    }
  });

  it("reads JVM package directories as package names, not layout", () => {
    expect(pathScope("src/main/java/com/example/shop/OrderController.java")).toBe("prod");
    expect(pathScope("app/src/main/kotlin/org/acme/test/Fixtures.kt")).toBe("prod");
    expect(pathScope("src/test/java/com/example/shop/OrderControllerTest.java")).toBe("test");
    expect(pathScope("src/test/java/com/example/shop/Helpers.java")).toBe("test");
    expect(pathScope("examples/demo/src/main/java/com/acme/App.java")).toBe("example");
  });

  it("puts examples apart", () => {
    expect(pathScope("examples/spring/App.java")).toBe("example");
  });
});

describe("pathScope: setup files, dev environments and build scripts", () => {
  it("treats test setup files as tests", () => {
    for (const p of ["setupTests.ts", "src/setupTests.js", "vitest.setup.ts", "jest.setup.js", "test-setup.ts"]) expect(pathScope(p), p).toBe("test");
    expect(pathScope("src/setup.ts")).toBe("prod");
  });

  it("treats dev containers, sandboxes, CI and agent folders as tooling", () => {
    for (const p of [".devcontainer/Dockerfile", ".codesandbox/Dockerfile", ".claude/skills/x/scripts/drive.mjs", ".github/actions/a/index.js"])
      expect(pathScope(p), p).toBe("tooling");
  });

  it("treats a scripts folder one level down as tooling, but not inside a source tree", () => {
    expect(pathScope("server/scripts/release.js")).toBe("tooling");
    expect(pathScope("backend/tools/seed.py")).toBe("tooling");
    expect(pathScope("src/scripts/loader.ts")).toBe("prod");
    expect(pathScope("app/tools/page.tsx")).toBe("prod");
  });

  it("treats root build scripts as tooling, not same-named app modules", () => {
    expect(pathScope("build.js")).toBe("tooling");
    expect(pathScope("packages/web/release.mjs")).toBe("tooling");
    expect(pathScope("server/build.js")).toBe("prod");
  });
});

describe("hiddenByScope: secrets", () => {
  const secret = (ruleId: string, scope?: "test" | "example" | "tooling") =>
    ({ category: "secret", engine: "gitleaks", ruleId, ...(scope ? { scope } : {}) }) as unknown as Finding;
  it("hides generic matches, private keys and JWTs in test fixtures, never provider-format keys", () => {
    expect(hiddenByScope(secret("jwt", "test"))).toBe(true);
    expect(hiddenByScope(secret("generic-api-key", "test"))).toBe(true);
    expect(hiddenByScope(secret("private-key", "test"))).toBe(true);
    expect(hiddenByScope(secret("aws-access-token", "test"))).toBe(false);
    expect(hiddenByScope(secret("generic-api-key"))).toBe(false);
  });
});

describe("splitDevOnly", () => {
  const dep = (status?: "reachable" | "dev-only" | "unreachable" | "unknown") =>
    ({ category: "dependency", engine: "osv-scanner", ruleId: "vulnerable-dependency", ...(status ? { reachability: { status, reason: "" } } : {}) }) as unknown as Finding;
  it("hides dev-only dependencies only, and keeps everything when asked", () => {
    const shipped = dep("dev-only");
    shipped.reachability!.installedInProduction = true;
    const all = [dep("reachable"), dep("dev-only"), dep("unreachable"), dep("unknown"), dep(), shipped];
    const { shown, hidden } = splitDevOnly(all, false);
    expect(hidden).toEqual([all[1]]);
    // A production dependency only tooling uses still ships: it stays listed.
    expect(shown).toContain(shipped);
    expect(shown).toHaveLength(5);
    expect(splitDevOnly(all, true)).toEqual({ shown: all, hidden: [] });
  });
});
