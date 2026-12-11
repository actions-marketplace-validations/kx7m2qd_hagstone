import { describe, expect, it } from "vitest";
import {
  dynSinkPattern,
  functionNameAt,
  importedBases,
  isDynRequestRule,
  jsSpecRegex,
  moduleBase,
  paramPosition,
  pyContext,
  pyModules,
  replaceSection,
  sourceLabels,
  type DynSummary,
} from "../src/engines/dyn-xfile.js";

const at = (text: string, param: string, nth = 0) => {
  let i = -1;
  for (let k = 0; k <= nth; k++) i = text.indexOf(param, i + 1);
  return i;
};

describe("paramPosition", () => {
  it("counts parameters before the one at the offset", () => {
    const t = "function find(db, name, opts = { a: (1, 2) }) {}";
    expect(paramPosition(t, at(t, "name"))).toMatchObject({ index: 1, keywordOnly: false });
    expect(paramPosition(t, at(t, "opts"))).toMatchObject({ index: 2 });
  });
  it("marks Python keyword-only parameters and skips the bare `*`", () => {
    const t = "async def create(conn, name, *, flag=False):";
    expect(paramPosition(t, at(t, "name"))).toMatchObject({ index: 1, keywordOnly: false });
    expect(paramPosition(t, at(t, "flag"))).toMatchObject({ index: 2, keywordOnly: true });
  });
  it("gives up on rest parameters and destructuring", () => {
    const t = "function f(a, ...rest) {} function g({ x }) {}";
    expect(paramPosition(t, at(t, "rest"))).toBeUndefined();
    expect(paramPosition(t, at(t, "x"))).toBeUndefined();
  });
});

describe("functionNameAt", () => {
  const name = (t: string) => functionNameAt(t, t.indexOf("("));
  it("reads declarations, assignments, members and methods", () => {
    expect(name("export async function findOrders(a) {}")).toBe("findOrders");
    expect(name("const findOrders = async (a) => {}")).toBe("findOrders");
    expect(name("this.getByUserIdAndThreshold = (userId) => {}")).toBe("getByUserIdAndThreshold");
    expect(name("module.exports.run = function (a) {}")).toBe("run");
    expect(name("  m4: async (o) => o,")).toBe("m4");
    expect(name("  static async create(conn, name) {")).toBe("create");
    expect(name("    def create(conn, name):")).toBe("create");
  });
  it("is not fooled by control flow", () => {
    expect(name("  if (x) {")).toBeUndefined();
    expect(name("  for (const a of b) {")).toBeUndefined();
  });
});

describe("pyContext", () => {
  const src = ["class Student:", "    @staticmethod", "    def create(conn, name):", "        pass", "", "    def save(self, x):", "        def inner(y):", "            pass", "def top(a):", "    pass"].join("\n");
  it("tells functions, static methods, methods and nested functions apart", () => {
    expect(pyContext(src, 3)).toEqual({ cls: "Student", kind: "static" });
    expect(pyContext(src, 6)).toEqual({ cls: "Student", kind: "method" });
    expect(pyContext(src, 7)).toBe("nested");
    expect(pyContext(src, 9)).toEqual({ kind: "function" });
  });
});

describe("module names", () => {
  it("derives Python module paths and the base name importers use", () => {
    expect(pyModules("sqli/dao/student.py")).toEqual(["sqli.dao.student", "dao.student", "student"]);
    expect(pyModules("app/repo/__init__.py")).toEqual(["app.repo", "repo"]);
    expect(moduleBase("src/db/index.ts")).toBe("db");
    expect(moduleBase("lib/db.js")).toBe("db");
  });
  it("matches relative and alias import specifiers, not npm packages", () => {
    const re = new RegExp(jsSpecRegex("src/db/orders.js"));
    for (const ok of ["./orders", "../db/orders", "./db/orders.js", "@/db/orders"]) expect(re.test(ok)).toBe(true);
    for (const no of ["orders", "@acme/orders", "./orders-v2"]) expect(re.test(no)).toBe(false);
    expect(new RegExp(jsSpecRegex("lib/db/index.ts")).test("../lib/db")).toBe(true);
  });
  it("lists the modules a file imports", () => {
    const js = `import x from "./lib/db"; const y = require('../users/index.js'); import z from "lodash";`;
    expect([...importedBases("javascript", js)].sort()).toEqual(["db", "users"]);
    const py = "from sqli.dao.student import Student\nfrom . import course\nimport app.util as u\n";
    expect([...importedBases("python", py)]).toEqual(expect.arrayContaining(["student", "Student", "course", "util"]));
  });
});

describe("rule text", () => {
  const rule = (sources: string, extra = "") => `rules:
  - id: r
    languages: [javascript]
    message: m
    metadata:
      confidence: high
${extra}    mode: taint
    pattern-sources:
${sources}    pattern-sinks:
      - pattern: sink($X)
`;
  const req = "      - pattern: $REQ.query\n";
  it("joins request taint rules unless they opt out", () => {
    expect(isDynRequestRule(rule(req))).toBe(true);
    expect(isDynRequestRule(rule(req, "      xfile: false\n"))).toBe(false);
    expect(isDynRequestRule(rule("      - pattern: llm.output\n"))).toBe(false);
  });
  it("finds source labels", () => {
    expect(sourceLabels(rule(`      - label: OBJ\n        pattern: $REQ.body\n      - label: STR\n        pattern: $REQ.query\n`))).toEqual(["OBJ", "STR"]);
    expect(sourceLabels(rule(req))).toEqual([]);
  });
  it("replaces one section and keeps the rest", () => {
    const out = replaceSection(rule(req), "pattern-sources", "      - pattern: other\n");
    expect(out).toContain("    pattern-sources:\n      - pattern: other\n    pattern-sinks:\n      - pattern: sink($X)\n");
  });
});

describe("dynSinkPattern", () => {
  const base: DynSummary = { id: 0, rule: "js-sql-injection", file: "src/db/orders.js", name: "findOrders", kind: "function", index: 1, param: "status", inner: { path: "src/db/orders.js", start: { line: 6, col: 3 }, end: { line: 6, col: 40 } } };
  it("ties JS calls to the import of the defining module and groups names", () => {
    const text = dynSinkPattern("javascript", 7, [base, { ...base, name: "archiveDir" }]);
    expect(text).toContain("$XV.$XF7($XA0, $XARG, ...)");
    expect(text).toContain('$XV = require("$XSPEC");');
    expect(text).toContain("regex: ^(?:findOrders|archiveDir)$");
  });
  it("adds `requires` for a labelled summary", () => {
    expect(dynSinkPattern("javascript", 0, [{ ...base, label: "OBJ" }])).toMatch(/^ {6}- requires: OBJ\n {8}patterns:\n/);
  });
  it("matches Python calls by module path, relative import and keyword", () => {
    const text = dynSinkPattern("python", 3, [{ ...base, file: "sqli/dao/student.py", name: "create", cls: "Student", kind: "static", param: "name", index: 1 }]);
    expect(text).toContain("sqli.dao.student.Student.$XF3($XA0, $XARG, ...)");
    expect(text).toContain("$XV.$XF3(..., name=$XARG, ...)");
    expect(text).toContain("regex: ^Student$");
  });
});
