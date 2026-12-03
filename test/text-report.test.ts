import { describe, expect, it } from "vitest";
import type { Finding } from "../src/core/finding.js";
import { toText } from "../src/report/text.js";
import type { ScanResult } from "../src/scan.js";

const finding = (over: Partial<Finding>): Finding =>
  ({
    ruleId: "r",
    engine: "opengrep",
    category: "code",
    severity: "medium",
    confidence: "medium",
    title: "Maybe XSS",
    message: "m",
    cwe: [],
    location: { path: "a.js", startLine: 1 },
    ...over,
  }) as Finding;

const result = (findings: Finding[]): ScanResult => ({ findings, engines: [], warnings: [], ignores: [] }) as unknown as ScanResult;

describe("text report: less certain code findings", () => {
  const findings = [
    finding({}),
    finding({ location: { path: "b.js", startLine: 2 } }),
    finding({ title: "Sure SQL", confidence: "high" }),
    finding({ title: "Urgent one", severity: "high" }),
    finding({ title: "A leaked key", category: "secret" }),
  ];

  it("counts them by type and lists everything else", () => {
    const out = toText(result(findings), { color: false, brief: true, failOn: "medium" });
    expect(out).toContain("2 more code findings Hagstone is less sure of");
    expect(out).toMatch(/medium\s+2\s+Maybe XSS/);
    expect(out).not.toContain("b.js:2");
    for (const title of ["Sure SQL", "Urgent one", "A leaked key"]) expect(out).toContain(title);
    expect(out).toContain("2 of these are at or above --fail-on medium");
    expect(out).toContain("5 findings");
  });

  it("lists them all by default", () => {
    const out = toText(result(findings), { color: false });
    expect(out).toContain("b.js:2");
    expect(out).not.toContain("less sure");
  });

  it("never reads as clean when every finding is counted", () => {
    const out = toText(result([finding({})]), { color: false, brief: true });
    expect(out).toContain("1 findings");
    expect(out).not.toContain("No findings");
  });
});
