import { UNMAINTAINED_DEPENDENCY, VULNERABLE_DEPENDENCY, type Finding, type Severity } from "../core/finding.js";
import { TOOL_NAME, TOOL_URI, TOOL_VERSION } from "../version.js";
import type { ScanResult } from "../scan.js";

const LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

/** GitHub code scanning reads this to bucket alerts into critical/high/medium/low. */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
  info: "0.0",
};

function ruleKey(f: Finding): string {
  return `${f.engine}/${f.ruleId}`;
}

export function toSarif(result: ScanResult): object {
  const rules = new Map<string, Finding>();
  for (const f of result.findings) if (!rules.has(ruleKey(f))) rules.set(ruleKey(f), f);
  const ruleIndex = new Map([...rules.keys()].map((k, i) => [k, i]));

  const notChecked = result.engines.flatMap((e) => (e.ok ? (e.unchecked ?? []) : []));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: TOOL_URI,
            rules: [...rules.entries()].map(([key, f]) => ({
              id: key,
              name: f.ruleId,
              // One rule covers every vulnerable package, so its text can't be any one finding's title.
              shortDescription: {
                text:
                  f.ruleId === VULNERABLE_DEPENDENCY
                    ? "Dependency with known vulnerabilities"
                    : f.ruleId === UNMAINTAINED_DEPENDENCY
                      ? "Dependency no longer maintained"
                      : f.title,
              },
              fullDescription: {
                text:
                  f.ruleId === VULNERABLE_DEPENDENCY
                    ? "A package version the project installs has published security advisories. Each result lists them and the lowest version that fixes them all."
                    : f.ruleId === UNMAINTAINED_DEPENDENCY
                      ? "A package the project installs is marked unmaintained by its advisory database. No known vulnerability, but future ones won't be fixed."
                      : f.category === "dependency"
                      ? f.title
                      : f.message,
              },
              defaultConfiguration: { level: LEVEL[f.severity] },
              properties: {
                "security-severity": SECURITY_SEVERITY[f.severity],
                tags: ["security", f.category, ...f.cwe.map((c) => `external/cwe/${c.toLowerCase()}`)],
              },
            })),
          },
        },
        // Findings the baseline hides are left out entirely (GitHub doesn't document SARIF
        // `suppressions`), so their alerts close; the counts go here for the job summary, with
        // what the scan could not check.
        ...(result.baseline || notChecked.length
          ? {
              properties: {
                hagstone: {
                  ...(result.baseline
                    ? {
                        baselined: result.baseline.baselined,
                        suppressed: result.baseline.suppressed,
                        resurfaced: result.baseline.resurfaced,
                        ...(result.baseline.stale ? { stale: result.baseline.stale.length } : {}),
                      }
                    : {}),
                  ...(notChecked.length ? { notChecked } : {}),
                },
              },
            }
          : {}),
        results: result.findings.map((f) => ({
          ruleId: ruleKey(f),
          ruleIndex: ruleIndex.get(ruleKey(f)),
          level: LEVEL[f.severity],
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.location.path, uriBaseId: "%SRCROOT%" },
                region: {
                  startLine: f.location.startLine,
                  ...(f.location.endLine ? { endLine: f.location.endLine } : {}),
                  ...(f.location.startColumn ? { startColumn: f.location.startColumn } : {}),
                },
              },
            },
          ],
          partialFingerprints: { [`${TOOL_NAME}/v1`]: f.id },
          // Findings sharing a rule can differ in severity (reachability lowers it per finding).
          properties: {
            severity: f.severity,
            ...(f.resurfaced ? { resurfaced: f.resurfaced } : {}),
            ...(f.lowered ? { loweredReason: f.lowered.reason, originalSeverity: f.lowered.originalSeverity } : {}),
            ...(f.reachability
              ? {
                  reachability: f.reachability.status,
                  reachabilityReason: f.reachability.reason,
                  ...(f.reachability.originalSeverity ? { originalSeverity: f.reachability.originalSeverity } : {}),
                }
              : {}),
          },
          ...(f.dataflow
            ? {
                codeFlows: [
                  {
                    threadFlows: [
                      {
                        locations: f.dataflow.map((s) => ({
                          location: {
                            physicalLocation: {
                              artifactLocation: { uri: s.path, uriBaseId: "%SRCROOT%" },
                              region: { startLine: s.line },
                            },
                            message: { text: s.snippet ?? "" },
                          },
                        })),
                      },
                    ],
                  },
                ],
              }
            : {}),
        })),
      },
    ],
  };
}
