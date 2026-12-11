import { gateSeverity, severityAtLeast, SEVERITY_ORDER, type Finding, type Severity } from "../core/finding.js";
import { sanitizeForTerminal as safe } from "../core/sanitize.js";
import type { ScanResult } from "../scan.js";

const COLOR: Record<Severity, string> = {
  critical: "\x1b[1;35m",
  high: "\x1b[1;31m",
  medium: "\x1b[33m",
  low: "\x1b[36m",
  info: "\x1b[2m",
};
const DIM = "\x1b[2m";
const BOLD = "\x1b[1m";
const RESET = "\x1b[0m";

/** What each engine checks, for the "scan incomplete" line. */
const ENGINE_CHECKS: Record<string, string> = {
  opengrep: "your code",
  "osv-scanner": "known-vulnerable dependencies",
  grype: "known-vulnerable packages",
  gitleaks: "secrets",
  pkgrisk: "risky or look-alike packages",
  trivy: "infrastructure and container config",
  syft: "licenses",
};

/** Shorten to `max` characters at a word boundary, marking the cut. */
function clip(s: string, max: number): string {
  if (s.length <= max) return s;
  const cut = s.slice(0, max - 1);
  const space = cut.lastIndexOf(" ");
  return `${(space > max * 0.6 ? cut.slice(0, space) : cut).replace(/[\s.,;:]+$/, "")}…`;
}

/**
 * Medium and lower code findings from rules that are right less often. With `--brief`, the text
 * report counts them instead of listing each one. Critical and high findings are always listed whatever the confidence
 * (missing auth checks and SSRF are medium-confidence rules), as are ones that came back.
 * Only the text report does this: JSON, SARIF and the exit code cover every finding.
 */
function lessSure(f: Finding): boolean {
  return f.category === "code" && f.confidence !== undefined && f.confidence !== "high" && !severityAtLeast(f.severity, "high") && !f.resurfaced;
}

export interface TextOptions {
  color: boolean;
  /** Count the less certain medium and low code findings by type instead of listing them. */
  brief?: boolean;
  /** The `--fail-on` threshold, to say when a counted finding is why the scan fails. */
  failOn?: Severity | "none";
  trustReachability?: boolean;
}

export function toText(result: ScanResult, opts: TextOptions): string {
  const c = (code: string, s: string) => (opts.color ? `${code}${s}${RESET}` : s);
  const lines: string[] = [];

  // Vulnerable packages only tests or dev tooling use are folded into one summary line each.
  const devOnly = (f: ScanResult["findings"][number]) => f.category === "dependency" && f.reachability?.status === "dev-only";
  const folded = result.findings.filter(devOnly);

  // Every string from a finding is untrusted (it can come from the scanned code).
  const counted = opts.brief ? result.findings.filter(lessSure) : [];
  const skip = new Set(counted);
  for (const f of result.findings) {
    if (devOnly(f) || skip.has(f)) continue;
    const where = safe(`${f.location.path}:${f.location.startLine}`);
    lines.push(`${c(COLOR[f.severity], f.severity.toUpperCase().padEnd(8))} ${c(BOLD, safe(f.title))}`);
    lines.push(`         ${where}  ${c(DIM, safe(`${f.engine}/${f.ruleId}${f.cwe.length ? "  " + f.cwe.join(",") : ""}`))}`);
    if (f.location.snippet) lines.push(`         ${c(DIM, "│")} ${safe(f.location.snippet).split("\n")[0]?.slice(0, 160)}`);
    if (f.dataflow && f.dataflow.length > 1) {
      // A step in another file (a cross-file flow) names its file, so the reader can follow it.
      const at = (s: { path: string; line: number }) => (s.path === f.location.path ? `L${s.line}` : `${s.path}:${s.line}`);
      const path = f.dataflow.map((s) => `${(s.snippet ?? "?").trim()} (${at(s)})`).join(" → ");
      lines.push(`         ${c(DIM, "flow:")} ${safe(path).replace(/\n/g, " ").slice(0, 200)}`);
    }
    if (f.reachability) {
      const r = f.reachability;
      const tag = r.status === "reachable" ? c(COLOR.high, "reachable") : r.status === "unknown" ? "unknown" : c(DIM, r.status);
      const was = r.originalSeverity ? c(DIM, ` (was ${r.originalSeverity})`) : "";
      lines.push(`         ${c(DIM, "reach:")} ${tag}${was}  ${c(DIM, clip(safe(r.reason), 220))}`);
    }
    if (f.lowered) lines.push(`         ${c(DIM, "lowered:")} ${c(DIM, `(was ${f.lowered.originalSeverity})`)}  ${c(DIM, clip(safe(f.lowered.reason), 220))}`);
    if (f.resurfaced) lines.push(`         ${c(COLOR.medium, "back:")} ${safe(f.resurfaced).slice(0, 200)}`);
    lines.push(`         ${clip(safe(f.message).split("\n")[0] ?? "", 260)}`);
    lines.push("");
  }

  if (folded.length) {
    lines.push(c(BOLD, `${folded.length} vulnerable ${folded.length === 1 ? "package is" : "packages are"} only used by tests or dev tooling`) + c(DIM, " (severity lowered one level; --format json for details):"));
    for (const f of folded) {
      const d = f.dependency!;
      const fix = d.fixedVersions[0] ? ` → ${d.fixedVersions[0]}` : "";
      lines.push(`         ${c(COLOR[f.severity], f.severity.padEnd(8))} ${safe(`${d.name} ${d.version}${fix}`)}  ${c(DIM, safe(f.location.path))}`);
    }
    lines.push("");
  }

  if (counted.length) {
    const one = counted.length === 1;
    lines.push(c(BOLD, `${counted.length} more code ${one ? "finding" : "findings"} Hagstone is less sure of`) + c(DIM, " (run without --brief to list them):"));
    const groups = new Map<string, Finding[]>();
    for (const f of counted) groups.set(`${f.severity}\0${f.title}`, [...(groups.get(`${f.severity}\0${f.title}`) ?? []), f]);
    const order = (g: Finding[]) => SEVERITY_ORDER.indexOf(g[0]!.severity);
    for (const group of [...groups.values()].sort((a, b) => order(a) - order(b) || b.length - a.length)) {
      const f = group[0]!;
      lines.push(`         ${c(COLOR[f.severity], f.severity.padEnd(8))} ${String(group.length).padStart(4)}  ${safe(f.title)}`);
    }
    const failOn = opts.failOn;
    const gating = failOn && failOn !== "none" ? counted.filter((f) => severityAtLeast(gateSeverity(f, opts.trustReachability), failOn)).length : 0;
    if (gating) lines.push(`         ${c(COLOR.high, `${gating} of these ${gating === 1 ? "is" : "are"} at or above --fail-on ${failOn}, so ${gating === 1 ? "it fails" : "they fail"} the scan.`)}`);
    lines.push("");
  }

  const counts = SEVERITY_ORDER.map((s) => [s, result.findings.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => c(COLOR[s], `${n} ${s}`));
  // A failed engine means part of the project was not checked. Say so first, and never print a bare
  // "No findings." that reads as "clean".
  const failed = result.engines.filter((e) => !e.ok);
  if (failed.length) {
    const what = failed.map((e) => `${e.engine} (${ENGINE_CHECKS[e.engine] ?? "its checks"})`).join(", ");
    lines.push(c(COLOR.high, c(BOLD, `Scan incomplete: ${what} failed, so ${failed.length === 1 ? "that part was" : "those parts were"} not checked. Re-run the scan; see the warnings below.`)));
  }
  // Files an engine started but could not finish: some checks never ran there. Said up front, like a failure.
  for (const e of result.engines) {
    if (!e.ok || !e.partial?.length) continue;
    const n = e.partial.length;
    const list = e.partial.slice(0, 5).map((p) => safe(p)).join(", ");
    lines.push(
      c(COLOR.medium, c(BOLD, `Partly checked: ${e.engine} ran out of time on ${n} ${n === 1 ? "file" : "files"}, so not every check ran on ${n === 1 ? "it" : "them"}: `)) +
        c(COLOR.medium, `${list}${n > 5 ? ` and ${n - 5} more (--format json lists all)` : ""}`),
    );
  }
  // Seen but not checked (e.g. dependency versions set by a parent POM): never silent.
  for (const e of result.engines) {
    for (const u of e.ok ? (e.unchecked ?? []) : []) lines.push(c(COLOR.medium, c(BOLD, "Not checked: ")) + c(COLOR.medium, safe(u)));
  }
  lines.push(
    result.findings.length
      ? `${c(BOLD, `${result.findings.length} findings`)}: ${counts.join(", ")}`
      : c(BOLD, failed.length || result.engines.some((e) => e.partial?.length || e.unchecked?.length) ? "No findings from the checks that ran." : "No findings."),
  );
  lines.push(
    c(DIM, result.engines.map((e) => `${e.engine} ${e.ok ? `${e.findings} in ${e.ms}ms${e.partial?.length ? ` (${e.partial.length} partly checked)` : ""}` : "FAILED"}`).join(" · ")),
  );
  if (result.hiddenInTests)
    lines.push(c(DIM, `${result.hiddenInTests} finding${result.hiddenInTests === 1 ? "" : "s"} in test, example or dev-script code not shown (--include-tests to show)`));
  if (result.hiddenDevDeps)
    lines.push(c(DIM, `${result.hiddenDevDeps} vulnerable package${result.hiddenDevDeps === 1 ? "" : "s"} used only by tests, build tools or dev dependencies not shown (--include-dev-deps to show)`));
  if (result.hiddenGitignored)
    lines.push(c(DIM, `${result.hiddenGitignored} finding${result.hiddenGitignored === 1 ? "" : "s"} in gitignored, untracked files not shown; they are never committed (--include-gitignored to show)`));
  const b = result.baseline;
  if (b && (b.baselined || b.suppressed)) {
    const parts = [b.baselined ? `${b.baselined} baselined` : "", b.suppressed ? `${b.suppressed} suppressed (false positive / accepted risk)` : ""].filter(Boolean);
    lines.push(c(DIM, `${parts.join(", ")} not shown, from ${safe(b.file)} (--no-baseline to show)`));
  }
  if (b?.resurfaced) lines.push(c(COLOR.medium, `${b.resurfaced} finding${b.resurfaced === 1 ? "" : "s"} from ${safe(b.file)} came back (expired, new advisory, or got worse)`));
  if (result.ignores.length) lines.push(c(DIM, `excluded by .hagstoneignore: ${safe(result.ignores.join(", ")).slice(0, 300)}`));
  for (const w of result.warnings) lines.push(c(COLOR.medium, `warning: ${safe(w)}`));
  return lines.join("\n");
}
