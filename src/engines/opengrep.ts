import { closeSync, openSync, readdirSync, readSync, statSync } from "node:fs";
import { rm } from "node:fs/promises";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  collapseOverlaps,
  fingerprint,
  normalizeCode,
  redactStringLiterals,
  type DataflowStep,
  type Finding,
  type Severity,
} from "../core/finding.js";
import { buildDynXfile, type DynLang } from "./dyn-xfile.js";
import { buildJavaXfile, relocate, type OgMetavars } from "./java-xfile.js";
import { packageGate, requiredPackages } from "./package-gate.js";
import { toRelative } from "./paths.js";
import { run } from "./run.js";
import type { EngineOutput } from "./types.js";

export const RULES_DIR = fileURLToPath(new URL("../../rules", import.meta.url));

/**
 * Rule directories (one per language) scanned with `--taint-intrafile`. It follows taint through
 * helper methods in the same file: on the OWASP Benchmark it roughly doubles the Java score, but it
 * lowers Python's (more false positives), so it is chosen per language.
 */
export const INTRAFILE_RULE_DIRS = new Set(["java"]);

/** Split `rules/<lang>/` into the default pass and the intrafile pass. Pure apart from the listing. */
export function rulePasses(rulesDir: string = RULES_DIR): { plain: string[]; intrafile: string[] } {
  const dirs = readdirSync(rulesDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  return {
    plain: dirs.filter((d) => !INTRAFILE_RULE_DIRS.has(d)).map((d) => join(rulesDir, d)),
    intrafile: dirs.filter((d) => INTRAFILE_RULE_DIRS.has(d)).map((d) => join(rulesDir, d)),
  };
}

interface OgPos {
  line: number;
  col: number;
}
interface OgLoc {
  path: string;
  start: OgPos;
  end: OgPos;
}
type OgCliLoc = ["CliLoc", [OgLoc, string]];

interface OgResult {
  check_id: string;
  path: string;
  start: OgPos;
  end: OgPos;
  extra: {
    message: string;
    severity: string;
    lines?: string;
    metadata?: Record<string, unknown>;
    metavars?: OgMetavars;
    dataflow_trace?: {
      taint_source?: OgCliLoc;
      intermediate_vars?: { location: OgLoc; content: string }[];
      taint_sink?: OgCliLoc;
    };
  };
}

export interface OgError {
  type?: string | unknown[];
  level?: string;
  message?: string;
  path?: string;
}

export interface OgOutput {
  results: OgResult[];
  errors: OgError[];
}

/** Rules for hardcoded credentials: their matched code contains the secret itself. */
const CREDENTIAL_CWES = new Set(["CWE-798", "CWE-259", "CWE-321", "CWE-547"]);

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

function mapSeverity(engineSeverity: string, metadata: Record<string, unknown>): Severity {
  const override = metadata["severity"];
  if (typeof override === "string" && SEVERITIES.includes(override as Severity)) return override as Severity;
  if (engineSeverity === "ERROR") return "high";
  if (engineSeverity === "WARNING") return "medium";
  return "low";
}

function asList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String);
  return typeof v === "string" ? [v] : [];
}

/** "CWE-78: Improper Neutralization..." → "CWE-78" */
function cweIds(v: unknown): string[] {
  return asList(v).map((s) => s.match(/CWE-\d+/)?.[0] ?? s);
}

function confidence(v: unknown): Finding["confidence"] {
  const s = String(v ?? "").toLowerCase();
  return s === "high" || s === "medium" || s === "low" ? s : undefined;
}

/** Opengrep prefixes rule ids with the config directory path; our ids contain no dots. */
export function ruleIdOf(checkId: string): string {
  return checkId.split(".").pop() ?? checkId;
}

function dataflow(root: string, r: OgResult, clean: (s: string) => string): DataflowStep[] | undefined {
  const t = r.extra.dataflow_trace;
  if (!t) return undefined;
  const steps: DataflowStep[] = [];
  const push = (loc: OgLoc, snippet: string) => {
    const step = { path: toRelative(root, loc.path), line: loc.start.line, snippet: clean(snippet) };
    const last = steps[steps.length - 1];
    if (last?.path !== step.path || last.line !== step.line || last.snippet !== step.snippet) steps.push(step);
  };
  if (t.taint_source?.[0] === "CliLoc") push(...t.taint_source[1]);
  for (const v of t.intermediate_vars ?? []) push(v.location, v.content);
  if (t.taint_sink?.[0] === "CliLoc") push(...t.taint_sink[1]);
  return steps.length ? steps : undefined;
}

const pos = (p: { line: number; col: number }) => p.line * 1e6 + p.col;
/** True when `outer`'s range strictly contains `inner`'s. */
function contains(outer: { start: { line: number; col: number }; end: { line: number; col: number } }, inner: typeof outer): boolean {
  const [os, oe, is, ie] = [pos(outer.start), pos(outer.end), pos(inner.start), pos(inner.end)];
  return os <= is && ie <= oe && (os !== is || oe !== ie);
}

export function normalizeOpengrep(root: string, out: OgOutput): Finding[] {
  const occurrences = new Map<string, number>();
  // A taint rule reports one result per source reaching the same sink; keep one per range.
  const ranges = new Set<string>();
  const unique = out.results.filter((r) => {
    const key = [r.check_id, r.path, r.start.line, r.start.col, r.end.line, r.end.col].join("\u0000");
    return ranges.has(key) ? false : (ranges.add(key), true);
  });
  // Two sink patterns of one rule can match nested expressions (`return jsonify(x)` and
  // `jsonify(x)`): one issue, so keep only the innermost range.
  const results = unique.filter(
    (r) => !unique.some((o) => o !== r && o.check_id === r.check_id && o.path === r.path && contains(r, o)),
  );
  return results.map((r) => {
    const meta = r.extra.metadata ?? {};
    const ruleId = ruleIdOf(r.check_id);
    const path = toRelative(root, r.path);
    const cwe = cweIds(meta["cwe"]);
    // Never let a hardcoded secret reach the Finding: redact literals in every
    // excerpt, and fingerprint the redacted code so the hash is not an oracle.
    const clean = cwe.some((c) => CREDENTIAL_CWES.has(c)) ? redactStringLiterals : (s: string) => s;
    const lines = r.extra.lines === undefined ? undefined : clean(r.extra.lines);
    const code = normalizeCode(lines ?? "");
    const key = `${ruleId}|${path}|${code}`;
    const n = occurrences.get(key) ?? 0;
    occurrences.set(key, n + 1);
    return {
      id: fingerprint("opengrep", ruleId, path, code, String(n)),
      category: "code",
      engine: "opengrep",
      ruleId,
      title: typeof meta["title"] === "string" ? meta["title"] : ruleId,
      message: r.extra.message.trim(),
      severity: mapSeverity(r.extra.severity, meta),
      confidence: confidence(meta["confidence"]),
      location: {
        path,
        startLine: r.start.line,
        endLine: r.end.line,
        startColumn: r.start.col,
        snippet: lines?.trim(),
      },
      cwe,
      owasp: asList(meta["owasp"]),
      dataflow: dataflow(root, r, clean),
    } satisfies Finding;
  });
}

/**
 * Engine errors about a target file can quote its source, so for those keep only
 * the error type and path. Errors without a path concern our own rules.
 */
export function describeError(root: string, e: OgError): string {
  const type = Array.isArray(e.type) ? String(e.type[0]) : (e.type ?? "error");
  if (e.path) return `opengrep: ${type} in ${toRelative(root, e.path)}`;
  return `opengrep: ${e.message ?? type}`.slice(0, 300);
}

export interface OpengrepOptions {
  /** Rules file or directory, run in one pass. Default: all of `rules/`, split by `rulePasses`. */
  config?: string;
  /** Follow taint through functions in the same file (`--taint-intrafile`). */
  taintIntrafile?: boolean;
  /** `config` is the Java rules: add cross-file summaries (`java-xfile.ts`). On by default for Java. */
  javaCrossFile?: boolean;
  /** `config` is the JavaScript or Python rules: add cross-file summaries (`dyn-xfile.ts`). On by default. */
  crossFile?: boolean;
}

/** Keep each Opengrep command line well under the OS argument limit. */
const MAX_TARGET_CHARS = 100_000;

/** Opengrep reports a file whose rules ran out of time as an error of type `Timeout` on that path. */
export const isTimeout = (e: OgError): boolean => !!e.path && /timeout/i.test(Array.isArray(e.type) ? String(e.type[0]) : (e.type ?? ""));

/** Per-rule, per-file limit (seconds) when re-running files that timed out, and how many to retry. */
const RETRY_TIMEOUT_S = 120;
const MAX_RETRY_FILES = 300;
/** Time limit for the whole retry: Opengrep can deadlock on it, and the first pass is already in hand. */
const RETRY_DEADLINE_MS = 5 * 60_000;
const BUNDLE_BYTES = 500_000;
const MINIFIED_LINE = 1_000;

/**
 * A built or vendored bundle (minified, or very large). Retrying these with a long limit takes many
 * minutes and has hung Opengrep, so they are not retried; they stay reported as partly checked.
 */
export function isBundle(path: string): boolean {
  if (/[.-](?:min|dist|bundle)\.[cm]?js$/i.test(path)) return true;
  // Only JavaScript is shipped as built bundles. A large Python or Java file is hand-written code.
  if (!/\.[cm]?js$/i.test(path)) return false;
  try {
    if (statSync(path).size > BUNDLE_BYTES) return true;
    const head = Buffer.alloc(20_000);
    const fd = openSync(path, "r");
    try {
      const text = head.toString("utf8", 0, readSync(fd, head, 0, head.length, 0));
      return text.split("\n").some((line) => line.length > MINIFIED_LINE);
    } finally {
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

/**
 * Opengrep gives each rule a few seconds per file and skips a file after three rules time out, so a big
 * file on a busy machine can come back partly checked, and which findings survive changes from run to
 * run. Re-run just those files with a long limit and no skip; results from the retry replace the partial
 * ones for those files. A file that still times out stays in `errors` (reported as partly checked).
 */
async function runOnce(bin: string, root: string, ignores: string[], configs: string[], intrafile: boolean, targets?: string[]): Promise<OgOutput> {
  const out = await runTargets(bin, root, ignores, configs, intrafile, targets, []);
  const timedOut = [...new Set(out.errors.filter(isTimeout).map((e) => toRelative(root, e.path!)))];
  const retryable = timedOut.filter((p) => !isBundle(resolve(root, p)));
  if (!retryable.length || retryable.length > MAX_RETRY_FILES) return out;
  let retry: OgOutput;
  try {
    retry = await runTargets(bin, root, ignores, configs, intrafile, retryable, [`--timeout=${RETRY_TIMEOUT_S}`, "--timeout-threshold=0"], RETRY_DEADLINE_MS);
  } catch {
    return out; // The retry is a bonus: keep the first pass (its timeouts still say "partly checked").
  }
  const redone = new Set(retryable);
  const rel = (path: string) => toRelative(root, path);
  return {
    results: [...out.results.filter((r) => !redone.has(rel(r.path))), ...retry.results],
    errors: [...out.errors.filter((e) => !(isTimeout(e) && redone.has(rel(e.path!)))), ...retry.errors],
  };
}

async function runTargets(bin: string, root: string, ignores: string[], configs: string[], intrafile: boolean, targets: string[] | undefined, extra: string[], deadlineMs?: number): Promise<OgOutput> {
  if (targets && !targets.length) return { results: [], errors: [] };
  const chunks = targets ? chunkTargets(targets) : [undefined];
  if (chunks.length === 1) return runChunk(bin, root, ignores, configs, intrafile, chunks[0], extra, deadlineMs);
  // A long target list runs in several processes one after another (Opengrep has no target-list file).
  const out: OgOutput = { results: [], errors: [] };
  for (const chunk of chunks) {
    const part = await runChunk(bin, root, ignores, configs, intrafile, chunk, extra, deadlineMs);
    out.results.push(...part.results);
    out.errors.push(...part.errors);
  }
  return out;
}

/** Split targets into groups whose joined length stays under `MAX_TARGET_CHARS`. Pure. */
export function chunkTargets(targets: string[], max = MAX_TARGET_CHARS): string[][] {
  const chunks: string[][] = [];
  let cur: string[] = [];
  let len = 0;
  for (const t of targets) {
    if (cur.length && len + t.length + 1 > max) (chunks.push(cur), (cur = []), (len = 0));
    cur.push(t);
    len += t.length + 1;
  }
  if (cur.length) chunks.push(cur);
  return chunks;
}

async function runChunk(bin: string, root: string, ignores: string[], configs: string[], intrafile: boolean, targets: string[] | undefined, extra: string[] = [], deadlineMs?: number): Promise<OgOutput> {
  // `--exclude=<p>` (not two argv items) so a pattern can never be read as a flag.
  const excludes = ignores.map((p) => `--exclude=${p.replace(/\/$/, "")}`);
  const args = [
    "scan",
    ...configs.map((c) => `--config=${c}`),
    "--json",
    "--quiet",
    // The scanned repo is untrusted: it must not be able to silence findings with
    // inline `nosemgrep` comments or its own .semgrepignore. Suppression goes
    // through .hagstoneignore only, which every report lists.
    "--disable-nosem",
    "--x-ignore-semgrepignore-files",
    ...(intrafile ? ["--taint-intrafile"] : []),
    ...extra,
    ...excludes,
    "--",
    ...(targets ?? ["."]),
  ];
  // A crash (SIGBUS/SIGSEGV), or an exit with no report at all, has been seen when several multi-core
  // Opengrep runs share a small machine (memory runs out). Retry once on a single core before reporting
  // the engine as failed; never read a missing report as "no findings".
  const single = () => run(bin, ["scan", "--jobs=1", ...args.slice(1)], { cwd: root, timeoutMs: deadlineMs });
  let res = await run(bin, args, { cwd: root, timeoutMs: deadlineMs }).catch((e: Error) => {
    if (!/ crashed \(SIG/.test(e.message)) throw e;
    return single();
  });
  let out = parseReport(res.stdout);
  if (!out) {
    res = await retryWhileUnpacking(single);
    out = parseReport(res.stdout);
  }
  if (!out) {
    const why = res.stderr.trim().slice(0, 500) || (res.stdout.trim() ? "its report could not be read" : "it wrote no report");
    throw new Error(`opengrep exited ${res.code}: ${why}`);
  }
  return out;
}

/**
 * On Windows, Opengrep unpacks itself into a shared folder, and a run that starts while another is
 * unpacking can't write a file there ("failed to open '...' for writing"). Wait for the other to finish.
 */
const UNPACK_CONFLICT = /failed to open [^\n]* for writing/i;
const UNPACK_WAITS_MS = [2_000, 5_000, 10_000];

export async function retryWhileUnpacking<T extends { stdout: string; stderr: string }>(
  attempt: () => Promise<T>,
  wait: (ms: number) => Promise<unknown> = (ms) => new Promise((done) => setTimeout(done, ms)),
): Promise<T> {
  let res = await attempt();
  for (const ms of UNPACK_WAITS_MS) {
    if (parseReport(res.stdout) || !UNPACK_CONFLICT.test(res.stderr)) break;
    await wait(ms);
    res = await attempt();
  }
  return res;
}

/** Opengrep's JSON report, or undefined when the output is missing, cut short or not a report. Pure. */
export function parseReport(stdout: string): OgOutput | undefined {
  if (!stdout.trim().startsWith("{")) return undefined;
  try {
    const out = JSON.parse(stdout) as Partial<OgOutput>;
    return Array.isArray(out.results) ? { results: out.results, errors: out.errors ?? [] } : undefined;
  } catch {
    return undefined;
  }
}

/** The Java pass: summaries first, then the rules with them injected; findings moved to the inner sink. */
async function runJava(bin: string, root: string, ignores: string[], javaDir: string): Promise<OgOutput> {
  const xf = await buildJavaXfile(root, ignores, javaDir, async (dir, targets) => (await runOnce(bin, root, ignores, [dir], true, targets)).results);
  if (!xf) return runOnce(bin, root, ignores, [javaDir], true);
  try {
    const out = await runOnce(bin, root, ignores, [xf.rulesDir], true);
    relocate(out.results, xf.sinks);
    return out;
  } finally {
    await rm(xf.rulesDir, { recursive: true, force: true });
  }
}

const dynLang = (dir: string): DynLang | undefined =>
  dir.endsWith(`${sep}javascript`) ? "javascript" : dir.endsWith(`${sep}python`) ? "python" : undefined;

/**
 * A JavaScript or Python pass with cross-file summaries (`dyn-xfile.ts`). The first summary round runs
 * in the same Opengrep process as the plain rules (one parse per file, and no second heavy process
 * competing for memory); later rounds and the injected-sink pass only touch the files that matter.
 */
async function runDyn(bin: string, root: string, ignores: string[], dir: string, lang: DynLang, intrafile: boolean): Promise<OgOutput> {
  let plain: OgOutput | undefined;
  const xf = await buildDynXfile(root, ignores, dir, lang, async (d, targets) => {
    if (plain) return (await runOnce(bin, root, ignores, [d], intrafile, targets)).results;
    const both = await runOnce(bin, root, ignores, [dir, d], intrafile);
    plain = { results: both.results.filter((r) => !isSummary(r)), errors: both.errors };
    return both.results.filter(isSummary);
  });
  plain ??= await runOnce(bin, root, ignores, [dir], intrafile);
  if (!xf) return plain;
  try {
    const cross = await runOnce(bin, root, ignores, [xf.rulesDir], intrafile, xf.callers);
    relocate(cross.results, xf.resolve);
    // The same rule at the same place once: a sink the plain pass flagged, or several callers of one sink.
    const seen = new Set(plain.results.map(resultKey));
    const extra = cross.results.filter((r) => !seen.has(resultKey(r)) && seen.add(resultKey(r)));
    return { results: [...plain.results, ...extra], errors: [...plain.errors, ...cross.errors] };
  } finally {
    await rm(xf.rulesDir, { recursive: true, force: true });
  }
}

const isSummary = (r: OgResult) => (r.check_id.split(".").pop() ?? "").startsWith("xf-param-");
const resultKey = (r: OgResult) => `${r.check_id.split(".").pop()}|${r.path.replace(/^\.\//, "")}|${r.start.line}`;

export async function runOpengrep(bin: string, root: string, ignores: string[], opts: OpengrepOptions = {}): Promise<EngineOutput> {
  const passes: (() => Promise<OgOutput>)[] = [];
  if (opts.config) {
    const config = opts.config;
    const lang = dynLang(config);
    passes.push(() =>
      opts.javaCrossFile
        ? runJava(bin, root, ignores, config)
        : opts.crossFile && lang
          ? runDyn(bin, root, ignores, config, lang, !!opts.taintIntrafile)
          : runOnce(bin, root, ignores, [config], !!opts.taintIntrafile),
    );
  } else {
    const { plain, intrafile } = rulePasses();
    // JavaScript and Python each get their own pass, so each can carry its cross-file summaries.
    const other = plain.filter((d) => !dynLang(d));
    if (other.length) passes.push(() => runOnce(bin, root, ignores, other, false));
    for (const dir of plain.filter((d) => dynLang(d))) passes.push(() => runDyn(bin, root, ignores, dir, dynLang(dir)!, false));
    for (const dir of intrafile) {
      passes.push(() => (dir.endsWith(`${sep}java`) ? runJava(bin, root, ignores, dir) : runOnce(bin, root, ignores, [dir], true)));
    }
  }
  const outs = await Promise.all(passes.map((p) => p()));
  const gated = gateByPackage(root, outs);
  const findings = outs.flatMap((out) => normalizeOpengrep(root, out));
  // Files still timing out after the retry are listed once, as partly checked, instead of one warning each.
  const errors = outs.flatMap((out) => out.errors);
  const partial = [...new Set(errors.filter(isTimeout).map((e) => toRelative(root, e.path!)))].sort();
  const warnings = [...new Set(errors.filter((e) => !isTimeout(e)).map((e) => describeError(root, e)))];
  if (partial.length) {
    warnings.unshift(
      `opengrep: ${partial.length} ${partial.length === 1 ? "file was" : "files were"} only partly checked (rules ran out of time on ${partial.length === 1 ? "it" : "them"}, after a retry where one could help; large or minified bundles aren't retried): ${partial.slice(0, 10).join(", ")}${partial.length > 10 ? ` and ${partial.length - 10} more (--format json lists all)` : ""}`,
    );
  }
  return { findings: collapseOverlaps(findings), warnings: [...warnings, ...gated], ...(partial.length ? { partial } : {}) };
}

/**
 * Drop results of rules whose `metadata.requires-package` the project doesn't depend on
 * (`package-gate.ts`), in place. Returns one warning per rule saying how many were left out.
 */
function gateByPackage(root: string, outs: OgOutput[]): string[] {
  const keep = packageGate(root);
  const dropped = new Map<string, { n: number; pkgs: string[] }>();
  for (const out of outs) {
    out.results = out.results.filter((r) => {
      const pkgs = requiredPackages(r.extra.metadata);
      if (!pkgs || keep(resolve(root, r.path), pkgs)) return true;
      const id = ruleIdOf(r.check_id);
      const d = dropped.get(id) ?? { n: 0, pkgs };
      d.n++;
      dropped.set(id, d);
      return false;
    });
  }
  return [...dropped].map(
    ([id, d]) => `${id}: ${d.n} match${d.n === 1 ? "" : "es"} left out: no package.json above them depends on ${d.pkgs.slice(0, 3).join(", ")}${d.pkgs.length > 3 ? ", ..." : ""}`,
  );
}
