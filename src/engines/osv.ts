import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { fingerprint, SEVERITY_ORDER, UNMAINTAINED_DEPENDENCY, VULNERABLE_DEPENDENCY, type Finding, type Severity } from "../core/finding.js";
import { cacheRoot } from "./install.js";
import { addManifestLines } from "./manifest-lines.js";
import { centralFetcher, resolveVersionless, syntheticPom, type FetchPom } from "./maven-resolve.js";
import { toRelative } from "./paths.js";
import { run } from "./run.js";
import type { EngineOutput } from "./types.js";

interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  affected?: {
    package?: { name?: string; ecosystem?: string };
    ranges?: { events?: { introduced?: string; fixed?: string }[] }[];
    /** RustSec marks notices that are not vulnerabilities: `informational: "unmaintained"`. */
    database_specific?: { informational?: string };
  }[];
  database_specific?: { severity?: string; cwe_ids?: string[] };
}

interface OsvPackage {
  package: { name: string; version: string; ecosystem: string };
  vulnerabilities?: OsvVuln[];
  groups?: { ids: string[]; aliases?: string[]; max_severity?: string }[];
}

export interface OsvOutput {
  results?: { source: { path: string; type: string }; packages?: OsvPackage[] }[];
}

const CONFIG = fileURLToPath(new URL("../../config/osv-scanner.toml", import.meta.url));

export function severityFromScore(score: string | undefined, label: string | undefined): Severity {
  const n = score ? Number.parseFloat(score) : Number.NaN;
  if (!Number.isNaN(n) && n > 0) {
    if (n >= 9) return "critical";
    if (n >= 7) return "high";
    if (n >= 4) return "medium";
    return "low";
  }
  switch (label?.toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "LOW":
      return "low";
    default:
      return "medium";
  }
}

/** Fixed versions this advisory lists for this package (one per affected release line). */
function fixesFor(v: OsvVuln, pkg: OsvPackage["package"]): string[] {
  const fixed = new Set<string>();
  for (const a of v.affected ?? []) {
    if (a.package?.name !== pkg.name) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) fixed.add(e.fixed);
  }
  return [...fixed];
}

/**
 * Order two version strings by their numeric release part (`1.2.10` > `1.2.9`), with a
 * pre-release (`2.0.0-rc.1`, `2.0.0b1`) before its release. Good enough for npm and PyPI.
 */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => {
    const m = /^v?(\d+(?:\.\d+)*)(.*)$/.exec(v.trim());
    return { nums: (m?.[1] ?? "0").split(".").map(Number), pre: !!m?.[2] && !/^\+/.test(m[2]) && !/^\.post/i.test(m[2]) };
  };
  const x = parse(a);
  const y = parse(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d) return d;
  }
  return Number(y.pre) - Number(x.pre);
}

/**
 * The lowest version that fixes every advisory: for each one, its first fix above the installed
 * version; then the highest of those. Advisories with no such fix are counted, not guessed.
 */
export function upgradeTarget(version: string, fixesPerAdvisory: string[][]): { target?: string; unfixed: number } {
  let target: string | undefined;
  let unfixed = 0;
  for (const fixes of fixesPerAdvisory) {
    const above = fixes.filter((f) => compareVersions(f, version) > 0).sort(compareVersions)[0];
    if (!above) {
      unfixed++;
      continue;
    }
    if (!target || compareVersions(above, target) > 0) target = above;
  }
  return { target, unfixed };
}

const MAX_LISTED = 5;

/** Yarn (berry) records a workspace package in yarn.lock as `0.0.0-use.local`: it is resolved from the repo. */
export function isYarnWorkspaceVersion(version: string | undefined): boolean {
  return !!version && /-use\.local$/.test(version);
}

/**
 * One finding per package version, listing every advisory against it (osv already merges aliases
 * like GHSA + CVE into groups) and the single upgrade that fixes them all. One row per advisory
 * turned one outdated package into 10-30 findings nobody reads.
 */
export function normalizeOsv(root: string, out: OsvOutput): Finding[] {
  const findings: Finding[] = [];
  for (const result of out.results ?? []) {
    const path = toRelative(root, result.source.path);
    for (const pkg of result.packages ?? []) {
      const vulns = pkg.vulnerabilities ?? [];
      const groups = pkg.groups?.length ? pkg.groups : vulns.map((v) => ({ ids: [v.id], aliases: v.aliases }));
      const { name, version, ecosystem } = pkg.package;
      const advisories = [...new Set(groups.flatMap((g) => [...g.ids, ...(g.aliases ?? [])]))].sort();
      if (!groups.length) continue;
      // OpenSSF malicious-package advisories: the package itself is the attack, not a bug in it.
      const mal = advisories.filter((a) => a.startsWith("MAL-"));
      if (mal.length && isYarnWorkspaceVersion(version)) {
        // The project's own workspace package, never fetched from npm. The real risk is the name.
        findings.push({
          id: fingerprint("osv-scanner", "pkg-malicious-name-collision", path, ecosystem, name),
          category: "dependency",
          engine: "osv-scanner",
          ruleId: "pkg-malicious-name-collision",
          title: `A malicious package on the registry has the same name as your workspace package ${name}`,
          message:
            `${name} is a package in this repository (Yarn lists it as ${version}), so it is not installed from the registry. ` +
            `A package with the same name on the public registry is listed as malicious (${mal.join(", ")}): a dependency-confusion attack aimed at this project. ` +
            `If the workspace link breaks, or someone installs ${name} outside this repository, the malware is installed instead. ` +
            `Rename it under a scope you own on the registry, or keep it out of public resolution (\`private: true\` and a scoped name).`,
          severity: "high",
          confidence: "high",
          location: { path, startLine: 1 },
          cwe: ["CWE-427"],
          owasp: ["A08:2021 - Software and Data Integrity Failures"],
          dependency: { name, version, ecosystem, advisories, fixedVersions: [] },
        });
        continue;
      }
      if (mal.length) {
        findings.push({
          id: fingerprint("osv-scanner", "pkg-known-malicious", path, ecosystem, name),
          category: "dependency",
          engine: "osv-scanner",
          ruleId: "pkg-known-malicious",
          title: `Known malicious package: ${name}`,
          message: `${name}@${version} (${ecosystem}) is listed as malicious (${mal.join(", ")}). It was published to steal data or run attacker code. Remove it, rotate any secrets that were reachable where it was installed, and install the legitimate package if you meant a different one.`,
          severity: "critical",
          confidence: "high",
          location: { path, startLine: 1 },
          cwe: ["CWE-506"],
          owasp: ["A08:2021 - Software and Data Integrity Failures"],
          dependency: { name, version, ecosystem, advisories, fixedVersions: [] },
        });
        continue;
      }
      const entries = groups
        .map((g) => {
          const members = vulns.filter((v) => g.ids.includes(v.id));
          const primary = members[0];
          return {
            id: g.ids[0] ?? "unknown",
            summary: primary?.summary,
            severity: severityFromScore("max_severity" in g ? g.max_severity : undefined, primary?.database_specific?.severity),
            fixes: [...new Set(members.flatMap((m) => fixesFor(m, pkg.package)))],
            cwes: members.flatMap((m) => m.database_specific?.cwe_ids ?? []),
            unmaintained: members.length > 0 && members.every((m) => m.affected?.some((a) => a.database_specific?.informational === "unmaintained")),
          };
        })
        .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.id.localeCompare(b.id));
      // "No longer maintained" notices (RustSec informational advisories) are not vulnerabilities: their
      // own low finding, so they don't read as a medium vulnerability or crowd the real ones.
      const notices = entries.filter((e) => e.unmaintained);
      if (notices.length) {
        findings.push({
          id: fingerprint("osv-scanner", UNMAINTAINED_DEPENDENCY, path, ecosystem, name, version),
          category: "dependency",
          engine: "osv-scanner",
          ruleId: UNMAINTAINED_DEPENDENCY,
          title: `${name} ${version} is no longer maintained`,
          message: `${name}@${version} (${ecosystem}) is marked unmaintained (${notices.map((e) => e.id).join(", ")}${notices[0]!.summary ? `: ${notices[0]!.summary}` : ""}). No known vulnerability, but future ones won't be fixed; plan a replacement.`,
          severity: "low",
          location: { path, startLine: 1 },
          cwe: ["CWE-1104"],
          owasp: ["A06:2021 - Vulnerable and Outdated Components"],
          dependency: { name, version, ecosystem, advisories: notices.map((e) => e.id), fixedVersions: [] },
        });
      }
      const noticeIds = new Set(groups.filter((g) => notices.some((e) => e.id === g.ids[0])).flatMap((g) => [...g.ids, ...(g.aliases ?? [])]));
      const vulnerable = entries.filter((e) => !e.unmaintained);
      if (!vulnerable.length) continue;
      entries.length = 0;
      entries.push(...vulnerable);
      const worst = entries[0]!;
      const { target, unfixed } = upgradeTarget(version, entries.map((e) => e.fixes));
      const n = entries.length;
      const fix = target
        ? ` Upgrade to ${target} or later to fix ${unfixed ? `${n - unfixed} of them; ${unfixed} ${unfixed === 1 ? "has" : "have"} no fixed version yet` : n === 1 ? "it" : `all ${n}`}.`
        : ` No fixed version published yet.`;
      const listed = entries.slice(0, MAX_LISTED).map((e) => `${e.id} (${e.severity}${e.summary ? `: ${e.summary}` : ""})`);
      const more = n > MAX_LISTED ? `; and ${n - MAX_LISTED} more` : "";
      findings.push({
        id: fingerprint("osv-scanner", VULNERABLE_DEPENDENCY, path, ecosystem, name, version),
        category: "dependency",
        engine: "osv-scanner",
        ruleId: VULNERABLE_DEPENDENCY,
        title: n === 1 ? `${name} ${version}: ${worst.summary ?? worst.id}` : `${name} ${version} has ${n} known vulnerabilities`,
        message: `${name}@${version} (${ecosystem}) is affected by ${n === 1 ? "" : `${n} advisories: `}${listed.join("; ")}${more}.${fix}`,
        severity: worst.severity,
        location: { path, startLine: 1 },
        cwe: [...new Set(entries.flatMap((e) => e.cwes))],
        owasp: ["A06:2021 - Vulnerable and Outdated Components"],
        dependency: {
          name,
          version,
          ecosystem,
          advisories: notices.length ? advisories.filter((a) => !noticeIds.has(a)) : advisories,
          fixedVersions: target ? [target] : [],
        },
      });
    }
  }
  return groupAcrossLockfiles(findings);
}

/** `groupId:artifactId` a pom.xml builds: its own coordinates, with the parent's groupId when it inherits one. Pure. */
export function pomCoordinates(xml: string): string | undefined {
  const body = xml
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(dependencies|dependencyManagement|build|profiles|modules|reporting|pluginRepositories|repositories|plugins)\b[\s\S]*?<\/\1>/g, "");
  const parent = /<parent>([\s\S]*?)<\/parent>/.exec(body)?.[1] ?? "";
  const own = body.replace(/<parent>[\s\S]*?<\/parent>/, "");
  const artifact = /<artifactId>\s*([^<\s]+)\s*<\/artifactId>/.exec(own)?.[1];
  const group = /<groupId>\s*([^<\s]+)\s*<\/groupId>/.exec(own)?.[1] ?? /<groupId>\s*([^<\s]+)\s*<\/groupId>/.exec(parent)?.[1];
  return artifact && group && !/\$\{/.test(artifact + group) ? `${group}:${artifact}` : undefined;
}

/**
 * A Maven multi-module project depends on its own modules (`ruoyi-system` depends on `ruoyi-common`).
 * An advisory for those coordinates is about this project's own code, not a package it downloads,
 * and the upgrade advice doesn't apply. The finding stays, saying so.
 */
async function markOwnMavenModules(root: string, findings: Finding[], sources: string[]): Promise<void> {
  const maven = findings.filter((f) => f.dependency?.ecosystem === "Maven");
  if (!maven.length) return;
  const own = new Set<string>();
  for (const p of sources.filter((x) => /(?:^|[\\/])pom\.xml$/.test(x))) {
    const c = pomCoordinates(await readFile(resolve(root, p), "utf8").catch(() => ""));
    if (c) own.add(c);
  }
  for (const f of maven) {
    if (!own.has(f.dependency!.name)) continue;
    f.title = `${f.dependency!.name} (a module of this repository): ${f.title.replace(/^\S+ \S+(?:: | has )/, "")}`;
    f.message = `${f.dependency!.name} is built from this repository (one of its own pom.xml modules), not downloaded. The advisory is about code published under these coordinates: check whether this repository's code has the issue; upgrading the dependency doesn't apply. ${f.message}`;
  }
}

/** Ecosystems whose findings are traced into the importing code (src/reachability), per lockfile. */
const TRACED_ECOSYSTEMS = new Set(["npm", "PyPI"]);

/**
 * A monorepo with several lockfiles (six `Cargo.lock` files in one repo) lists the same package version
 * in each, which made the same finding six times. Outside the traced ecosystems they become one
 * finding at the first lockfile, naming the others. Pure.
 */
export function groupAcrossLockfiles(findings: Finding[]): Finding[] {
  const out: Finding[] = [];
  const first = new Map<string, { f: Finding; others: string[] }>();
  for (const f of findings) {
    const d = f.dependency;
    if (!d || TRACED_ECOSYSTEMS.has(d.ecosystem)) {
      out.push(f);
      continue;
    }
    const key = `${f.ruleId}\u0000${d.ecosystem}\u0000${d.name}\u0000${d.version}`;
    const seen = first.get(key);
    if (!seen) {
      first.set(key, { f, others: [] });
      out.push(f);
    } else if (f.location.path !== seen.f.location.path && !seen.others.includes(f.location.path)) {
      seen.others.push(f.location.path);
    }
  }
  for (const { f, others } of first.values()) {
    if (!others.length) continue;
    const shown = others.slice(0, 5).join(", ");
    f.message += ` Also in ${others.length} other lockfile${others.length === 1 ? "" : "s"}: ${shown}${others.length > 5 ? `, and ${others.length - 5} more` : ""}.`;
  }
  return out;
}

/** Where `hagstone offline-db` keeps OSV's per-ecosystem databases for `--offline` scans. */
export const OSV_DB_DIR = () => join(cacheRoot(), "osv-db");
/** Warn when an offline database is older than this. */
const STALE_DAYS = 7;

const baseArgs = [
  "scan",
  "source",
  "--format=json",
  // Our config, not the repo's osv-scanner.toml (which can ignore vulnerabilities).
  `--config=${CONFIG}`,
  // No call analysis: for some ecosystems it runs the repo's build scripts.
  "--no-call-analysis=all",
  // No transitive resolution: a manifest (e.g. pom.xml <repositories>) could
  // otherwise point the scanner at servers the repo chooses.
  "--no-resolve",
];

/** Ecosystems osv-scanner had no offline database for (it then reports nothing for them, exit 0). Pure. */
export function missingOfflineDbs(stderr: string): string[] {
  return [...new Set([...stderr.matchAll(/could not load db for (\S+) ecosystem/g)].map((m) => m[1]!))];
}

/** Offline databases osv-scanner loaded: ecosystem → file. Pure. */
export function loadedOfflineDbs(stderr: string): Map<string, string> {
  return new Map([...stderr.matchAll(/Loaded (\S+) local db from (.+)$/gm)].map((m) => [m[1]!, m[2]!.trim()]));
}

const OFFLINE_DB_HINT = "Run `hagstone offline-db` once with network access, or scan without --offline.";

export async function runOsv(bin: string, root: string, opts: { offline?: boolean; fetchPom?: FetchPom } = {}): Promise<EngineOutput> {
  // Online: package names and versions go to the OSV API, never source code.
  // Offline: matched against databases downloaded earlier by `hagstone offline-db`; nothing is sent.
  const res = await run(
    bin,
    // --all-packages: also lists packages without advisories, so packages left without a version (and
    // so never checked) can be reported. normalizeOsv ignores packages with no advisories.
    [...baseArgs, "--all-packages", ...(opts.offline ? ["--offline", "--offline-vulnerabilities"] : []), "-r", "--", "."],
    { cwd: root, ...(opts.offline ? { env: { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: OSV_DB_DIR() } } : {}) },
  );
  // Without a database osv-scanner reports no vulnerabilities (sometimes with exit 0). That must not pass.
  const missing = opts.offline ? missingOfflineDbs(res.stderr) : [];
  if (missing.length) throw new Error(`no offline vulnerability database for ${missing.join(", ")}. ${OFFLINE_DB_HINT}`);
  // 0 = clean, 1 = vulnerabilities found, 128 = no packages/lockfiles found.
  if (res.code === 128) return { findings: [], warnings: [] };
  if (res.code !== 0 && res.code !== 1) {
    throw new Error(`osv-scanner exited ${res.code}: ${res.stderr.trim().slice(0, 500)}`);
  }
  const warnings: string[] = [];
  if (opts.offline) {
    for (const [eco, file] of loadedOfflineDbs(res.stderr)) {
      const mtime = await stat(file).then((s) => s.mtimeMs).catch(() => undefined);
      const days = mtime === undefined ? 0 : Math.floor((Date.now() - mtime) / 86_400_000);
      if (days >= STALE_DAYS)
        warnings.push(`osv-scanner: the offline ${eco} vulnerability database is ${days} days old; run \`hagstone offline-db\` to update it`);
    }
  }
  const parsed = JSON.parse(res.stdout) as OsvOutput;
  const findings = normalizeOsv(root, parsed);
  // Maven dependencies whose version a parent POM or BOM sets: resolve the versions, then check them.
  const maven = await checkResolvedMaven(bin, root, parsed, opts.fetchPom ?? centralFetcher(join(cacheRoot(), "maven-poms"), { offline: opts.offline }), opts.offline);
  findings.push(...maven.findings.filter((f) => !findings.some((x) => x.id === f.id)));
  warnings.push(...maven.warnings);
  await markOwnMavenModules(root, findings, (parsed.results ?? []).map((r) => r.source.path));
  await addManifestLines(root, findings);
  const unchecked = [...(await versionlessMaven(root, parsed, opts.offline)), ...(await gradleWithoutLockfile(root))];
  return { findings, warnings, ...(unchecked.length ? { unchecked } : {}) };
}

/**
 * Resolves versionless Maven dependencies through their parent POMs and imported BOMs
 * (maven-resolve.ts), checks the resolved versions with osv-scanner, and fills the versions into
 * `parsed` so that only those still unknown are reported as unchecked.
 */
async function checkResolvedMaven(bin: string, root: string, parsed: OsvOutput, fetchPom: FetchPom, offline?: boolean): Promise<{ findings: Finding[]; warnings: string[] }> {
  const versionless = new Map<string, string[]>();
  for (const r of parsed.results ?? []) {
    const path = toRelative(root, r.source.path);
    if (!/(?:^|\/)pom\.xml$/.test(path)) continue;
    const names = (r.packages ?? []).filter((p) => p.package.ecosystem === "Maven" && !p.package.version).map((p) => p.package.name);
    if (names.length) versionless.set(path, names);
  }
  if (!versionless.size) return { findings: [], warnings: [] };
  const resolved = (await resolveVersionless(root, versionless, fetchPom)).filter((r) => r.packages.length);
  if (!resolved.length) return { findings: [], warnings: [] };
  const dir = await mkdtemp(join(tmpdir(), "hagstone-maven-"));
  try {
    const args: string[] = [];
    for (const [i, r] of resolved.entries()) {
      await mkdir(join(dir, String(i)));
      await writeFile(join(dir, String(i), "pom.xml"), syntheticPom(r.packages));
      args.push("-L", join(dir, String(i), "pom.xml"));
    }
    const res = await run(bin, [...baseArgs, ...(offline ? ["--offline", "--offline-vulnerabilities"] : []), ...args], {
      cwd: dir,
      ...(offline ? { env: { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: OSV_DB_DIR() } } : {}),
    });
    if (res.code !== 0 && res.code !== 1) throw new Error(`osv-scanner exited ${res.code} on resolved Maven versions: ${res.stderr.trim().slice(0, 300)}`);
    const out = JSON.parse(res.stdout || "{}") as OsvOutput;
    // Point each result back at the project's own pom.xml.
    for (const r of out.results ?? []) {
      const i = Number(/[\\/](\d+)[\\/]pom\.xml$/.exec(r.source.path)?.[1]);
      if (resolved[i]) r.source.path = resolve(root, resolved[i]!.path);
    }
    const findings = normalizeOsv(root, out);
    for (const f of findings) {
      const r = resolved.find((x) => x.path === f.location.path);
      if (!r || !f.dependency) continue;
      f.message += ` The version (${f.dependency.version}) isn't written in ${r.path}: it comes from ${r.from.length ? r.from.slice(0, 3).join(" → ") : "a parent POM or BOM"}, resolved by Hagstone.`;
    }
    // Fill in the versions, so these count as checked.
    for (const r of parsed.results ?? []) {
      const res2 = resolved.find((x) => resolve(root, x.path) === resolve(root, r.source.path));
      if (!res2) continue;
      for (const p of r.packages ?? []) {
        const v = !p.package.version && res2.packages.find((x) => x.name === p.package.name)?.version;
        if (v) p.package.version = v;
      }
    }
    const n = resolved.reduce((k, r) => k + r.packages.length, 0);
    const parents = [...new Set(resolved.flatMap((r) => r.from.slice(0, 1)))].slice(0, 3);
    return {
      findings,
      warnings: [`osv-scanner: ${n} Maven dependency version${n === 1 ? "" : "s"} resolved from parent POMs and BOMs (${parents.join(", ") || "in this repository"}) and checked`],
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** `<parent>` groupId:artifactId and version of a pom.xml, if any. Pure. */
export function pomParent(xml: string): string | undefined {
  const p = /<parent>([\s\S]*?)<\/parent>/.exec(xml.replace(/<!--[\s\S]*?-->/g, ""))?.[1];
  if (!p) return undefined;
  const tag = (t: string) => new RegExp(`<${t}>\\s*([^<]+?)\\s*</${t}>`).exec(p)?.[1];
  const a = tag("artifactId");
  return a ? `${a}${tag("version") ? ` ${tag("version")}` : ""}` : undefined;
}

/**
 * Maven dependencies osv-scanner found without a version: their version comes from a parent POM or an
 * imported BOM (e.g. spring-boot-starter-parent), which isn't resolved, so they were never checked.
 */
async function versionlessMaven(root: string, out: OsvOutput, offline?: boolean): Promise<string[]> {
  const rows: { path: string; missing: string[]; total: number; parent?: string }[] = [];
  for (const r of out.results ?? []) {
    const pkgs = (r.packages ?? []).filter((p) => p.package.ecosystem === "Maven");
    const missing = pkgs.filter((p) => !p.package.version).map((p) => p.package.name.split(":").pop()!);
    if (!missing.length) continue;
    const path = toRelative(root, r.source.path);
    const parent = /pom\.xml$/.test(path) ? pomParent(await readFile(resolve(root, path), "utf8").catch(() => "")) : undefined;
    rows.push({ path, missing, total: pkgs.length, parent });
  }
  if (!rows.length) return [];
  const fix =
    (offline ? "Scan once without --offline (Hagstone then fetches the parent POMs from Maven Central and caches them), or " : "To check them, ") +
    "generate a CycloneDX SBOM (`mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom`, writes target/bom.json) and scan again.";
  const why = (parents: string[]) =>
    `have their version set by ${parents.length ? `the parent POM (${parents.join(", ")})` : "a parent POM or imported BOM"}, which Hagstone couldn't resolve${offline ? " offline" : ""}, so they were not checked for known vulnerabilities.`;
  const names = (all: string[]) => [...new Set(all)].slice(0, 3).join(", ") + (new Set(all).size > 3 ? ", …" : "");
  // One line per build; a multi-module build is summed into one line rather than one per module.
  if (rows.length <= 2)
    return rows.map((r) => `${r.path}: ${r.missing.length} of ${r.total} Maven dependencies (${names(r.missing)}) ${why(r.parent ? [r.parent] : [])} ${fix}`);
  const missing = rows.flatMap((r) => r.missing);
  const total = rows.reduce((n, r) => n + r.total, 0);
  const parents = [...new Set(rows.flatMap((r) => (r.parent ? [r.parent] : [])))].slice(0, 3);
  const files = rows.slice(0, 2).map((r) => r.path).join(", ");
  return [`${rows.length} pom.xml files (${files}, …): ${missing.length} of ${total} Maven dependencies (${names(missing)}) ${why(parents)} ${fix}`];
}

const SKIP_DIRS = new Set(["node_modules", ".git", "build", "target", "dist", ".gradle", "vendor"]);

/** build.gradle(.kts) files with no gradle.lockfile beside them: osv-scanner reads only lockfiles, so nothing was checked. */
async function gradleWithoutLockfile(root: string): Promise<string[]> {
  const found: string[] = [];
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > 6 || found.length > 50) return;
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
    const names = new Set(entries.map((e) => e.name));
    const build = ["build.gradle", "build.gradle.kts"].find((n) => names.has(n));
    if (build && !names.has("gradle.lockfile")) found.push(toRelative(root, join(dir, build)));
    for (const e of entries) if (e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) await walk(join(dir, e.name), depth + 1);
  };
  await walk(root, 0);
  // Gradle's dependency verification metadata lists resolved versions; osv-scanner reads it.
  const verified = await stat(join(root, "gradle", "verification-metadata.xml")).then(() => true, () => false);
  if (!found.length || verified) return [];
  const list = found.slice(0, 3).join(", ") + (found.length > 3 ? ` and ${found.length - 3} more` : "");
  return [
    `${list}: Gradle dependencies are read only from a gradle.lockfile, and ${found.length === 1 ? "this build has" : "these builds have"} none, so ${found.length === 1 ? "its" : "their"} dependencies were not checked for known vulnerabilities. ` +
      "Enable dependency locking (`dependencyLocking { lockAllConfigurations() }`, then `./gradlew dependencies --write-locks`) and scan again.",
  ];
}

/**
 * Download (or refresh) OSV's database for every ecosystem the project at `root` uses, for later
 * `--offline` scans. Sends nothing about the project: whole-ecosystem archives are downloaded.
 */
export async function downloadOfflineDbs(bin: string, root: string): Promise<{ ecosystems: string[]; dir: string }> {
  const dir = OSV_DB_DIR();
  const res = await run(bin, [...baseArgs, "--offline-vulnerabilities", "--download-offline-databases", "-r", "--", "."], {
    cwd: root,
    env: { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: dir },
  });
  if (res.code === 128) return { ecosystems: [], dir };
  const missing = missingOfflineDbs(res.stderr);
  if ((res.code !== 0 && res.code !== 1) || missing.length) {
    throw new Error(`osv-scanner couldn't download the vulnerability database${missing.length ? ` for ${missing.join(", ")}` : ""}: ${res.stderr.trim().slice(-500)}`);
  }
  return { ecosystems: [...loadedOfflineDbs(res.stderr).keys()].sort(), dir };
}
