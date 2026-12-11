/**
 * Versions of Maven dependencies that a pom.xml leaves out because a parent POM or an imported BOM
 * sets them (`spring-boot-starter-parent`, `quarkus-bom`). osv-scanner runs with `--no-resolve`, so
 * without this those dependencies are never checked.
 *
 * Parents and BOMs that are modules of this repository are read from disk. Others are fetched by
 * coordinates from Maven Central only (never from a pom's own `<repositories>`, which the repository
 * chooses), and cached forever: a published POM never changes. Only public coordinates are sent
 * (`org.springframework.boot:spring-boot-dependencies:3.2.0`), never source code or file contents.
 * With `offline`, only the cache is read.
 */
import { mkdir, readdir, readFile, rename, writeFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";

export interface Coord {
  g: string;
  a: string;
  v: string;
}

interface PomDep {
  g: string;
  a: string;
  v?: string;
  scope?: string;
  type?: string;
}

export interface Pom {
  g?: string;
  a?: string;
  v?: string;
  parent?: Coord;
  props: Map<string, string>;
  managed: PomDep[];
  deps: PomDep[];
}

const strip = (xml: string) => xml.replace(/<!--[\s\S]*?-->/g, "");
const tag = (block: string, t: string) => new RegExp(`<${t}>\\s*([^<]*?)\\s*</${t}>`).exec(block)?.[1];
/** The text of `block` with nested `<t>…</t>` sections removed, so `<dependencyManagement>` deps aren't read as direct deps. */
const without = (block: string, t: string) => block.replace(new RegExp(`<${t}>[\\s\\S]*?</${t}>`, "g"), "");

function depsIn(block: string | undefined): PomDep[] {
  if (!block) return [];
  return [...block.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)].flatMap(([, d]) => {
    const g = tag(d!, "groupId");
    const a = tag(d!, "artifactId");
    if (!g || !a) return [];
    return [{ g, a, v: tag(d!, "version"), scope: tag(d!, "scope"), type: tag(d!, "type") }];
  });
}

/** The parts of a pom.xml that decide dependency versions. Pure. */
export function parsePom(xml: string): Pom {
  const s = strip(xml);
  const parentBlock = /<parent>([\s\S]*?)<\/parent>/.exec(s)?.[1];
  // The project's own coordinates: outside <parent>, <dependencies>, <build>, <profiles>.
  const top = without(without(without(without(without(s, "parent"), "dependencies"), "dependencyManagement"), "build"), "profiles");
  const parent =
    parentBlock && tag(parentBlock, "groupId") && tag(parentBlock, "artifactId") && tag(parentBlock, "version")
      ? { g: tag(parentBlock, "groupId")!, a: tag(parentBlock, "artifactId")!, v: tag(parentBlock, "version")! }
      : undefined;
  const props = new Map<string, string>();
  const propBlock = /<properties>([\s\S]*?)<\/properties>/.exec(without(s, "profiles"))?.[1] ?? "";
  for (const m of propBlock.matchAll(/<([\w.-]+)>\s*([^<]*?)\s*<\/\1>/g)) props.set(m[1]!, m[2]!);
  const dm = /<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/.exec(s)?.[1];
  const direct = /<dependencies>([\s\S]*?)<\/dependencies>/.exec(without(without(without(s, "dependencyManagement"), "build"), "profiles"))?.[1];
  return {
    g: tag(top, "groupId") ?? parent?.g,
    a: tag(top, "artifactId"),
    v: tag(top, "version") ?? parent?.v,
    parent,
    props,
    managed: depsIn(dm),
    deps: depsIn(direct),
  };
}

/** `${name}` references replaced from `props` (a few rounds, for properties built from properties). Pure. */
export function interpolate(value: string, props: Map<string, string>): string | undefined {
  let v = value;
  for (let i = 0; i < 6 && v.includes("${"); i++) v = v.replace(/\$\{([^}]+)\}/g, (all, k: string) => props.get(k) ?? all);
  return v.includes("${") ? undefined : v;
}

const COORD = /^[A-Za-z0-9_.-]+$/;
const validCoord = (c: Coord) => COORD.test(c.g) && COORD.test(c.a) && COORD.test(c.v) && !c.v.includes("..");

export type FetchPom = (c: Coord) => Promise<string | undefined>;

/** Fetches public POMs from Maven Central, with a cache that never expires. */
export function centralFetcher(cacheDir: string, opts: { offline?: boolean; fetch?: typeof fetch; timeoutMs?: number } = {}): FetchPom & { requests: number; failed: number } {
  const f = Object.assign(
    async (c: Coord): Promise<string | undefined> => {
      if (!validCoord(c)) return undefined;
      const file = join(cacheDir, ...c.g.split("."), c.a, `${c.a}-${c.v}.pom`);
      const cached = await readFile(file, "utf8").catch(() => undefined);
      if (cached !== undefined || opts.offline) return cached;
      const url = `https://repo1.maven.org/maven2/${c.g.replace(/\./g, "/")}/${c.a}/${c.v}/${c.a}-${c.v}.pom`;
      f.requests++;
      try {
        const res = await (opts.fetch ?? fetch)(url, { signal: AbortSignal.timeout(opts.timeoutMs ?? 10_000), headers: { "user-agent": "hagstone" } });
        if (!res.ok) {
          f.failed++;
          return undefined;
        }
        const text = await res.text();
        if (text.length > 2_000_000 || !/<project[\s>]/.test(text)) {
          f.failed++;
          return undefined;
        }
        await mkdir(join(file, ".."), { recursive: true, mode: 0o700 }).catch(() => undefined);
        const tmp = `${file}.${process.pid}.tmp`;
        await writeFile(tmp, text, { mode: 0o600 })
          .then(() => rename(tmp, file))
          .catch(() => undefined);
        return text;
      } catch {
        f.failed++;
        return undefined;
      }
    },
    { requests: 0, failed: 0 },
  );
  return f;
}

/**
 * A pom after inheritance, before interpolation: Maven merges parent and child first (child entries
 * replace the parent's by `group:artifact`), then fills `${...}` from the final project's properties,
 * then expands BOM imports. So a project can override `snakeyaml.version` that its parent's
 * dependencyManagement uses.
 */
interface Inherited {
  props: Map<string, string>;
  /** Raw dependencyManagement entries by `group:artifact:type`, in declaration order. */
  managed: Map<string, PomDep>;
  /** Where the versions came from, nearest first: `spring-boot-starter-parent 3.2.0`. */
  from: string[];
}

export interface Effective {
  props: Map<string, string>;
  /** `group:artifact` → version. */
  managed: Map<string, string>;
  from: string[];
}

const MAX_DEPTH = 10;
const MAX_POMS = 80;

export class MavenResolver {
  private readonly inherited = new Map<string, Promise<Inherited | undefined>>();
  private readonly finals = new Map<string, Promise<Effective | undefined>>();
  private loaded = 0;

  /** `local`: this repository's poms by `group:artifact` (and `group:artifact:version`). */
  constructor(
    private readonly local: Map<string, Pom>,
    private readonly fetchPom: FetchPom,
  ) {}

  private async pomFor(c: Coord): Promise<Pom | undefined> {
    const own = this.local.get(`${c.g}:${c.a}:${c.v}`) ?? this.local.get(`${c.g}:${c.a}`);
    if (own) return own;
    if (++this.loaded > MAX_POMS) return undefined;
    const xml = await this.fetchPom(c);
    return xml ? parsePom(xml) : undefined;
  }

  private inheritedOf(c: Coord, depth: number): Promise<Inherited | undefined> {
    const key = `${c.g}:${c.a}:${c.v}`;
    let p = this.inherited.get(key);
    if (!p) {
      p = this.pomFor(c).then((pom) => (pom ? this.inherit(pom, depth) : undefined));
      this.inherited.set(key, p);
    }
    return p;
  }

  private async inherit(pom: Pom, depth: number): Promise<Inherited | undefined> {
    if (depth > MAX_DEPTH) return undefined;
    const parent = pom.parent ? await this.inheritedOf(pom.parent, depth + 1) : undefined;
    const props = new Map(parent?.props ?? []);
    for (const [k, v] of pom.props) props.set(k, v);
    const g = pom.g ?? pom.parent?.g;
    const v = pom.v ?? pom.parent?.v;
    if (g) props.set("project.groupId", g), props.set("pom.groupId", g);
    if (v) props.set("project.version", v), props.set("pom.version", v);
    if (pom.parent) props.set("project.parent.version", pom.parent.v), props.set("parent.version", pom.parent.v);
    const managed = new Map(parent?.managed ?? []);
    for (const d of pom.managed) managed.set(`${d.g}:${d.a}:${d.type ?? "jar"}`, d);
    const from = [...(pom.parent ? [`${pom.parent.a} ${pom.parent.v}`] : []), ...(parent?.from ?? [])];
    return { props, managed, from };
  }

  /** The managed versions of `pom` once its parents, properties and BOM imports are all applied. */
  async effective(pom: Pom, depth = 0): Promise<Effective | undefined> {
    const inh = await this.inherit(pom, depth);
    return inh && this.finish(inh, depth);
  }

  private async finish(inh: Inherited, depth: number): Promise<Effective> {
    const { props } = inh;
    const managed = new Map<string, string>();
    const imported = new Map<string, string>();
    const from = [...inh.from];
    for (const d of inh.managed.values()) {
      const ver = d.v && interpolate(d.v, props);
      const g = interpolate(d.g, props);
      const a = interpolate(d.a, props);
      if (!ver || !g || !a) continue;
      if (d.scope === "import" && d.type === "pom") {
        // Quarkus names its BOM entirely from properties: `${quarkus.platform.group-id}:${quarkus.platform.artifact-id}`.
        const bom = await this.bomOf({ g, a, v: ver }, depth + 1);
        if (!bom) continue;
        from.push(`${a} ${ver}`);
        // Imports in declaration order: the first one to set a version wins.
        for (const [k, bv] of bom.managed) if (!imported.has(k)) imported.set(k, bv);
      } else managed.set(`${g}:${a}`, ver);
    }
    // Entries written in the poms win over imported ones.
    for (const [k, bv] of imported) if (!managed.has(k)) managed.set(k, bv);
    return { props, managed, from: [...new Set(from)] };
  }

  /** An imported BOM, interpolated in its own context. */
  private bomOf(c: Coord, depth: number): Promise<Effective | undefined> {
    const key = `${c.g}:${c.a}:${c.v}`;
    let p = this.finals.get(key);
    if (!p) {
      p = depth > MAX_DEPTH ? Promise.resolve(undefined) : this.inheritedOf(c, depth).then((inh) => (inh ? this.finish(inh, depth) : undefined));
      this.finals.set(key, p);
    }
    return p;
  }
}

export interface Resolved {
  /** The pom.xml, relative to the scanned root. */
  path: string;
  packages: { name: string; version: string }[];
  /** Versionless dependencies whose version wasn't found. */
  unresolved: string[];
  from: string[];
}

const SKIP_DIRS = new Set(["node_modules", ".git", "build", "target", "dist", ".gradle", "vendor", ".mvn"]);

/** Every pom.xml under `root`, parsed, keyed by `group:artifact` and `group:artifact:version`. */
export async function localPoms(root: string, max = 500): Promise<Map<string, Pom> & { paths: Map<string, Pom> }> {
  const byCoord = new Map<string, Pom>() as Map<string, Pom> & { paths: Map<string, Pom> };
  byCoord.paths = new Map();
  const walk = async (dir: string, depth: number): Promise<void> => {
    if (depth > 8 || byCoord.paths.size >= max) return;
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries) {
      if (e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) await walk(join(dir, e.name), depth + 1);
      else if (e.isFile() && e.name === "pom.xml") {
        const pom = parsePom(await readFile(join(dir, e.name), "utf8").catch(() => ""));
        byCoord.paths.set(relative(root, join(dir, e.name)).split(sep).join("/"), pom);
        if (pom.g && pom.a) {
          byCoord.set(`${pom.g}:${pom.a}`, pom);
          if (pom.v) byCoord.set(`${pom.g}:${pom.a}:${pom.v}`, pom);
        }
      }
    }
  };
  await walk(root, 0);
  return byCoord;
}

/**
 * For each pom.xml with dependencies that have no version, the versions its parents and BOMs set.
 * `versionless`: pom path (relative) → `group:artifact` names osv-scanner listed without a version.
 */
export async function resolveVersionless(root: string, versionless: Map<string, string[]>, fetchPom: FetchPom): Promise<Resolved[]> {
  if (!versionless.size) return [];
  const local = await localPoms(root);
  const resolver = new MavenResolver(local, fetchPom);
  const out: Resolved[] = [];
  for (const [path, names] of versionless) {
    const pom = local.paths.get(path);
    if (!pom) {
      out.push({ path, packages: [], unresolved: names, from: [] });
      continue;
    }
    const eff = await resolver.effective(pom);
    const packages: Resolved["packages"] = [];
    const unresolved: string[] = [];
    for (const name of new Set(names)) {
      // The pom's own `<version>${x}</version>` that osv-scanner couldn't read counts too.
      const [g, a] = name.split(":");
      const ownDep = pom.deps.find((d) => d.g === g && d.a === a);
      const raw = ownDep?.v ? interpolate(ownDep.v, eff?.props ?? pom.props) : eff?.managed.get(name);
      const version = raw && interpolate(raw, eff?.props ?? pom.props);
      if (version && COORD.test(version)) packages.push({ name, version });
      else unresolved.push(name);
    }
    out.push({ path, packages, unresolved, from: eff?.from ?? [] });
  }
  return out;
}

/** A minimal pom.xml listing `packages` with explicit versions, for osv-scanner to read. Pure. */
export function syntheticPom(packages: { name: string; version: string }[]): string {
  const esc = (s: string) => s.replace(/[<>&]/g, "");
  const deps = packages
    .map((p) => {
      const [g, a] = p.name.split(":");
      return `    <dependency><groupId>${esc(g!)}</groupId><artifactId>${esc(a!)}</artifactId><version>${esc(p.version)}</version></dependency>`;
    })
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>hagstone.resolved</groupId>
  <artifactId>resolved</artifactId>
  <version>0</version>
  <dependencies>
${deps}
  </dependencies>
</project>
`;
}
