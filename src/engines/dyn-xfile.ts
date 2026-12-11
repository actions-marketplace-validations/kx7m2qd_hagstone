/**
 * Cross-file taint for JavaScript/TypeScript and Python, the same idea as `java-xfile.ts`.
 *
 * Opengrep follows taint inside one file. A route handler that passes `req.body.name` to a data-access
 * function in another file is therefore missed. This module closes that gap with function summaries:
 *
 *  1. Summaries. Each request rule is run with its sources replaced by *every function parameter*.
 *     A hit means "parameter k of function `name` in module M reaches this rule's sink".
 *  2. The summaries become sinks: a call to `name` whose callee was imported from module M
 *     (`require("./M")`, `import { name } from "../M"`, `from .M import name`, `app.M.name(...)`),
 *     with request data in argument k. Rounds repeat, so handler → service → repository chains resolve.
 *  3. The real scan runs with these sinks injected into copies of the rules. A finding at an injected
 *     sink is moved to the sink inside the summarised function, where the fix goes; the call site stays
 *     in its data flow.
 *
 * Without static types, a call is tied to its definition through the import that brings the callee
 * into the calling file, never by function name alone: an unrelated `create(...)` can't match.
 * Everything runs locally; only Finding objects leave.
 */
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, relative, sep } from "node:path";
import { isIgnored } from "../core/ignore.js";
import { locOf, injectedSink, ruleSections, type Loc, type Runner, type XfResult } from "./java-xfile.js";

export type DynLang = "javascript" | "python";

const EXT: Record<DynLang, RegExp> = {
  javascript: /\.(?:[cm]?jsx?|tsx?)$/,
  python: /\.py$/,
};
/** Folders that never hold the project's own code. */
const SKIP_DIR =
  /(?:^|\/)(?:node_modules|\.git|dist|build|out|coverage|\.next|\.nuxt|vendor|venv|\.venv|env|__pycache__|site-packages|\.tox)\//;

export interface DynSummary {
  id: number;
  rule: string;
  /** Project-relative file that defines the function. */
  file: string;
  name: string;
  /** Python: the enclosing class, and how the method binds its first parameter. */
  cls?: string;
  kind: "function" | "static" | "method";
  /** Argument position at the call site; undefined for a keyword-only parameter. */
  index?: number;
  /** Parameter name (Python keyword arguments). */
  param: string;
  /** Taint label the parameter carried (rules with `label:` sources); the injected sink requires it. */
  label?: string;
  inner: Loc;
}

/**
 * Request rules join the cross-file pass: taint rules whose sources are general request input. A rule
 * with narrower sources opts out with `xfile: false` (injected sources would drop the restriction).
 */
export function isDynRequestRule(text: string): boolean {
  if (!/mode: taint/.test(text) || /^\s*xfile:\s*false\b/m.test(text)) return false;
  const sources = ruleSections(text).get("pattern-sources") ?? "";
  return /\$REQ\.(?:query|body|params|GET|POST)\b|flask\.request|\brequest\.(?:args|form|values|json)\b/.test(sources);
}

// ---- source text helpers (pure) ------------------------------------------------------------

/**
 * Where parameter `name`, found at `offset`, sits in its function's parameter list: its position and
 * whether it comes after a bare `*` / `*args` (Python keyword-only). Undefined for rest parameters
 * (`...args`, `*args`, `**kw`), which don't map to one argument position.
 */
export function paramPosition(text: string, offset: number): { index: number; keywordOnly: boolean; open: number } | undefined {
  let depth = 0;
  let open = -1;
  for (let i = offset - 1; i >= 0; i--) {
    const c = text[i];
    if (c === ")" || c === "]" || c === "}") depth++;
    else if (c === "(" || c === "[" || c === "{") {
      if (depth === 0) {
        if (c === "(") open = i;
        if (c !== "(") return undefined; // destructuring pattern or default value, not a plain parameter
        break;
      }
      depth--;
    }
  }
  if (open < 0) return undefined;
  const before = text.slice(open + 1, offset);
  if (/(?:\.\.\.|\*)\s*$/.test(before)) return undefined;
  const parts: string[] = [];
  let cur = "";
  depth = 0;
  for (const c of before) {
    if ("([{".includes(c)) depth++;
    if (")]}".includes(c)) depth--;
    if (c === "," && depth === 0) (parts.push(cur.trim()), (cur = ""));
    else cur += c;
  }
  // Python's positional-only marker `/` is not a parameter.
  const params = parts.filter((p) => p !== "/");
  const keywordOnly = params.some((p) => p === "*" || /^\*\w/.test(p));
  return { index: params.filter((p) => p !== "*").length, keywordOnly, open };
}

const NOT_A_NAME = /^(?:if|for|while|switch|catch|function|return|await|typeof|new|in|of|do|else|with|async|get|set|static)$/;

/**
 * Name of the function whose parameter list opens at `open`: `function name(`, `name = (`,
 * `name = async function (`, `this.name = (`, `name: (`, a method `name(`, or Python `def name(`.
 * Read from the text because Opengrep doesn't bind the member name in `this.name = () => ...`. Pure.
 */
export function functionNameAt(text: string, open: number): string | undefined {
  const before = text.slice(Math.max(0, open - 200), open);
  const m =
    before.match(/\bdef\s+([A-Za-z_]\w*)\s*$/) ??
    before.match(/\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*$/) ??
    before.match(/([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s+)?(?:function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*)?$/) ??
    before.match(/(?:^|[\s;{},])(?:(?:static|async|get|set)\s+)*\*?\s*([A-Za-z_$][\w$]*)\s*$/);
  const name = m?.[1];
  return name && !NOT_A_NAME.test(name) ? name : undefined;
}

/** Python: the class a `def` at `line` (1-based) belongs to, how it binds `self`, or "nested". Pure. */
export function pyContext(text: string, line: number): { cls?: string; kind: DynSummary["kind"] } | "nested" {
  const lines = text.split("\n");
  const def = lines[line - 1] ?? "";
  const indent = def.match(/^\s*/)![0].length;
  if (indent === 0) return { kind: "function" };
  for (let i = line - 2; i >= 0; i--) {
    const l = lines[i]!;
    if (!l.trim() || /^\s*(?:#|@)/.test(l)) continue;
    const ind = l.match(/^\s*/)![0].length;
    if (ind >= indent) continue;
    const cls = l.match(/^\s*class\s+([A-Za-z_]\w*)/)?.[1];
    if (!cls) return "nested";
    const decorators: string[] = [];
    for (let j = line - 2; j >= 0 && /^\s*@/.test(lines[j]!); j--) decorators.push(lines[j]!.trim());
    if (decorators.some((d) => /^@staticmethod\b/.test(d))) return { cls, kind: "static" };
    return { cls, kind: "method" }; // instance and class methods bind their first parameter
  }
  return { kind: "function" };
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Python module path candidates for a file: `app/dao/student.py` → `app.dao.student`, `dao.student`, `student`. */
export function pyModules(file: string): string[] {
  const parts = file.replace(/\.py$/, "").split("/");
  if (parts[parts.length - 1] === "__init__") parts.pop();
  const out: string[] = [];
  for (let i = Math.max(0, parts.length - 4); i < parts.length; i++) out.push(parts.slice(i).join("."));
  return out.filter((m) => /^[A-Za-z_][\w.]*$/.test(m));
}

/** Regex for JS import specifiers that can name `file`: `../lib/db`, `./db.js`, `@/lib/db`, `./db/index`. */
export function jsSpecRegex(file: string): string {
  const noExt = file.replace(EXT.javascript, "");
  const parts = noExt.split("/");
  const isIndex = parts[parts.length - 1] === "index" && parts.length > 1;
  const base = esc(isIndex ? parts[parts.length - 2]! : parts[parts.length - 1]!);
  const tail = isIndex ? `${base}(?:/index)?` : base;
  return `^(?:\\.{1,2}/|[~#@]/|src/)(?:.*/)?${tail}(?:\\.[cm]?[jt]sx?)?$`;
}

// ---- rule text ------------------------------------------------------------------------------

const JS_PARAM_SOURCES = `      - patterns:
          - pattern-either:
              - pattern: function $XDF(..., $XDP, ...) {...}
              - pattern: $XDF = function (..., $XDP, ...) {...}
              - pattern: $XDF = (..., $XDP, ...) => $XDB
              - pattern: $XDO.$XDF = function (..., $XDP, ...) {...}
              - pattern: $XDO.$XDF = (..., $XDP, ...) => $XDB
              - pattern: |
                  class $XDC {
                    ...
                    $XDF(..., $XDP, ...) {...}
                    ...
                  }
              - pattern: '{..., $XDF(..., $XDP, ...) {...}, ...}'
              - pattern: '{..., $XDF: (..., $XDP, ...) => $XDB, ...}'
              - pattern: '{..., $XDF: function (..., $XDP, ...) {...}, ...}'
          - focus-metavariable: $XDP
`;

const PY_PARAM_SOURCES = `      - patterns:
          - pattern: |
              def $XDF(..., $XDP, ...):
                ...
          - focus-metavariable: $XDP
`;

/** Argument lists that put tainted data in the summarised parameter: by position, and (Python) by keyword. */
function args(s: DynSummary, lang: DynLang): string[] {
  const out: string[] = [];
  if (s.index !== undefined) out.push(`${Array.from({ length: s.index }, (_, i) => `$XA${i}, `).join("")}$XARG, ...`);
  if (lang === "python" && /^[A-Za-z_]\w*$/.test(s.param)) out.push(`..., ${s.param}=$XARG, ...`);
  return out;
}

const indent = (text: string, n: number) => text.replace(/^(?=.)/gm, " ".repeat(n));

/**
 * One sink block for JS summaries that share a rule, label and argument position: the function names
 * and module specifiers become alternations, which keeps the rule small on large projects. The name
 * bound to `$XF<id>` (and `$XSPEC`) tells which summary a result went through (`resolve`).
 */
function jsSinkPattern(id: number, members: DynSummary[]): string {
  const s = members[0]!;
  const f = `$XF${id}`;
  const calls = (callee: string) =>
    args(s, "javascript")
      .map((a) => `- pattern: ${callee}(${a})`)
      .join("\n");
  const body = `- pattern-either:
    - patterns:
        - pattern-either:
            - pattern-inside: |
                $XV = require("$XSPEC");
                ...
            - pattern-inside: |
                import $XV from "$XSPEC";
                ...
            - pattern-inside: |
                import * as $XV from "$XSPEC";
                ...
            - pattern-inside: |
                import { $XV } from "$XSPEC";
                ...
            - pattern-inside: |
                const { $XV } = require("$XSPEC");
                ...
            - pattern-inside: |
                $XV = require("$XSPEC").$XMEM;
                ...
        - pattern-either:
${indent(calls(`$XV.${f}`), 12)}
    # An instance of an imported class: \`const dao = new OrdersDAO(db); dao.find(...)\`.
    - patterns:
        - pattern-either:
            - pattern-inside: |
                $XV = require("$XSPEC");
                ...
            - pattern-inside: |
                $XV = require("$XSPEC").$XMEM;
                ...
            - pattern-inside: |
                const { $XV } = require("$XSPEC");
                ...
            - pattern-inside: |
                import $XV from "$XSPEC";
                ...
            - pattern-inside: |
                import { $XV } from "$XSPEC";
                ...
        - pattern-inside: |
            $XO = new $XV(...);
            ...
        - pattern-either:
${indent(calls(`$XO.${f}`), 12)}
    - patterns:
        - pattern-either:
            - pattern-inside: |
                import { ${f} } from "$XSPEC";
                ...
            - pattern-inside: |
                const { ${f} } = require("$XSPEC");
                ...
        - pattern-either:
${indent(calls(f), 12)}
- metavariable-regex:
    metavariable: ${f}
    regex: ^(?:${[...new Set(members.map((m) => esc(m.name)))].join("|")})$
- metavariable-regex:
    metavariable: $XSPEC
    regex: ${[...new Set(members.map((m) => jsSpecRegex(m.file)))].map((r) => `(?:${r})`).join("|")}
- focus-metavariable: $XARG`;
  return `      - patterns:\n${indent(body, 10)}\n`;
}

function pySinkPattern(s: DynSummary): string {
  const f = `$XF${s.id}`;
  const mods = pyModules(s.file);
  const base = mods[mods.length - 1]!.split(".").pop()!;
  const parent = s.file.split("/").slice(-2, -1)[0];
  const modEnd = `^\\.*(?:\\w+[ .])*${esc(base)}$`;
  const parentEnd = parent && /^\w+$/.test(parent) ? `^\\.+$|^\\.*(?:\\w+[ .])*${esc(parent)}$` : "^\\.+$";
  const calls = (callee: string) => args(s, "python").map((a) => `- pattern: ${callee}(${a})`);
  const alts: string[] = [];
  if (s.kind === "function") {
    for (const m of mods) alts.push(...calls(`${m}.${f}`));
    alts.push(`- patterns:
    - pattern-inside: |
        from $XM import ${f}
        ...
    - metavariable-regex:
        metavariable: $XM
        regex: ${modEnd}
    - pattern-either:
${indent(calls(f).join("\n"), 8)}`);
    alts.push(`- patterns:
    - pattern-inside: |
        from $XM import $XV
        ...
    - metavariable-regex:
        metavariable: $XM
        regex: ${parentEnd}
    - metavariable-regex:
        metavariable: $XV
        regex: ^${esc(base)}$
    - pattern-either:
${indent(calls(`$XV.${f}`).join("\n"), 8)}`);
  } else if (s.cls) {
    // Static methods are called on the class; other methods on an instance the module exports.
    if (s.kind === "static") for (const m of mods) alts.push(...calls(`${m}.${s.cls}.${f}`));
    alts.push(`- patterns:
    - pattern-inside: |
        from $XM import $XV
        ...
    - metavariable-regex:
        metavariable: $XM
        regex: ${modEnd}
    - metavariable-regex:
        metavariable: $XV
        regex: ${s.kind === "static" ? `^${esc(s.cls)}$` : `^(?!${esc(s.cls)}$)\\w+$`}
    - pattern-either:
${indent(calls(`$XV.${f}`).join("\n"), 8)}`);
  }
  const body = `- pattern-either:
${indent(alts.join("\n"), 4)}
- metavariable-regex:
    metavariable: ${f}
    regex: ^${esc(s.name)}$
- focus-metavariable: $XARG`;
  return `      - patterns:\n${indent(body, 10)}\n`;
}

/** The injected sink for a group of summaries (one summary for Python), numbered `id`. */
export function dynSinkPattern(lang: DynLang, id: number, members: DynSummary[]): string {
  const s = members[0]!;
  const text = lang === "python" ? pySinkPattern({ ...s, id }) : jsSinkPattern(id, members);
  return s.label ? text.replace(/^ {6}- patterns:\n/, `      - requires: ${s.label}\n        patterns:\n`) : text;
}

/** Labels a rule's sources assign (`- label: OBJ`), in order; empty for an unlabelled rule. Pure. */
export function sourceLabels(text: string): string[] {
  const sources = ruleSections(text).get("pattern-sources") ?? "";
  return [...new Set([...sources.matchAll(/^ {6}- label:\s*(\w+)/gm)].map((m) => m[1]!))];
}

/** The parameter sources, each carrying `label` when the rule's sinks require labels. */
const paramSources = (lang: DynLang, label?: string) => {
  const base = lang === "python" ? PY_PARAM_SOURCES : JS_PARAM_SOURCES;
  return label ? base.replace(/^ {6}- patterns:\n/, `      - label: ${label}\n        patterns:\n`) : base;
};

// ---- project index --------------------------------------------------------------------------

async function sourceFiles(root: string, ignores: string[], lang: DynLang): Promise<string[]> {
  const entries = await readdir(root, { withFileTypes: true, recursive: true });
  return entries
    .filter((e) => e.isFile() && EXT[lang].test(e.name) && !/\.d\.ts$/.test(e.name) && !/\.min\.js$/.test(e.name))
    .map((e) => relative(root, join(e.parentPath, e.name)).split(sep).join("/"))
    .filter((p) => !SKIP_DIR.test(`/${p}`) && !isIgnored(p, ignores));
}

/** Function names called in each file (`name(`), and the files' text for import checks. */
interface Index {
  calls: Map<string, Set<string>>;
  text: Map<string, string>;
}

/** Module names a file is imported by: `db` for `lib/db.js`, `student` for `dao/student.py`, the folder for an index file. */
export function moduleBase(file: string): string {
  const parts = file.replace(/\.[^./]+$/, "").split("/");
  const last = parts[parts.length - 1]!;
  return (last === "index" || last === "__init__") && parts.length > 1 ? parts[parts.length - 2]! : last;
}

/**
 * Worth injecting? Only when another file calls `name(` and imports the defining module (its base name
 * appears in an import line). Route handlers and same-file helpers would otherwise add patterns that
 * never match. Pure.
 */
export function calledFromImporter(index: Index, lang: DynLang, file: string, name: string): boolean {
  return callersOf(index, lang, file, name).length > 0;
}

/** Other files that call `name(` and import the module `file` defines. Pure. */
export function callersOf(index: Index, lang: DynLang, file: string, name: string): string[] {
  const base = moduleBase(file);
  const imports =
    lang === "python"
      ? new RegExp(
          `^\\s*(?:from\\s+[\\w.]*\\b${esc(base)}\\b[\\w.]*\\s+import|from\\s+[\\w.]+\\s+import\\s+[^\\n]*\\b${esc(base)}\\b|import\\s+[\\w.]*\\b${esc(base)}\\b)`,
          "m",
        )
      : new RegExp(`(?:from|require\\s*\\()\\s*['"\`][^'"\`]*\\b${esc(base)}(?:/index)?(?:\\.[cm]?[jt]sx?)?['"\`]`);
  return [...(index.calls.get(name) ?? [])].filter((f) => f !== file && imports.test(index.text.get(f) ?? ""));
}

/** Module names other files import: the last segment of each import specifier or imported name. Pure. */
export function importedBases(lang: DynLang, text: string): Set<string> {
  const out = new Set<string>();
  const last = (spec: string) =>
    spec
      .replace(/\.[cm]?[jt]sx?$/, "")
      .replace(/\/index$/, "")
      .split(/[/.]/)
      .filter(Boolean)
      .pop();
  if (lang === "python") {
    for (const m of text.matchAll(/^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+\(?([^\n)]*)/gm)) {
      const b = last(m[1]!);
      if (b) out.add(b);
      for (const n of m[2]!.split(",")) out.add(n.trim().split(/\s+/)[0]!);
    }
    for (const m of text.matchAll(/^[ \t]*import[ \t]+([\w.]+)/gm)) {
      const b = last(m[1]!);
      if (b) out.add(b);
    }
  } else {
    for (const m of text.matchAll(/(?:\bfrom|\brequire\s*\()\s*['"`]([^'"`\n]+)['"`]/g)) {
      if (!/^(?:\.{1,2}\/|[~#@]\/|src\/)/.test(m[1]!)) continue; // npm packages are not project modules
      const b = last(m[1]!);
      if (b) out.add(b);
    }
  }
  out.delete("");
  return out;
}

/**
 * Summary rounds: each adds one link to a call chain (handler → service → repository is three). Every
 * round is an Opengrep start-up, so the limit is lower than Java's.
 */
export const MAX_ROUNDS = 3;

/** Files above this size are vendored bundles, not code someone wrote; summary passes skip them. */
const MAX_SUMMARY_BYTES = 150_000;

// ---- build ----------------------------------------------------------------------------------

export interface DynXfileResult {
  /** Request rules whose sinks are only the injected ones: run on `callers`, next to the plain rules. */
  rulesDir: string;
  sinks: DynSummary[];
  callers: string[];
  /** The summary an injected-sink result went through (its inner sink is where the finding belongs). */
  resolve: (r: XfResult) => DynSummary | undefined;
  rounds: number;
}

const mv = (r: XfResult, name: string) => r.extra.metavars?.[name];
/** A rule key with its body; left out when empty (Opengrep rejects `key:` with no value). */
const section = (key: string, body: string | undefined) => (body?.trim() ? `    ${key}:\n${body}` : "");
const relPath = (p: string) => p.replace(/\\/g, "/").replace(/^\.\//, "");

/**
 * Build cross-file summaries for one language's rules at `rulesDir` and write rule copies that use
 * them. Returns undefined when nothing crosses files (no summaries, so the plain rules are as good).
 */
export async function buildDynXfile(
  root: string,
  ignores: string[],
  rulesDir: string,
  lang: DynLang,
  run: Runner,
): Promise<DynXfileResult | undefined> {
  const files = await sourceFiles(root, ignores, lang);
  if (files.length < 2) return undefined;
  const index: Index = { calls: new Map(), text: new Map() };
  const imported = new Set<string>();
  for (const f of files) {
    const text = await readFile(join(root, f), "utf8").catch(() => "");
    index.text.set(f, text);
    for (const b of importedBases(lang, text)) imported.add(b);
    for (const m of text.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)) {
      const set = index.calls.get(m[1]!) ?? new Set<string>();
      index.calls.set(m[1]!, set.add(f));
    }
  }

  const rules = new Map<string, string>();
  for (const name of (await readdir(rulesDir)).filter((n) => n.endsWith(".yml")).sort()) {
    rules.set(name.slice(0, -4), await readFile(join(rulesDir, name), "utf8"));
  }
  const requestRules = [...rules].filter(([, t]) => isDynRequestRule(t));
  if (!requestRules.length) return undefined;
  // Summaries only matter for modules another file imports. Later rounds only need the files that call
  // a function summarised so far (that is how a chain grows one link per round).
  const modules = files.filter((f) => imported.has(moduleBase(f)) && (index.text.get(f)?.length ?? 0) <= MAX_SUMMARY_BYTES);
  if (!modules.length) return undefined;

  const sinks: DynSummary[] = [];
  const keys = new Set<string>();
  /** `base|name` → defining file; a second file with the same pair makes the pair ambiguous. */
  const definedIn = new Map<string, string>();
  const ambiguous = new Set<string>();
  const live = () => sinks.filter((s) => !ambiguous.has(`${moduleBase(s.file)}|${s.name}`));
  /** Injected sink groups of the rules written last, by the id their `$XF<id>` carries. */
  let groups: DynSummary[][] = [];
  const injected = (rule: string) => {
    const buckets = new Map<string, DynSummary[]>();
    for (const s of live().filter((x) => x.rule === rule)) {
      const key = lang === "python" ? String(s.id) : `${s.label ?? ""}|${s.index}`;
      buckets.set(key, [...(buckets.get(key) ?? []), s]);
    }
    return [...buckets.values()].map((members) => dynSinkPattern(lang, groups.push(members) - 1, members)).join("");
  };
  /** The summary a result's injected sink stands for. */
  const resolve = (r: XfResult): DynSummary | undefined => {
    const id = injectedSink(r);
    const members = id === undefined ? undefined : groups[id];
    if (!members || members.length < 2) return members?.[0];
    const name = mv(r, `$XF${id}`)?.abstract_content;
    const spec = mv(r, "$XSPEC")?.abstract_content ?? "";
    const named = members.filter((m) => m.name === name);
    return named.find((m) => new RegExp(jsSpecRegex(m.file)).test(spec)) ?? named[0];
  };

  /**
   * Round 1 runs each rule's own sinks over every imported module. Later rounds only need the injected
   * sinks (the rule's own sinks were already summarised for every module), which keeps them cheap.
   */
  const writeSummaryRules = async (dir: string, first: boolean) => {
    groups = [];
    for (const [id, text] of requestRules) {
      const extra = injected(id);
      if (!first && !extra) continue;
      const sec = ruleSections(text);
      const opt = sec.get("options");
      const labels = sourceLabels(text);
      for (const label of labels.length ? labels : [undefined]) {
        const ruleId = `xf-param-${id}${label ? `--${label}` : ""}`;
        await writeFile(
          join(dir, `${ruleId}.yml`),
          `rules:
  - id: ${ruleId}
    languages: ${sec.get("languages") ?? `[${lang}]\n`}    severity: INFO
    message: summary
    mode: taint
${section("options", opt)}    pattern-sources:
${paramSources(lang, label)}${section("pattern-propagators", sec.get("pattern-propagators"))}${section("pattern-sanitizers", sec.get("pattern-sanitizers"))}    pattern-sinks:
${first ? (sec.get("pattern-sinks") ?? "") : ""}${extra}`,
        );
      }
    }
  };

  let rounds = 0;
  let targets = modules;
  for (; rounds < MAX_ROUNDS; rounds++) {
    const dir = await mkdtemp(join(tmpdir(), "hagstone-dynxf-"));
    const results = await writeSummaryRules(dir, rounds === 0)
      .then(() => run(dir, targets))
      .finally(() => rm(dir, { recursive: true, force: true }));
    let added = 0;
    const newNames = new Set<string>();
    for (const r of results) {
      const [rule = "", label] = (r.check_id.split(".").pop() ?? "").replace(/^xf-param-/, "").split("--");
      const p = mv(r, "$XDP");
      const file = relPath(r.path);
      const text = index.text.get(file);
      if (!p || p.start?.offset === undefined || text === undefined) continue;
      if (!/^[A-Za-z_$][\w$]*$/.test(p.abstract_content)) continue;
      const pos = paramPosition(text, p.start.offset);
      if (!pos) continue;
      const name = functionNameAt(text, pos.open);
      if (!name) continue;
      let kind: DynSummary["kind"] = "function";
      let cls: string | undefined;
      let index_: number | undefined = pos.keywordOnly ? undefined : pos.index;
      if (lang === "python") {
        const ctx = pyContext(text, text.slice(0, pos.open).split("\n").length);
        if (ctx === "nested") continue;
        ({ kind, cls } = ctx);
        if (kind === "method" && index_ !== undefined) {
          if (index_ === 0) continue; // self / cls
          index_--;
        }
      }
      if (!calledFromImporter(index, lang, file, name)) continue;
      const key = `${rule}|${label ?? ""}|${file}|${name}|${pos.index}`;
      if (keys.has(key)) continue;
      keys.add(key);
      const pair = `${moduleBase(file)}|${name}`;
      const first = definedIn.get(pair);
      if (first === undefined) definedIn.set(pair, file);
      else if (first !== file) ambiguous.add(pair);
      const inner = resolve(r)?.inner ?? locOf(r);
      sinks.push({
        id: sinks.length,
        rule,
        file,
        name,
        cls,
        kind,
        index: index_,
        param: p.abstract_content,
        label,
        inner,
      });
      newNames.add(name);
      added++;
    }
    if (!added) break;
    targets = modules.filter((f) => [...newNames].some((n) => index.calls.get(n)?.has(f)));
    if (!targets.length) break;
  }
  if (!live().length) return undefined;

  // Files that call a summarised function through an import of its module: only these can reach an
  // injected sink, so the extra pass runs on them alone.
  const callers = new Set<string>();
  for (const s of live()) for (const f of callersOf(index, lang, s.file, s.name)) callers.add(f);

  const out = await mkdtemp(join(tmpdir(), `hagstone-${basename(rulesDir)}-rules-`));
  groups = [];
  try {
    for (const [id, text] of requestRules) {
      const extra = injected(id);
      if (extra) await writeFile(join(out, `${id}.yml`), replaceSection(text, "pattern-sinks", extra));
    }
  } catch (e) {
    await rm(out, { recursive: true, force: true });
    throw e;
  }
  return { rulesDir: out, sinks, callers: [...callers].sort(), rounds: rounds + 1, resolve };
}

/** `text` with the body of one 4-space rule key replaced. Pure. */
export function replaceSection(text: string, key: string, body: string): string {
  const marker = `    ${key}:\n`;
  const start = text.indexOf(marker);
  if (start < 0) return text;
  const from = start + marker.length;
  const next = text.slice(from).search(/^ {4}[a-z-]+:/m);
  return text.slice(0, from) + body + (next < 0 ? "" : text.slice(from + next));
}
