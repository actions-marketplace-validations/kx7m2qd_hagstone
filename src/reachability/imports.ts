/**
 * Static import extraction for JS/TS and Python. Regex-based on purpose: it only has to answer
 * "is package X imported anywhere?", and every mistake it makes must lean towards "imported"
 * (a wrong "unreachable" hides real risk; a wrong "reachable" only costs noise). So strings that
 * look like imports count as imports. JS comments and TypeScript type-only imports don't: they
 * never load anything (`/** @type {import('x').Config} *\/` is how a JS config file names its type),
 * and counting them made whole build toolchains look like production code.
 */

export interface ImportHit {
  /** npm package name (`@scope/name` or `name`) or Python top-level module. */
  name: string;
  line: number;
}

export interface FileImports {
  imports: ImportHit[];
  /** Line of an import whose target is computed at runtime (`require(x)`, `import_module(x)`). */
  dynamicLine?: number;
}

const lineAt = (text: string, index: number): number => {
  let n = 1;
  for (let i = text.indexOf("\n"); i !== -1 && i < index; i = text.indexOf("\n", i + 1)) n++;
  return n;
};

/** `lodash/merge` → `lodash`, `@a/b/c` → `@a/b`; relative, absolute, URL and builtin specifiers → undefined. */
export function npmPackageOf(spec: string): string | undefined {
  if (!spec || /^[./~#]/.test(spec) || /^[a-z][a-z0-9+.-]*:/i.test(spec)) return undefined; // ./x, /x, node:fs, https:
  const parts = spec.split("/");
  if (spec.startsWith("@")) return parts.length >= 2 && parts[1] ? `${parts[0]}/${parts[1]}` : undefined;
  return parts[0] || undefined;
}

// from 'x' · import 'x' · import('x') · require('x') · require.resolve('x') · export … from 'x'
const JS_STATIC = /(?:\bfrom|\bimport|\brequire(?:\.resolve)?)\s*\(?\s*(['"`])([^'"`\n]+)\1/g;
// A call whose argument is not a plain string literal, or is a template that starts with `${`.
const JS_DYNAMIC = /\b(?:require|import)\s*\(\s*(?!['")]|`(?!\$\{))/g;

/** After one of these (or at the start), a `/` starts a regex literal, not a division. */
const REGEX_BEFORE = /[(,=:[!&|?{};+\-*%<>~^]|\b(?:return|typeof|case|do|else|in|of|void|yield|await)$/;

/**
 * JS/TS source with comments blanked out (newlines kept, so line numbers stay right). Strings,
 * template literals and regex literals are skipped over so `"http://x"` or `/\/*$/` isn't taken
 * for a comment. When unsure whether a `/` starts a regex, it is treated as division: at worst a
 * comment stays in, which only ever adds imports.
 */
export function stripJsComments(text: string): string {
  let out = "";
  let i = 0;
  const n = text.length;
  const blank = (s: string) => s.replace(/[^\n]/g, " ");
  while (i < n) {
    const c = text[i]!;
    const next = text[i + 1];
    if (c === "/" && next === "/") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? n : end;
      out += blank(text.slice(i, stop));
      i = stop;
      continue;
    }
    if (c === "/" && next === "*") {
      const end = text.indexOf("*/", i + 2);
      const stop = end === -1 ? n : end + 2;
      out += blank(text.slice(i, stop));
      i = stop;
      continue;
    }
    if (c === "'" || c === '"' || c === "`") {
      let j = i + 1;
      while (j < n && text[j] !== c) {
        if (text[j] === "\\") j++;
        else if (c !== "`" && text[j] === "\n") break; // unterminated: stop at the line end
        j++;
      }
      out += text.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (c === "/") {
      const before = out.trimEnd();
      if (!before || REGEX_BEFORE.test(before.slice(-8))) {
        let j = i + 1;
        let inClass = false;
        while (j < n && text[j] !== "\n") {
          const d = text[j];
          if (d === "\\") j++;
          else if (d === "[") inClass = true;
          else if (d === "]") inClass = false;
          else if (d === "/" && !inClass) break;
          j++;
        }
        if (j < n && text[j] === "/") {
          out += text.slice(i, j + 1);
          i = j + 1;
          continue;
        }
      }
    }
    out += c;
    i++;
  }
  return out;
}

/** `import type { A } from 'x'` / `export type { A } from 'x'`: erased at compile time, so they load nothing. */
const TYPE_ONLY = /\b(?:import|export)\s+type\s+(?!from\b)[^;'"`]*?\bfrom\s*(['"])[^'"\n]+\1/g;

export function jsImports(source: string): FileImports {
  const text = stripJsComments(source).replace(TYPE_ONLY, (m) => m.replace(/[^\n]/g, " "));
  const imports: ImportHit[] = [];
  for (const m of text.matchAll(JS_STATIC)) {
    const spec = m[2] as string;
    if (spec.startsWith("${")) continue;
    const name = npmPackageOf(spec);
    if (name) imports.push({ name, line: lineAt(text, m.index) });
  }
  let dynamicLine: number | undefined;
  for (const m of text.matchAll(JS_DYNAMIC)) {
    // `function require(` / `.import(` method definitions are not dynamic imports.
    const before = text.slice(Math.max(0, m.index - 10), m.index);
    if (/(?:function\s+|\.)$/.test(before)) continue;
    dynamicLine = lineAt(text, m.index);
    break;
  }
  return dynamicLine === undefined ? { imports } : { imports, dynamicLine };
}

const PY_FROM = /^[ \t]*from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b/gm;
const PY_IMPORT = /^[ \t]*import[ \t]+([A-Za-z_][\w.]*(?:[ \t]*(?:as[ \t]+\w+)?[ \t]*,[ \t]*[A-Za-z_][\w.]*)*)/gm;
const PY_LITERAL_CALL = /\b(?:importlib\.import_module|import_module|__import__)\s*\(\s*(['"])([A-Za-z_][\w.]*)\1/g;
const PY_DYNAMIC = /\b(?:importlib\.import_module|import_module|__import__)\s*\(\s*(?!['"])/g;

export function pyImports(text: string): FileImports {
  const imports: ImportHit[] = [];
  const top = (dotted: string) => dotted.split(".")[0] as string;
  for (const m of text.matchAll(PY_FROM)) imports.push({ name: top(m[1] as string), line: lineAt(text, m.index) });
  for (const m of text.matchAll(PY_IMPORT)) {
    const line = lineAt(text, m.index);
    for (const part of (m[1] as string).split(",")) {
      const mod = part.trim().split(/\s+/)[0];
      if (mod) imports.push({ name: top(mod), line });
    }
  }
  for (const m of text.matchAll(PY_LITERAL_CALL)) imports.push({ name: top(m[2] as string), line: lineAt(text, m.index) });
  const dyn = PY_DYNAMIC.exec(text);
  PY_DYNAMIC.lastIndex = 0;
  return dyn ? { imports, dynamicLine: lineAt(text, dyn.index) } : { imports };
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * First line where `word` appears as a whole token. `/` may precede it so paths like
 * `/usr/bin/gunicorn` or `node_modules/.bin/vite` still count (over-matching is the safe side).
 * Not counted: right after a `.` (`~/.npm`, `app.py`), or as the first segment of an absolute
 * path that continues (`/tmp/x`): those name files and directories, not packages.
 */
export function findToken(text: string, word: string): number | undefined {
  const re = new RegExp(`(?<![\\w@.-])${escapeRe(word)}(?![\\w-])`, "g");
  for (const m of text.matchAll(re)) {
    const before = text.slice(Math.max(0, m.index - 2), m.index);
    const after = text[m.index + word.length];
    if (after === "/" && /(?:^|[\s"'=:(~])\/$/.test(m.index === 1 ? ` ${before}` : before)) continue;
    return lineAt(text, m.index);
  }
  return undefined;
}
