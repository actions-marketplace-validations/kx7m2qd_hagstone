import { readFile } from "node:fs/promises";
import { dirname, isAbsolute, join } from "node:path";
import { SEVERITY_ORDER, type Finding } from "./finding.js";

/**
 * A redirect, file path or URL finding whose value goes through a check first: `if not
 * _allow_redirect(url): return`, `if (!FileUtils.checkAllowDownload(name)) throw ...`,
 * `if (!p.normalize().startsWith(base)) return`, a call to `validateUrl(url)` that throws. The rules
 * can't see what such a check accepts (it is often in another function or file), so the finding stays,
 * lowered one level, with the check quoted so a reader can confirm it. Only checks on the flagged value
 * (or a variable made from it) count: `if not form.is_valid(): return` says nothing about `next`.
 *
 * Reads the project's own files locally; nothing leaves the machine.
 */

/** Rules about where a value points (a page, a file, a host), where an allowlist check is the fix. */
const GUARDED_RULES = /(?:open-redirect|path-traversal|path-join|upload-client-filename|ssrf|sanitizer-bypass)/;

/** Names of checks: `_allow_redirect`, `isSafeUrl`, `checkAllowDownload`, `validate_path`, `isPathInside`. */
const CHECK_NAME = /(?<!un)safe|(?<!in)valid|allow|check|sanitiz|verify|ensure|assert|whitelist|allowlist|permit|trusted|contain|within|inside/i;
/** Form and object validation (`form.is_valid()`) says nothing about where a value points. */
const NOT_A_CHECK = /^(?:is_?valid|isValid|valid|full_clean|validated?_data|checked)$/i;
const isCheckName = (n: string) => CHECK_NAME.test(n) && !NOT_A_CHECK.test(n);
/** A checker called on its own line, which throws on bad input: named for what it checks. */
const THROWING_CHECK =
  /^\s*(?:await\s+)?(?:[\w$]+\.)*(?:check|validate|verify|assert|ensure)\w*(?:url|uri|path|file|redirect|host|domain|origin|inside|within|allowed|safe|type|ssrf|internal|download|upload|name|extension|target)\w*\s*\(/i;
/** Containment tests written inline. */
const CONTAINMENT = /\.(?:startsWith|startswith|is_relative_to)\s*\(|commonpath\s*\(/;
const LEAVES = /\b(?:return|throw|raise|abort|continue|break)\b|HttpResponseForbidden|HttpResponseBadRequest|Http404|PermissionDenied/;
const DECL =
  /^\s*(?:(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b|(?:async\s+)?def\s|(?:public|private|protected|static|final)\b[^;=]*\(|(?!(?:if|for|while|switch|catch|with|else)\b)[\w$]+\s*\([^)]*\)\s*(?::\s*[\w<>[\]|, ]+)?\s*\{\s*$|.*=>\s*\{\s*$)/;
const NOT_NAMES = new Set([
  "if", "not", "and", "or", "in", "is", "return", "await", "new", "this", "self", "None", "null", "true", "false", "True",
  "False", "const", "let", "var", "String", "str", "int", "len", "request", "req", "res", "response", "get", "args",
]);

const MAX_REGION = 80;
const indent = (l: string) => /^\s*/.exec(l)![0].replace(/\t/g, "    ").length;
const MAX_REASON_SNIPPET = 100;

type Lines = string[];
const cache = new Map<string, Promise<Lines | undefined>>();

function linesOf(path: string): Promise<Lines | undefined> {
  let p = cache.get(path);
  if (!p) {
    p = readFile(path, "utf8").then(
      (t) => t.split(/\r?\n/),
      () => undefined,
    );
    cache.set(path, p);
  }
  return p;
}

/** Code without its string literals, so `throw new Error("Use a valid id")` doesn't read as a check. */
const code = (line: string) => line.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '""');
const identifiers = (text: string) => new Set([...text.matchAll(/[A-Za-z_$][\w$]*/g)].map((m) => m[0]).filter((n) => n.length > 1 && !NOT_NAMES.has(n)));
const mentions = (line: string, names: Set<string>) => [...identifiers(line)].some((n) => names.has(n));

/** First line of the function that contains `line` (0-based), looking at most MAX_REGION lines up. */
function regionStart(lines: Lines, line: number): number {
  for (let i = line - 1; i >= Math.max(0, line - MAX_REGION); i--) if (DECL.test(lines[i] ?? "")) return i;
  return Math.max(0, line - MAX_REGION);
}

/** The flagged value's names, widened through assignments in the region (`path = base + name` adds `name` and the other way round). */
function relatedNames(region: Lines, seed: Set<string>): Set<string> {
  const names = new Set(seed);
  for (let round = 0; round < 3; round++) {
    let grew = false;
    for (const l of region) {
      const m = /^\s*(?:(?:const|let|var|final|[\w<>[\]]+)\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[\w<>[\]|, ]+)?\s*=(?!=)\s*(.+)$/.exec(l);
      if (!m) continue;
      const [, lhs, rhs] = m;
      const rhsNames = identifiers(rhs!);
      if (names.has(lhs!)) for (const n of rhsNames) if (!names.has(n)) (names.add(n), (grew = true));
      if (!names.has(lhs!) && [...rhsNames].some((n) => names.has(n))) (names.add(lhs!), (grew = true));
    }
    if (!grew) break;
  }
  return names;
}

/** The condition of an `if` line: inside its parentheses (JS, Java) or before its colon (Python). */
function condition(l: string): string {
  const open = l.search(/\b(?:if|elif)\s*\(/);
  if (open >= 0) {
    let depth = 0;
    const from = l.indexOf("(", open);
    for (let i = from; i < l.length; i++) {
      if (l[i] === "(") depth++;
      if (l[i] === ")" && --depth === 0) return l.slice(from + 1, i);
    }
    return l.slice(from + 1);
  }
  const m = /\b(?:if|elif)\s+(.*?):\s*(?:#.*)?$/.exec(l);
  return m ? m[1]! : l;
}

/** An `if` whose condition runs over several lines (`if a and check(\n    b\n):`), joined into one line. */
function joinedLine(region: Lines, i: number): string {
  let text = region[i]!;
  let depth = 0;
  for (const ch of code(text)) depth += ch === "(" ? 1 : ch === ")" ? -1 : 0;
  for (let j = i + 1; depth > 0 && j < Math.min(region.length, i + 6); j++) {
    text += " " + region[j]!.trim();
    for (const ch of code(region[j]!)) depth += ch === "(" ? 1 : ch === ")" ? -1 : 0;
  }
  return text;
}

/** Request reads written inline at the use (`request.args.get("next")`, `req.query["to"]`), compared as text. */
function inlineReads(snippet: string): string[] {
  const out = [...snippet.matchAll(/[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\.get\(\s*["'][^"']+["']\s*\)|\[\s*["'][^"']+["']\s*\])/g)].map((m) => m[0]);
  return out.filter((e) => /\b(?:request|req|params|query|args|GET|POST|form)\b/.test(e)).map((e) => e.replace(/\s+/g, ""));
}
const hasRead = (text: string, reads: string[]) => reads.length > 0 && reads.some((r) => text.replace(/\s+/g, "").includes(r));

/** A condition that rejects traversal on its own terms: `..` segments, a leading `/`, an absolute path. Read with string literals kept. */
const REJECTS_TRAVERSAL = /["']\.\.["']|\.(?:startsWith|startswith)\(\s*["'][/\\]{1,2}["']\s*\)|\bisAbsolute\(|\bisabs\(/;
/** The value comes out of a signature check that raises on a forged value (Django's `signer.unsign`, `signing.loads`). */
const SIGNED = /=\s*(?:[\w$]+\.)*(?:unsign|unsign_object)\s*\(|=\s*signing\.loads\s*\(/;

/** A line that checks one of `names` and leaves when the check fails, or a call to a checker that throws. */
function guardAt(region: Lines, i: number, names: Set<string>): boolean {
  const l = code(region[i]!);
  if (!mentions(l, names)) return false;
  const isIf = /^\s*(?:}\s*else\s+)?if\b/.test(l) || /^\s*if\s*\(/.test(l);
  if (isIf) {
    const raw = joinedLine(region, i);
    const c = condition(code(raw));
    if (!mentions(c, names)) return false;
    const negated = /!\s*[\w$.(]|\bnot\s+[\w(]|===?\s*false|is\s+False/.test(c);
    const checks = CONTAINMENT.test(c) || [...identifiers(c)].some(isCheckName);
    const leaves = region.slice(i, i + 6).some((x) => LEAVES.test(x));
    // `if (value.startsWith("/") || value.contains("..")) throw ...`: rejects the bad shapes directly.
    const rejects = !negated && REJECTS_TRAVERSAL.test(condition(raw));
    return leaves && ((negated && checks) || rejects);
  }
  // `url = signer.unsign(request.GET.get("url"))`: a forged value raises before it is used.
  if (SIGNED.test(l)) return true;
  // `checkUploadFileType(file);` / `await validateUrl(url)` / `assertInside(base, p)`: a checker that throws.
  return THROWING_CHECK.test(l);
}

/** `from pkg.mod import fn` → candidate files for `fn` under `root`. */
function pythonImportFiles(lines: Lines, name: string, root: string): string[] {
  for (const l of lines) {
    const m = /^\s*from\s+([\w.]+)\s+import\s+(.+)$/.exec(l);
    if (!m || !new RegExp(`\\b${name}\\b`).test(m[2]!)) continue;
    const base = join(root, ...m[1]!.split("."));
    return [`${base}.py`, join(base, "__init__.py")];
  }
  return [];
}

/** Whether `fn`, defined in one of `files`, contains a check that leaves or throws. */
async function functionChecks(fn: string, files: string[]): Promise<string | undefined> {
  for (const file of files) {
    const lines = await linesOf(file);
    if (!lines) continue;
    const start = lines.findIndex((l) => new RegExp(`^\\s*(?:async\\s+)?def\\s+${fn}\\s*\\(|function\\s+${fn}\\s*\\(|\\b${fn}\\s*\\([^)]*\\)\\s*\\{`).test(l));
    if (start < 0) continue;
    const body = lines.slice(start + 1, start + 1 + MAX_REGION);
    const end = body.findIndex((l) => DECL.test(l) && !/^\s{4,}/.test(l));
    const own = end < 0 ? body : body.slice(0, end);
    const params = identifiers((lines[start]!.match(/\(([^)]*)\)/) ?? ["", ""])[1]!);
    for (let i = 0; i < own.length; i++) {
      const l = condition(code(own[i]!));
      const checks = /\bif\b/.test(own[i]!) && (CONTAINMENT.test(l) || [...identifiers(l)].some((n) => isCheckName(n) && n !== fn && !params.has(n)));
      if (checks && mentions(l, params) && own.slice(i, i + 4).some((x) => LEAVES.test(x))) return `${fn}() checks it: \`${l.trim().slice(0, MAX_REASON_SNIPPET)}\``;
    }
  }
  return undefined;
}

async function findGuard(f: Finding, root: string): Promise<string | undefined> {
  const points = [...(f.dataflow ?? []), { path: f.location.path, line: f.location.startLine, snippet: f.location.snippet }];
  const seed = new Set<string>();
  for (const p of points) for (const n of identifiers(p.snippet ?? "")) seed.add(n);
  const seen = new Set<string>();
  for (const p of points) {
    const key = `${p.path}:${p.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const abs = isAbsolute(p.path) ? p.path : join(root, p.path);
    const lines = await linesOf(abs);
    if (!lines || p.line < 1) continue;
    const start = regionStart(lines, p.line - 1);
    const region = lines.slice(start, p.line - 1);
    const names = relatedNames(region, seed);
    for (let i = 0; i < region.length; i++) {
      if (guardAt(region, i, names)) return `\`${region[i]!.trim().slice(0, MAX_REASON_SNIPPET)}\` (${p.path}:${start + i + 1})`;
    }
    // `if url and _allow_redirect(url): return redirect(url)`: the use is inside the block a check opens.
    const at = lines[p.line - 1] ?? "";
    const reads = inlineReads(at);
    for (let i = Math.max(0, region.length - 5); i < region.length; i++) {
      const raw = joinedLine(region, i);
      const l = condition(code(raw));
      const opens = /^\s*(?:}\s*else\s+)?(?:if|elif)\b/.test(region[i]!) && !/!\s*[\w$.(]|\bnot\s+[\w(]/.test(l);
      const checks = CONTAINMENT.test(l) || [...identifiers(l)].some(isCheckName);
      // `if request.args.get("next") and is_safe_url(request.args.get("next")):` then `redirect(request.args.get("next"))`.
      const about = mentions(l, names) || hasRead(condition(raw), reads);
      if (opens && checks && about && indent(at) > indent(region[i]!)) return `\`${raw.trim().slice(0, MAX_REASON_SNIPPET)}\` (${p.path}:${start + i + 1})`;
    }
    // `next_path = get_next_path(unsafe)`: a helper the value passes through, which does the check itself.
    for (let i = 0; i < region.length; i++) {
      const m = /^\s*([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:[\w$]+\.)*([A-Za-z_$][\w$]*)\s*\(/.exec(region[i]!);
      if (!m || !names.has(m[1]!)) continue;
      const fn = m[2]!;
      const files = [abs, ...pythonImportFiles(lines, fn, root), ...pythonImportFiles(lines, fn, dirname(abs))];
      const inner = await functionChecks(fn, files);
      if (inner) return `${inner} (called at ${p.path}:${start + i + 1})`;
    }
  }
  return undefined;
}

/** A value the app fixes: a setting, an UPPER_CASE constant, a route it reverses. */
const FIXED = String.raw`(?:settings\.[A-Z][A-Z0-9_]*|[A-Z][A-Z0-9_]{2,}|(?:[\w.]+\.)?(?:reverse|url_for)\((?:[^()]|\([^()]*\))*\))`;
const ESC = (n: string) => n.replace(/[$]/g, "\\$&");

/**
 * Redirect targets that start with a fixed value followed by `?`, or with a full `https://host/` literal:
 * the request picks only the query or the path, not the site (`settings.PUSHOVER_URL + "?" + urlencode(...)`,
 * `f"{reverse('detail')}?{query}"`). Returns the fixed part.
 */
async function fixedPrefix(f: Finding, root: string): Promise<string | undefined> {
  if (!/open-redirect/.test(f.ruleId)) return undefined;
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = await linesOf(abs);
  const sink = lines?.[f.location.startLine - 1];
  if (!lines || !sink) return undefined;
  const region = lines.slice(regionStart(lines, f.location.startLine - 1), f.location.startLine - 1).join("\n");
  const direct = new RegExp(String.raw`(?:redirect|Redirect\w*)\(\s*(?:(${FIXED})\s*\+\s*["']\?|f["']\{(${FIXED})\}\?|["'\`](https?://[\w.-]+(?::\d+)?/))`).exec(sink);
  if (direct) return direct[1] ?? direct[2] ?? direct[3];
  for (const name of identifiers(sink)) {
    const n = ESC(name);
    // `url = settings.X + "?" + ...` (possibly wrapped in parentheses over several lines).
    const query = new RegExp(String.raw`\b${n}\s*=\s*\(?\s*(${FIXED})\s*\+\s*["']\?`).exec(region);
    if (query) return query[1];
    // `url = reverse(...)` and then `redirect(f"{url}?{...}")` or `redirect(url + "?" + ...)`.
    const base = new RegExp(String.raw`\b${n}\s*=\s*(${FIXED})\s*$`, "m").exec(region);
    if (base && new RegExp(String.raw`f["']\{${n}\}\?|\b${n}\s*\+\s*["']\?`).test(sink)) return base[1];
    // `url = reverse(...)` (over several lines), then only `url += f"?{...}"`, then `redirect(url)`.
    const begin = new RegExp(String.raw`^\s*${n}\s*=\s*((?:[\w.]+\.)?(?:reverse|url_for)\(|settings\.[A-Z][A-Z0-9_]*\b|[A-Z][A-Z0-9_]{2,}\b)`, "m").exec(region);
    if (begin && new RegExp(String.raw`\(\s*${n}\s*\)`).test(sink)) {
      const later = region.slice(begin.index + begin[0].length);
      const writes = [...later.matchAll(new RegExp(String.raw`^\s*${n}\s*(\+?=)(?!=)\s*(.*)$`, "gm"))];
      if (writes.length && writes.every((w) => w[1] === "+=" && /^f?["']\?/.test(w[2]!))) return begin[1]!.endsWith("(") ? `${begin[1]}...)` : begin[1];
    }
  }
  return undefined;
}

/** Python's own route builders. They name a page of this app; request data can't choose the site. */
const ROUTE_CALL = /^(?:(?:flask|django\.urls|urls)\.)?(?:url_for|reverse)\(/;

/** `text` up to the first comma or `)` outside any bracket, and whether it closed there. */
function firstArgument(text: string): string | undefined {
  let depth = 0;
  const bare = text.replace(/(["'])(?:\\.|(?!\1).)*\1/g, (s) => "_".repeat(s.length));
  for (let i = 0; i < bare.length; i++) {
    if ("([{".includes(bare[i]!)) depth++;
    else if (")]}".includes(bare[i]!)) {
      if (depth-- === 0) return text.slice(0, i).trim();
    } else if (bare[i] === "," && depth === 0) return text.slice(0, i).trim();
  }
  return undefined;
}

/** Whether `expr` is one whole route-builder call. `**values` is out: request data could set `_scheme` and the like. */
function isRouteCall(expr: string): boolean {
  const e = expr.trim();
  // The first argument of `(e)` is `e` only when the call is the whole expression.
  return ROUTE_CALL.test(e) && e.endsWith(")") && !e.includes("**") && firstArgument(`${e})`) === e;
}

/** The statement starting at line `i`, joined while its brackets are open, and the line after it. */
function statementAt(lines: Lines, i: number): { text: string; next: number } {
  let text = "";
  let depth = 0;
  let j = i;
  do {
    const l = lines[j]!.replace(/\s#\s.*$/, "").trim();
    text += (text && !/[([{]$/.test(text) ? " " : "") + l;
    for (const ch of code(l)) depth += "([{".includes(ch) ? 1 : ")]}".includes(ch) ? -1 : 0;
    j++;
  } while (depth > 0 && j < lines.length);
  return { text: text.replace(/,\s*\)/g, ")"), next: j };
}

/** Whether every `return` of the function `name` (declared here or imported) is a route-builder call. */
async function returnsRoute(lines: Lines, file: string, root: string, name: string): Promise<boolean> {
  for (const candidate of [file, ...pythonImportFiles(lines, name, root), ...pythonImportFiles(lines, name, dirname(file))]) {
    const other = await linesOf(candidate);
    const defs = other?.flatMap((l, i) => (new RegExp(`^def\\s+${name}\\s*\\(`).test(l) ? [i] : []));
    if (!other || !defs?.length) continue;
    // A decorator can replace what the function returns.
    if (defs.length > 1 || other[defs[0]! - 1]?.startsWith("@")) return false;
    const body = functionBody(other, defs[0]!)!.text.slice(1);
    const returns = body.flatMap((l, i) => (/(?<![\w.])return\b/.test(code(l)) ? [i] : []));
    return returns.length > 0 && returns.every((i) => isRouteCall(statementAt(body, i).text.replace(/^.*?(?<![\w.])return\b/, "")));
  }
  return false;
}

/**
 * A Python redirect whose target the app builds itself: a `url_for`/`reverse` call, a variable only ever
 * assigned one, or a function that only returns one. Returns what built it.
 */
async function builtRoute(f: Finding, root: string): Promise<string | undefined> {
  if (f.ruleId !== "py-open-redirect") return undefined;
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = await linesOf(abs);
  const at = f.location.startLine - 1;
  if (!lines?.[at]) return undefined;
  const sink = statementAt(lines, at).text;
  const open = /(?:\bredirect|Redirect\w*)\(/.exec(sink);
  const target = open && firstArgument(sink.slice(open.index + open[0].length));
  if (!target) return undefined;
  if (isRouteCall(target)) return `\`${target.slice(0, MAX_REASON_SNIPPET)}\``;
  const called = /^([A-Za-z_]\w*)\(/.exec(target)?.[1];
  if (called) return firstArgument(`${target})`) === target && (await returnsRoute(lines, abs, root, called)) ? `\`${called}()\`, which only returns a built route` : undefined;
  if (!/^[A-Za-z_]\w*$/.test(target)) return undefined;
  // Every other line of the function that names the variable must assign it a route.
  const start = regionStart(lines, at);
  if (!/^\s*(?:async\s+)?def\s/.test(lines[start]!)) return undefined;
  const mention = new RegExp(`(?<![\\w.])${target}(?!\\w)(?!\\s*=(?!=)[^()]*[,)])`);
  let first: string | undefined;
  let body: number | undefined;
  for (let i = start; i < at; ) {
    const { text, next } = statementAt(lines, i);
    if (i > start && body === undefined && lines[i]!.trim()) body = indent(lines[i]!);
    if (mention.test(code(text))) {
      const value = new RegExp(`^${target}\\s*=(?!=)\\s*(.*)$`).exec(text)?.[1];
      if (!value || !isRouteCall(value)) return undefined;
      // One assignment has to run on every path, or the name may come from somewhere else.
      if (indent(lines[i]!) === body) first ??= value;
    }
    i = next;
  }
  return first ? `\`${target} = ${first.slice(0, MAX_REASON_SNIPPET)}\`` : undefined;
}

function oneLower(s: Finding["severity"]): Finding["severity"] {
  return SEVERITY_ORDER[Math.min(SEVERITY_ORDER.indexOf(s) + 1, SEVERITY_ORDER.length - 1)]!;
}

/** Lower redirect/path/URL findings whose value is checked before use, quoting the check. Mutates in place. */
export async function applyGuards(findings: Finding[], root: string): Promise<void> {
  cache.clear();
  for (const f of findings) {
    if (f.category !== "code" || f.lowered || !GUARDED_RULES.test(f.ruleId)) continue;
    const lower = oneLower(f.severity);
    if (lower === f.severity) continue;
    const fixed = await fixedPrefix(f, root);
    const route = fixed ? undefined : await builtRoute(f, root);
    const guard = fixed || route ? undefined : await findGuard(f, root);
    const reason = route
      ? `The address is built by the app's own route builder (${route}), so the request can't choose the site. Lowered one level; confirm the builder adds no host taken from the request.`
      : fixed
      ? `The address starts with a fixed value (\`${fixed.slice(0, MAX_REASON_SNIPPET)}\`) and request data only follows it, so the request can't choose the site. Lowered one level; confirm the fixed part is a full URL or a path with a single leading \`/\`.`
      : guard
        ? `A check runs on this value first: ${guard}. Hagstone can't see everything it accepts. Lowered one level; confirm it rejects other hosts, absolute URLs and \`..\` paths as this use needs.`
        : undefined;
    if (!reason) continue;
    f.lowered = { reason, originalSeverity: f.severity };
    f.severity = lower;
  }
  cache.clear();
}

/** `res.send(name)` or `res.status(400).send(name)`: a bare variable, nothing added to it. */
const SENDS_VARIABLE = /\.(?:send|write|end)\(\s*([A-Za-z_$][\w$]*)\s*\)\s*;?\s*$/;
/** A `return` of nothing, `null`, or a string with no markup and nothing interpolated into it. */
const FIXED_RETURN = /^return(?:\s+(?:null|undefined|'[^'\\<]*'|"[^"\\<]*"|`[^`\\<$]*`))?\s*(?:;|\}|$)/;
const MODULE_SUFFIXES = ["", ".ts", ".js", ".tsx", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.js"];

/** The body of the function called `name` in these lines, if it is written as a block. */
function jsFunctionBody(lines: Lines, name: string): string | undefined {
  const decl = new RegExp(`^\\s*(?:export\\s+)?(?:default\\s+)?(?:(?:async\\s+)?function\\s+${name}\\s*\\(|const\\s+${name}\\s*=\\s*(?:async\\s*)?(?:\\(|function\\b))`);
  const starts = lines.flatMap((l, i) => (decl.test(l) ? [i] : []));
  if (starts.length !== 1) return undefined;
  const base = indent(lines[starts[0]!]!);
  for (let i = starts[0]! + 1; i < Math.min(lines.length, starts[0]! + MAX_REGION); i++)
    if (indent(lines[i]!) === base && /^\s*\};?\s*$/.test(lines[i]!)) return lines.slice(starts[0]!, i + 1).join("\n");
  return undefined;
}

/** Whether everything the function can return is fixed text. */
function returnsFixedText(body: string): boolean {
  const text = body.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const returns = [...text.matchAll(/(?<![\w$.])return\b/g)].map((m) => text.slice(m.index, text.indexOf("\n", m.index) >>> 0).trim());
  return returns.some((r) => /^return\s+["'`]/.test(r)) && returns.every((r) => FIXED_RETURN.test(r));
}

/** The function `name` as this file sees it: declared here, or imported by a relative path. */
async function resolveFunction(lines: Lines, file: string, name: string): Promise<{ body: string; path: string } | undefined> {
  const local = jsFunctionBody(lines, name);
  if (local) return { body: local, path: file };
  const imports = /import\s*\{([^}]*)\}\s*from\s*["'](\.{1,2}\/[^"']+)["']/g;
  for (const [, names, from] of lines.join("\n").matchAll(imports)) {
    if (!names!.split(",").some((n) => n.trim() === name)) continue;
    const target = join(dirname(file), from!);
    // TypeScript projects often import `./x.js` for `./x.ts`.
    for (const candidate of [...MODULE_SUFFIXES.map((s) => target + s), target.replace(/\.js$/, ".ts")]) {
      const other = await linesOf(candidate);
      const body = other && jsFunctionBody(other, name);
      if (body) return { body, path: candidate };
    }
  }
  return undefined;
}

/** For `res.send(message)`: the function `message` comes from, when it can only return fixed text. */
async function fixedMessage(f: Finding, root: string): Promise<string | undefined> {
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = await linesOf(abs);
  const at = f.location.startLine - 1;
  const name = lines && SENDS_VARIABLE.exec(lines[at] ?? "")?.[1];
  if (!lines || !name) return undefined;
  // The nearest line above that binds the name must be a `const` in a block that encloses the send.
  const binds = new RegExp(`(?<![\\w$.])${name.replace(/\$/g, "\\$")}(?![\\w$])\\s*(?:=(?![=>])|[,)}:])`);
  let enclosing = indent(lines[at]!);
  for (let i = at - 1; i >= Math.max(0, at - MAX_REGION); i--) {
    const line = lines[i]!;
    if (!line.trim()) continue;
    // `if (message) {` only reads it.
    if (!binds.test(code(line).replace(/^\s*(?:}\s*else\s+)?if\s*\(\s*!?[\w$]+\s*\)/, ""))) {
      enclosing = Math.min(enclosing, indent(line));
      continue;
    }
    const statement = lines.slice(i, i + 4).join(" ");
    const call = new RegExp(`^\\s*const\\s+${name.replace(/\$/g, "\\$")}\\s*=\\s*(?:[\\w$]+\\s*\\?\\s*)?(?:await\\s+)?([A-Za-z_$][\\w$]*)\\([^;]*?\\)\\s*(?::\\s*null\\s*)?;`).exec(statement)?.[1];
    if (!call || indent(line) > enclosing) return undefined;
    const fn = await resolveFunction(lines, abs, call);
    return fn && returnsFixedText(fn.body) ? `\`${call}()\`` : undefined;
  }
  return undefined;
}

/** Lower XSS findings where the text sent can only be one of a function's own fixed strings. Mutates in place. */
export async function applyFixedMessages(findings: Finding[], root: string): Promise<void> {
  cache.clear();
  for (const f of findings) {
    if (f.ruleId !== "js-xss" || f.lowered || f.severity === "low" || f.severity === "info") continue;
    const source = await fixedMessage(f, root);
    if (!source) continue;
    f.lowered = {
      reason: `The text sent comes from ${source}, whose returns are all fixed strings or empty, so request data can choose a message but not write one. Lowered to low; confirm nothing else assigns it.`,
      originalSeverity: f.severity,
    };
    f.severity = "low";
  }
  cache.clear();
}

/**
 * A JavaScript shell command whose every non-literal part comes from the process's own startup data
 * (`process.argv`, `process.env`, `__dirname`, `os.homedir()`) or from the application's own config object
 * (`obj.args.x`, `this.config.x`), not from a function parameter, a request or a file name. Whoever sets those
 * already controls the machine the command runs on. Followed through assignments in the same function (80
 * lines up); a name it can't trace, a parameter, or a call it doesn't know keeps the finding as it is.
 */
const COMMAND_SINKS = /(?:^|[^\w$])(?:exec|execSync)\s*\(/;
const KEYWORDS = new Set(["typeof", "null", "true", "false", "undefined", "new", "var", "let", "const", "return", "void", "in", "of"]);
const OPERATOR_ROOT = /^(?:process\.(?:argv|env|execPath|cwd|platform|arch|version)\b|__dirname$|__filename$|(?:obj|this|self)\.(?:args|config|settings|parentpath|datapath)\b|(?:os)\.[A-Za-z]+$)/;
/** Pure helpers: the call adds nothing the arguments don't. */
const PURE_CALLS = /^(?:(?:require\('path'\)|require\("path"\)|path|obj\.path|require\('os'\)|require\("os"\)|os)\.(?:join|dirname|basename|resolve|normalize|extname|platform|homedir|tmpdir|userInfo|arch|hostname|type|release)|String|toString|Number|parseInt|require)$/;
const MEMBER = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*/;

/** Variable names that are parameters of some function written in these lines. */
function parameterNames(region: Lines): Set<string> {
  const names = new Set<string>();
  for (const l of region) {
    for (const m of code(l).matchAll(/function\s*[\w$]*\s*\(([^)]*)\)|\(([^()]*)\)\s*=>|(?<![\w$.)])([A-Za-z_$][\w$]*)\s*=>/g)) {
      for (const n of (m[1] ?? m[2] ?? m[3] ?? "").split(/[,\s=]+/)) if (n) names.add(n.replace(/^\.\.\./, ""));
    }
    for (const m of l.matchAll(/\bfor\s*\(\s*(?:var|let|const)\s+\[?\s*([A-Za-z_$][\w$]*)/g)) names.add(m[1]!);
    for (const m of l.matchAll(/\bcatch\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/g)) names.add(m[1]!);
  }
  return names;
}

/** What each part of `expr` comes from; true only if all of it is operator or process data, or a fixed string. */
function operatorOnly(expr: string, region: Lines, params: Set<string>, seen: Set<string>, depth: number): boolean {
  if (depth > 4) return false;
  // Strings are fixed text, except what a template literal interpolates.
  let rest = expr.replace(/(["'])(?:\\.|(?!\1).)*\1/g, " ");
  rest = rest.replace(/`((?:\\.|[^`\\])*)`/g, (_, body: string) => [...body.matchAll(/\$\{([^}]*)\}/g)].map((m) => ` ${m[1]} `).join(" "));
  if (/[`'"]/.test(rest)) return false;
  let at = 0;
  while (at < rest.length) {
    const ch = rest[at]!;
    if (!/[A-Za-z_$]/.test(ch)) {
      at++;
      continue;
    }
    const chain = MEMBER.exec(rest.slice(at))![0];
    at += chain.length;
    // A chain preceded by `.` or `)` is a method on a value already checked (`x.indexOf`, `f().length`).
    if (at - chain.length > 0 && /[.)\]]/.test(rest[at - chain.length - 1]!)) continue;
    if (KEYWORDS.has(chain)) continue;
    const call = /^\s*\(/.test(rest.slice(at));
    if (call) {
      if (!PURE_CALLS.test(chain)) return false;
      continue;
    }
    if (OPERATOR_ROOT.test(chain)) continue;
    const root = chain.split(".")[0]!;
    if (params.has(root) || seen.has(root)) {
      if (seen.has(root)) continue;
      return false;
    }
    const escaped = root.replace(/\$/g, "\\$");
    const assign = new RegExp(`(?<![\\w$.])${escaped}\\s*=(?![=>])\\s*([^;]*?)(?:;|\\s*\\}\\s*$|$)`);
    const rhs: string[] = [];
    for (let i = 0; i < region.length; i++) {
      if (new RegExp(`\\b(?:var|let|const)\\s+${escaped}\\s*;?\\s*$`).test(region[i]!) ) continue;
      // `+=` and `++` change the value in ways this doesn't follow.
      if (new RegExp(`(?<![\\w$.])${escaped}\\s*(?:[-+*/|&]=|\\+\\+|--)`).test(code(region[i]!))) return false;
      const st = statementAt(region, i).text;
      const m = assign.exec(st);
      if (m && new RegExp(`(?<![\\w$.])${escaped}\\s*=(?![=>])`).test(code(region[i]!))) rhs.push(m[1]!);
    }
    if (!rhs.length) return false;
    const nested = new Set(seen).add(root);
    const own = rhs.filter((r) => !new RegExp(`(?<![\\w$.])${escaped}(?![\\w$])`).test(code(r)));
    if (!own.length) return false;
    // Assignments that only extend the name itself (`p = '"' + p + '"'`) add nothing new.
    for (const r of own) if (!operatorOnly(r, region, params, nested, depth + 1)) return false;
  }
  return true;
}

/** The command argument at the flagged place and the lines above it, if the whole value is operator data. */
async function operatorCommand(f: Finding, root: string): Promise<string | undefined> {
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = await linesOf(abs);
  const at = f.location.startLine - 1;
  if (!lines || !lines[at]) return undefined;
  const col = (f.location.startColumn ?? 1) - 1;
  const statement = statementAt(lines, at).text;
  const first = lines[at]!.trim();
  // The command is the first argument of the exec call; read it from the flagged column.
  const from = lines[at]!.slice(col);
  const arg = firstArgument(`${statementAt([from, ...lines.slice(at + 1)], 0).text})`);
  if (!arg || !COMMAND_SINKS.test(first) && !COMMAND_SINKS.test(statement)) return undefined;
  const region = lines.slice(regionStart(lines, at), at + 1).map((l, i, all) => (i === all.length - 1 ? "" : l));
  const params = parameterNames(lines.slice(regionStart(lines, at), at + 1));
  return operatorOnly(arg, region, params, new Set(), 0) ? `\`${arg.slice(0, MAX_REASON_SNIPPET)}\`` : undefined;
}

/** Lower JavaScript shell-command findings built only from operator or process data. Mutates in place. */
export async function applyOperatorCommands(findings: Finding[], root: string): Promise<void> {
  cache.clear();
  for (const f of findings) {
    if (f.ruleId !== "js-shell-formatted-command" || f.lowered) continue;
    const lower = oneLower(f.severity);
    if (lower === f.severity) continue;
    const arg = await operatorCommand(f, root);
    if (!arg) continue;
    f.lowered = {
      reason: `Every changing part of the command ${arg} comes from the process's own startup data or the app's config (\`process.argv\`, \`obj.args\`, \`__dirname\`), not from a parameter or a request. Whoever sets those already controls the machine. Lowered one level; check that none of those config values can be set by a user.`,
      originalSeverity: f.severity,
    };
    f.severity = lower;
  }
  cache.clear();
}

/** Rules about a weak algorithm or random source, judged by what the value is for. */
const WEAK_HASH = /-weak-hash$/;
const WEAK_RANDOM = /-weak-random$/;
/** Names that say a value protects something: these keep their severity. */
const SECURITY_USE = /passw|passwd|pwd|secret|token|(?<![a-z])session|[a-z]Session(?:Id|Key|Token|Secret)\b|signature|\bsign(?:ed|ing)?\b|hmac|salt|otp|verifier|csrf|api_?key|credential|auth(?!or)|login|cipher|encrypt|private/i;
const NON_SECURITY_HASH = /cache|etag|checksum|fingerprint|bucket|dedup|rate_?limit|throttle|uuid|gravatar|avatar|colou?r|shard|partition|integrity|content_?hash|file_?hash|digest_?of_?file/i;
const NON_SECURITY_RANDOM = /jitter|backoff|delay|retry|shuffle|colou?r|animation|position|offset|width|height|demo|mock|sample|placeholder|hue|opacity/i;

/**
 * `near`: the flagged line, the two around it and the enclosing function's first line. `whole`: the
 * function up to two lines past the flagged one.
 */
async function useContext(f: Finding, root: string): Promise<{ near: string; whole: string } | undefined> {
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = await linesOf(abs);
  if (!lines) return undefined;
  const at = f.location.startLine - 1;
  const start = regionStart(lines, at);
  return {
    near: [lines[start] ?? "", ...lines.slice(Math.max(start + 1, at - 2), at + 3)].join("\n"),
    whole: lines.slice(start, at + 3).join("\n"),
  };
}

/**
 * A digest whose every use is the name of a rate-limit counter (`TokenBucket.authorize(f"pw-{h}", ...)`).
 * Returns the first such line. Not for a digest of a password or one-time code: a weak hash of those
 * must not sit in a counter store.
 */
function counterName(lines: Lines, at: number): string | undefined {
  const assigned = /^(\s*)(\w+)\s*=\s*hashlib\.\w+\(\s*(\w+)?.*\.hexdigest\(\)\s*$/.exec(lines[at] ?? "");
  if (!assigned) return undefined;
  const [, pad, name, input] = assigned;
  const source = [lines[at]!, ...lines.slice(regionStart(lines, at), at).filter((l) => input && new RegExp(`^\\s*${input}\\s*=`).test(l))];
  if (source.some((l) => /passw|passwd|pwd|(?<![a-z])otp/i.test(l))) return undefined;
  const use = new RegExp(`(?<![\\w.])${name}\\b`);
  const counter = new RegExp(`(?:bucket|rate_?limit|throttl)[\\w.]*\\(\\s*f["'][\\w:.-]*\\{${name}\\}["']`, "i");
  let first: string | undefined;
  for (let i = at + 1; i < lines.length; i++) {
    const line = lines[i]!;
    if (!line.trim()) continue;
    if (!line.startsWith(pad!)) break;
    if (!use.test(line)) continue;
    if (!counter.test(line)) return undefined;
    first ??= line.trim();
  }
  return first;
}

async function purposeReason(f: Finding, root: string): Promise<string | undefined> {
  const weakHash = WEAK_HASH.test(f.ruleId);
  if (!weakHash && !WEAK_RANDOM.test(f.ruleId)) return undefined;
  const ctx = await useContext(f, root);
  if (!ctx) return undefined;
  const text = ctx.near;
  // HTTP Digest authentication (RFC 2617/7616) computes HA1/HA2 with MD5: the protocol fixes the hash.
  if (weakHash && /realm/i.test(ctx.whole) && /\b(?:ha1|ha2|cnonce|nonce)\b/i.test(ctx.whole))
    return "Part of HTTP Digest authentication, which the protocol (RFC 2617) defines with MD5; the server decides the algorithm. Lowered one level; prefer servers that offer SHA-256 Digest or another scheme.";
  if (weakHash) {
    const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
    const counter = counterName((await linesOf(abs)) ?? [], f.location.startLine - 1);
    if (counter)
      return `The digest only names a rate-limit counter: \`${counter.slice(0, MAX_REASON_SNIPPET)}\`. Collisions would make two callers share a limit. Lowered one level.`;
  }
  if (SECURITY_USE.test(text)) return undefined;
  const use = (weakHash ? NON_SECURITY_HASH : NON_SECURITY_RANDOM).exec(text)?.[0];
  if (!use) return undefined;
  return weakHash
    ? `Used for an identifier, not for protecting data (\`${use}\` here). Collisions can still matter if an attacker can choose the input. Lowered one level.`
    : `Used for a non-secret value (\`${use}\` here), where predictability doesn't matter. Lowered one level; use crypto.getRandomValues/secrets if it ever guards anything.`;
}

/** The result of the handshake, read from a TLS connection: `socket.authorized`, `err = sock.authorizationError`. */
const CERT_RESULT = /\.authorizationError\b|\b[\w$]*(?:[sS]ocket|[sS]ock|[cC]onn(?:ection)?|[cC]lient|tls|TLS|Tls)\.authorized\b/;

/**
 * `rejectUnauthorized: false` lets the handshake finish so the code can judge the certificate itself:
 * certificate checkers, and servers that treat a client certificate as optional. Returns the line that
 * reads the result. Comments don't count.
 */
async function certificateCheck(f: Finding, root: string): Promise<string | undefined> {
  if (f.ruleId !== "js-tls-verification-disabled" || !/rejectUnauthorized/.test(f.location.snippet ?? "")) return undefined;
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = (await linesOf(abs)) ?? [];
  const at = lines.findIndex((l) => !/^\s*(?:\/\/|\/?\*)/.test(l) && CERT_RESULT.test(code(l).replace(/\/\/.*$/, "")));
  return at < 0 ? undefined : `\`${lines[at]!.trim().slice(0, MAX_REASON_SNIPPET)}\` (${f.location.path}:${at + 1})`;
}

/** Lower TLS findings in a file that reads whether the certificate was accepted. Mutates in place. */
export async function applyCertificateChecks(findings: Finding[], root: string): Promise<void> {
  cache.clear();
  for (const f of findings) {
    if (f.category !== "code" || f.lowered) continue;
    const check = await certificateCheck(f, root);
    const lower = oneLower(f.severity);
    if (!check || lower === f.severity) continue;
    f.lowered = {
      reason: `This file reads whether the certificate was accepted: ${check}. Lowered one level; confirm that this connection's result is checked before anything secret is sent or anything received is trusted.`,
      originalSeverity: f.severity,
    };
    f.severity = lower;
  }
  cache.clear();
}

/** The caller is identified by something a browser doesn't send on its own: a header, an API key or token. */
const OWN_CREDENTIAL =
  /request\.(?:headers(?:\.get\(|\[)\s*|META(?:\.get\(|\[)\s*)["'](?:authorization|http_authorization|x-api-key|http_x_api_key|x-[\w-]*(?:secret-token|signature|webhook-secret))["']|["'](?:authorization|x-api-key)["']\s+in\s+request\.headers|\b(?:(?:validate|verify|check|authenticate)_\w*(?:api_?key|api_?token|bearer|internal_api)\w*|get_basic_credentials)\s*\(/i;
/** Anything that lets the browser's cookie identify the caller instead. */
const COOKIE_IDENTITY = /\brequest\.(?:user|session|COOKIES|cookies)\b|\bcurrent_user\b|\bsession\[|\b(?:authenticate_user|login_required|login_user|permission_required|staff_member_required|user_passes_test)\b/;

/** The decorated function's own lines: from its `def` down to where the indentation returns. */
function functionBody(lines: Lines, from: number): { text: Lines; start: number } | undefined {
  let def = from;
  while (def < Math.min(lines.length, from + 12) && !/^\s*(?:async\s+)?def\s/.test(lines[def]!)) def++;
  if (!/^\s*(?:async\s+)?def\s/.test(lines[def] ?? "")) return undefined;
  const base = indent(lines[def]!);
  let i = def + 1;
  // A signature over several lines closes with `) -> T:` at the def's own indentation.
  while (i < lines.length && (!lines[i]!.trim() || indent(lines[i]!) > base || /^\s*\)/.test(lines[i]!))) i++;
  return { text: lines.slice(def, i), start: def };
}

/**
 * A CSRF-exempt Python view that takes its caller from a header or API key and never from the session:
 * another website can't make a browser send those. Returns the line that reads the credential.
 */
async function ownCredential(f: Finding, root: string): Promise<string | undefined> {
  if (f.ruleId !== "py-csrf-disabled") return undefined;
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = await linesOf(abs);
  const body = lines && functionBody(lines, f.location.startLine - 1);
  if (!body) return undefined;
  // The decorators sit above `def`, and one of them may be what requires a login.
  let top = f.location.startLine - 1;
  while (top > 0 && lines![top - 1]!.trim()) top--;
  if (lines!.slice(top, body.start).some((l) => !/^\s*#/.test(l) && COOKIE_IDENTITY.test(l))) return undefined;
  const text = body.text.map((l) => l.replace(/^\s*#.*$|\s#\s.*$/, ""));
  if (text.some((l) => COOKIE_IDENTITY.test(l))) return undefined;
  const at = text.findIndex((l) => OWN_CREDENTIAL.test(l));
  if (at >= 0) return `\`${text[at]!.trim().slice(0, MAX_REASON_SNIPPET)}\` (${f.location.path}:${body.start + at + 1})`;
  // A decorator that does the authentication (`@authorize`), defined here or imported from the project.
  for (const l of lines!.slice(top, body.start)) {
    const name = /^\s*@(?:[\w]+\.)*(\w+)\s*(?:\(.*\))?\s*$/.exec(l)?.[1];
    if (!name || name === "csrf_exempt") continue;
    const found = await decoratorCredential(lines!, abs, root, name);
    if (found) return found;
  }
  return undefined;
}

/** The credential line inside decorator `name`'s own code, when it reads a header or API key and never the session. */
async function decoratorCredential(lines: Lines, file: string, root: string, name: string): Promise<string | undefined> {
  for (const candidate of [file, ...pythonImportFiles(lines, name, root)]) {
    const other = await linesOf(candidate);
    const def = other?.findIndex((l) => new RegExp(`^def\\s+${name}\\s*\\(`).test(l)) ?? -1;
    if (!other || def < 0) continue;
    const body = functionBody(other, def);
    if (!body) continue;
    const text = body.text.map((l) => l.replace(/^\s*#.*$|\s#\s.*$/, ""));
    if (text.some((l) => COOKIE_IDENTITY.test(l))) return undefined;
    const at = text.findIndex((l) => OWN_CREDENTIAL.test(l));
    if (at < 0) return undefined;
    const rel = candidate.startsWith(root) ? candidate.slice(root.length).replace(/^[\\/]/, "").replace(/\\/g, "/") : candidate;
    return `\`@${name}\`, which reads \`${text[at]!.trim().slice(0, MAX_REASON_SNIPPET)}\` (${rel}:${body.start + at + 1})`;
  }
  return undefined;
}

/** What a view may read off `request` without learning who is logged in. */
const ANONYMOUS_ATTRS = /^(?:GET|POST|FILES|META|headers|body|method|content_type|scheme|path|build_absolute_uri|get_host|is_secure)$/;
/** Decorators that neither identify the caller nor act for them. */
const NEUTRAL_DECORATORS = /^(?:csrf_exempt|never_cache|cors|require_POST|require_GET|require_safe|require_http_methods)$/;

/**
 * True when nothing the view does depends on who is logged in, so a forged cross-site request gets
 * nothing an attacker couldn't send directly. Every use of `request` must be accounted for: an
 * anonymous attribute, a template render, or a hand-off to a project function that passes the same
 * test or authenticates by header. Anything else (`request.user`, `login(request, ...)`, an unknown
 * helper) is a no.
 */
async function ignoresLogin(lines: Lines, file: string, root: string, def: number, depth: number): Promise<boolean> {
  const body = functionBody(lines, def);
  if (!body) return false;
  let top = def;
  while (top > 0 && lines[top - 1]!.trim()) top--;
  let authenticated = false;
  for (const l of lines.slice(top, body.start)) {
    if (!l.startsWith("@")) continue;
    const name = /^@(?:\w+\.)*(\w+)/.exec(l)?.[1] ?? "";
    if (NEUTRAL_DECORATORS.test(name)) continue;
    if (!(await decoratorCredential(lines, file, root, name))) return false;
    authenticated = true;
  }
  // Comments and the signature are not uses.
  let text = body.text.map((l) => l.replace(/^\s*#.*$|\s#\s.*$/, "")).join("\n");
  text = text.slice(text.search(/:[ \t]*\n/) + 1);
  if (COOKIE_IDENTITY.test(text) || /COOKIE/.test(text)) return false;
  // The header decorator vouches for the caller; the body was just checked for session use.
  if (authenticated) return true;
  for (const m of text.matchAll(/\brequest\b/g)) {
    const after = text.slice(m.index + m[0].length);
    const attr = /^\.(\w+)/.exec(after)?.[1];
    if (attr) {
      if (!ANONYMOUS_ATTRS.test(attr)) return false;
      continue;
    }
    const callee = /([\w.]+)\(\s*$/.exec(text.slice(0, m.index))?.[1];
    if (!callee || !/^\s*[,)]/.test(after)) return false;
    if (callee === "render") continue;
    if (depth === 0 || callee.includes(".")) return false;
    let followed = false;
    for (const candidate of [file, ...pythonImportFiles(lines, callee, root)]) {
      const other = await linesOf(candidate);
      const at = other?.findIndex((l) => new RegExp(`^(?:async )?def\\s+${callee}\\s*\\(`).test(l)) ?? -1;
      if (!other || at < 0) continue;
      if (!(await ignoresLogin(other, candidate, root, at, depth - 1))) return false;
      followed = true;
      break;
    }
    if (!followed) return false;
  }
  return true;
}

/** A view that only picks, by method, which header-authenticated function gets the request. */
async function onlyDispatches(lines: Lines, file: string, root: string, def: number): Promise<string[] | undefined> {
  const body = functionBody(lines, def);
  if (!body) return undefined;
  const callees: string[] = [];
  const text = body.text.slice(body.text.findIndex((l) => /:\s*$/.test(l)) + 1);
  for (const l of text) {
    if (!l.trim() || /^\s*#/.test(l) || /^\s*(?:(?:el)?if request\.method == ["']\w+["']|else):\s*$/.test(l)) continue;
    const callee = /^\s*return (\w+)\(request(?:, \w+)*\)\s*$/.exec(l)?.[1];
    if (!callee) return undefined;
    callees.push(callee);
  }
  for (const callee of callees) {
    const at = lines.findIndex((l) => new RegExp(`^def\\s+${callee}\\s*\\(`).test(l));
    if (at < 0 || !(await ignoresLogin(lines, file, root, at, 0))) return undefined;
    let guarded = false;
    for (let i = at - 1; i >= 0 && lines[i]!.trim(); i--) {
      const name = /^@(?:\w+\.)*(\w+)/.exec(lines[i]!)?.[1];
      if (name && !NEUTRAL_DECORATORS.test(name)) guarded ||= !!(await decoratorCredential(lines, file, root, name));
    }
    if (!guarded) return undefined;
  }
  return callees.length ? callees : undefined;
}

/**
 * Why a forged request gains nothing against a CSRF-exempt Python view, or undefined if unsure. Not
 * reading the login isn't enough on its own (a site-wide login could still protect the view), so each
 * case needs its own proof.
 */
async function forgeryGainsNothing(f: Finding, root: string): Promise<string | undefined> {
  if (f.ruleId !== "py-csrf-disabled") return undefined;
  const abs = isAbsolute(f.location.path) ? f.location.path : join(root, f.location.path);
  const lines = await linesOf(abs);
  if (!lines) return undefined;
  const start = f.location.startLine - 1;
  const body = functionBody(lines, start);
  // Only a view function: classes and `csrf_exempt(View.as_view())` are left as they are.
  if (!body || !/^(?:async )?def\s/.test(lines[body.start]!)) return undefined;

  const callees = await onlyDispatches(lines, abs, root, body.start);
  if (callees) {
    return `This view only passes the request to ${callees.map((c) => `\`${c}\``).join(", ")}, each of which identifies the caller by a header or API key that a forged cross-site request wouldn't carry. Lowered one level.`;
  }
  if (!(await ignoresLogin(lines, abs, root, body.start, 2))) return undefined;

  const signature = body.text.slice(0, body.text.findIndex((l) => /:\s*$/.test(l)) + 1).join(" ");
  const code = body.text.slice(body.text.findIndex((l) => /:\s*$/.test(l)) + 1).join("\n").replace(/^\s*#.*$/gm, "");
  const uses = [...code.matchAll(/\brequest\b(\.\w+)?/g)].map((m) => m[1]);
  const postOnly = lines.slice(start, body.start).some((l) => /require_POST|require_http_methods/.test(l));
  // CSRF protection never checks GET, so on a view that reads only the query string it changes nothing.
  if (!postOnly && uses.includes(".GET") && uses.every((u) => u === ".GET" || u === ".META" || u === ".path" || u === undefined) && !/\brequest\s*,\s*(?!["'])/.test(code.replace(/render\(request,/g, ""))) {
    return "This view reads only the query string, which CSRF protection never checks (a GET request is always let through), so the exemption changes nothing here. Lowered one level; if it writes data on GET, that is the thing to fix.";
  }
  const secret = [...signature.matchAll(/(\w+)\s*:\s*([\w.]+)/g)].find(([, name, type]) => /UUID$/.test(type!) || /(?:^|_)(?:key|token|secret)$/.test(name!))?.[1];
  if (secret && new RegExp(`\\b${secret}\\b`).test(code)) {
    return `The request has to carry \`${secret}\` in its URL and the view never uses the logged-in user, so whoever can forge it can also send it directly. Lowered one level; confirm \`${secret}\` is hard to guess and no site-wide login protects this route.`;
  }
  return undefined;
}

/** Lower CSRF findings on views that authenticate without cookies. Mutates in place. */
export async function applyCsrfContext(findings: Finding[], root: string): Promise<void> {
  cache.clear();
  for (const f of findings) {
    if (f.category !== "code" || f.lowered) continue;
    const lower = oneLower(f.severity);
    if (lower === f.severity) continue;
    const credential = await ownCredential(f, root);
    const reason = credential
      ? `The caller is identified by a header or API key, not the session cookie: ${credential}. A forged cross-site request wouldn't carry it. Lowered one level; confirm nothing it calls falls back to the logged-in session.`
      : await forgeryGainsNothing(f, root);
    if (!reason) continue;
    f.lowered = { reason, originalSeverity: f.severity };
    f.severity = lower;
  }
  cache.clear();
}

/** Lower weak-hash and weak-random findings whose use is not security, saying what the use is. Mutates in place. */
export async function applyPurpose(findings: Finding[], root: string): Promise<void> {
  cache.clear();
  for (const f of findings) {
    if (f.category !== "code" || f.lowered) continue;
    const reason = await purposeReason(f, root);
    if (!reason) continue;
    const lower = oneLower(f.severity);
    if (lower === f.severity) continue;
    f.lowered = { reason, originalSeverity: f.severity };
    f.severity = lower;
  }
  cache.clear();
}
