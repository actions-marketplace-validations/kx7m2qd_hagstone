/**
 * Java methods that build a String only from fixed text: SQL query builders that add `" AND id = ? "`
 * when a criteria field is set and put the value itself in a bound-parameter list. The arguments decide
 * which fixed pieces are added, but none of their data can reach the returned String, so the result
 * is clean whatever was passed in. Opengrep's taint mode otherwise treats a call's result as tainted
 * when any argument is.
 *
 * The check is deliberately conservative: anything it can't read (lambdas, calls to other classes'
 * methods with the value, string formatting) counts as "may carry data", and the method isn't listed.
 */

export interface BuilderMethod {
  cls: string;
  method: string;
}

/** Replace comments and the contents of string and char literals, keeping the quotes. Pure. */
export function stripJava(text: string): string {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/[^\n]*/g, "")
    .replace(/"""[\s\S]*?"""/g, '""')
    .replace(/"(?:[^"\\\n]|\\.)*"/g, '""')
    .replace(/'(?:[^'\\\n]|\\.)*'/g, "''");
}

/** Index of the bracket closing the one at `open`. */
function closing(text: string, open: number, o = "{", c = "}"): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === o) depth++;
    else if (text[i] === c && --depth === 0) return i;
  }
  return -1;
}

interface Method {
  name: string;
  returns: string;
  params: string[];
  /** Declared parameter types, same order as `params`. */
  types: string[];
  body: string;
}

const KEYWORDS = new Set(["if", "for", "while", "switch", "catch", "synchronized", "return", "new", "else", "try", "do"]);
const HEADER = /(?:^|[;{}\n])\s*(?:@\w+(?:\([^)]*\))?\s*)*((?:(?:public|protected|private|static|final|synchronized|abstract)\s+)*)([\w.$]+(?:<[^;{}()]*?>)?(?:\[\])*)\s+(\w+)\s*\(([^)]*)\)\s*(?:throws\s+[\w.,\s]+)?\{/g;

/** Method declarations with a body, from comment- and string-stripped text. Pure. */
export function javaMethods(stripped: string): Method[] {
  const out: Method[] = [];
  for (const m of stripped.matchAll(HEADER)) {
    const [, , returns, name, params] = m;
    if (KEYWORDS.has(name!) || KEYWORDS.has(returns!)) continue;
    const open = m.index! + m[0].length - 1;
    const end = closing(stripped, open);
    if (end < 0) continue;
    const decls = params!
      .split(/,(?![^<]*>)/)
      .map((p) => p.replace(/@\w+(?:\([^)]*\))?/g, "").replace(/\bfinal\s+/, "").trim())
      .filter(Boolean)
      .map((p) => /^([\s\S]+?)\s+(\w+)$/.exec(p))
      .filter((m): m is RegExpExecArray => !!m);
    out.push({ name: name!, returns: returns!, params: decls.map((d) => d[2]!), types: decls.map((d) => d[1]!.trim()), body: stripped.slice(open + 1, end) });
  }
  return out;
}

/** Calls whose arguments end up in the text being built. */
const BUILDS_TEXT = /\.(?:append|insert|concat|replace|replaceAll|replaceFirst|join|repeat|formatted)\s*\(|\bString\.(?:format|join|valueOf)\s*\(|\bnew\s+String(?:Builder|Buffer|Joiner)\s*\(|\bMessageFormat\.format\s*\(/;
/** Calls that only record a value somewhere else (a bound-parameter list or map). */
const RECORDS_VALUE = /^\s*[\w.$]+(?:\.\w+\([^()]*\))*\.(?:add|addAll|put|putAll|addValue|addParameter|offer|push)\s*\(/;

/** A count or emptiness test (`ids.size()`, `arr.length`, `x.isEmpty()`) is a number or boolean, not the value's text. */
const COUNT_OF = /(?<![\w.$])[A-Za-z_]\w*(?:\.\w+\([^()]*\))*\.(?:size\(\)|length\(\)|isEmpty\(\)|length\b)/g;
const mentions = (s: string, names: Set<string>) =>
  [...s.replace(COUNT_OF, "0").matchAll(/(?<![\w.$])([A-Za-z_]\w*)(?![\w$])/g)].some((m) => names.has(m[1]!));

/** Split a body into simple statements, with `if (…)` / `while (…)` / `for (…)` headers separated out. */
function statements(body: string): { header?: string; text: string }[] {
  const out: { header?: string; text: string }[] = [];
  let i = 0;
  let cur = "";
  const flush = () => {
    if (cur.trim()) out.push({ text: cur.trim() });
    cur = "";
  };
  while (i < body.length) {
    const kw = /^(?:if|while|for|switch|catch)\s*\(/.exec(body.slice(i));
    if (kw && !/[\w$.]$/.test(cur)) {
      flush();
      const open = i + kw[0].length - 1;
      const end = closing(body, open, "(", ")");
      if (end < 0) return [{ text: body }];
      out.push({ header: body.slice(i, end + 1), text: "" });
      i = end + 1;
      continue;
    }
    const ch = body[i]!;
    if (ch === ";" || ch === "{" || ch === "}") flush();
    else cur += ch;
    i++;
  }
  flush();
  return out;
}

/** Arguments of a call, split at top-level commas. */
const args = (text: string) => (text.trim() ? text.split(",") : []);

/**
 * Rewrite an expression without parentheses, innermost first, so "does a value reach here" is a
 * name test: a same-class String method becomes `__T__` if an argument it passes on is tainted, `""`
 * otherwise; any other call or group keeps a `__T__` marker when its arguments mention a tainted name.
 */
function flatten(expr: string, tainted: Set<string>, carries: Map<string, Set<number>>): string {
  let e = expr.replace(COUNT_OF, "0");
  for (let guard = 0; guard < 200; guard++) {
    const m = /\(([^()]*)\)/.exec(e);
    if (!m) break;
    const before = e.slice(0, m.index);
    const callee = /(?:(?<![\w.$])|\bthis\.)(\w+)\s*$/.exec(before);
    const carried = callee && !/\.\s*\w+\s*$/.test(before.replace(/\bthis\.\s*\w+\s*$/, "")) ? carries.get(callee[1]!) : undefined;
    if (callee && carried) {
      const hot = args(m[1]!).some((a, i) => carried.has(i) && mentions(a, tainted));
      e = e.slice(0, callee.index) + (hot ? " __T__ " : ' "" ') + e.slice(m.index + m[0].length);
    } else {
      e = before + (mentions(m[1]!, tainted) ? "[ __T__ ]" : "[]") + e.slice(m.index + m[0].length);
    }
  }
  return e;
}

/**
 * True when nothing from the `start` names (or values computed from them) can reach the returned
 * String: they appear only in conditions, loop headers, calls that record them elsewhere, same-class
 * helpers proven to add fixed text, and arguments that same-class methods don't pass on.
 */
function clean(
  m: Method,
  start: string[],
  proven: Set<string>,
  carries: Map<string, Set<number>>,
  why?: (s: string) => void,
  global: Map<string, Set<string>> = new Map(),
): boolean {
  if (m.body.includes("->") || m.body.includes("::")) {
    if (start.some((p) => mentions(m.body, new Set([p])))) return false;
  }
  const tainted = new Set([...start, "__T__"]);
  // Text builders in scope: a call that is given none of them can't add anything to the text.
  const builders = new Set([
    ...m.params.filter((_, i) => /^(?:java\.lang\.)?String(?:Builder|Buffer|Joiner)$/.test(m.types[i] ?? "")),
    ...[...m.body.matchAll(/\bString(?:Builder|Buffer|Joiner)\s+(\w+)\s*=/g)].map((x) => x[1]!),
  ]);
  const stmts = statements(m.body);
  const flat = (t: string) => flatten(t, tainted, carries);
  // Taint spreads through assignments and for-each variables until nothing changes.
  for (let changed = true; changed; ) {
    changed = false;
    for (const s of stmts) {
      const each = s.header && /^for\s*\(\s*(?:final\s+)?[\w.<>[\],? ]+\s+(\w+)\s*:\s*([\s\S]*)\)$/.exec(s.header);
      if (each && mentions(flat(each[2]!), tainted) && !tainted.has(each[1]!)) {
        tainted.add(each[1]!);
        changed = true;
      }
      const assign = !s.header && /^(?:[\w.<>[\],? ]+\s+)?(\w+)\s*(?:\+|-)?=(?!=)\s*([\s\S]+)$/.exec(s.text);
      if (assign && mentions(flat(assign[2]!), tainted) && !tainted.has(assign[1]!)) {
        tainted.add(assign[1]!);
        changed = true;
      }
    }
  }
  for (const s of stmts) {
    if (s.header) {
      // Conditions only choose which fixed text is added. A classic `for (;;)` header can't build text.
      if (BUILDS_TEXT.test(s.header) && mentions(flat(s.header), tainted)) return false;
      continue;
    }
    if (!mentions(flat(s.text), tainted)) continue;
    // An assignment only spreads taint (tracked above); what matters is where the variable goes next.
    if (!BUILDS_TEXT.test(s.text) && /^(?:[\w.<>[\],? ]+\s+)?\w+\s*(?:\+|-)?=(?!=)/.test(s.text)) continue;
    if (!/^return\b/.test(s.text) && !BUILDS_TEXT.test(s.text)) {
      if (RECORDS_VALUE.test(s.text)) continue;
      // A same-class helper proven to add only fixed text (it may get the builder and the criteria).
      const call = /^(?:this\.)?(\w+)\s*\(/.exec(s.text);
      if (call && proven.has(call[1]!)) continue;
      // Another class's helper proven the same way (`QueryUtil.addClauseIfRequired(builder, params)`).
      const other = /^([A-Z]\w*)\.(\w+)\s*\(/.exec(s.text);
      if (other && global.get(other[1]!)?.has(other[2]!)) continue;
      // A call statement that isn't given a text builder can't add to the text.
      if (/^[\w.$]+\s*\(/.test(s.text) && !mentions(s.text, builders)) continue;
    }
    why?.(s.text);
    return false;
  }
  return true;
}

/**
 * Same-class `void` helpers that can't put a value into the text: either they get no text builder at
 * all and build no text (`addToPreparedStatement(params, ids)`), or they only add fixed text to the
 * builder they get (`addClauseIfRequired(query, params)`).
 */
function fixedTextHelper(m: Method): boolean {
  if (m.returns !== "void") return false;
  if (!m.types.some((t) => /^(?:java\.lang\.)?String(?:Builder|Buffer|Joiner)$/.test(t)) && !BUILDS_TEXT.test(m.body)) return true;
  if (m.body.includes("->")) return false;
  const builderParams = new Set(
    m.params.filter((p) => new RegExp(`(?<![\\w.$])${p}\\s*\\.\\s*append\\s*\\(`).test(m.body)),
  );
  const others = new Set(m.params.filter((p) => !builderParams.has(p)));
  for (const s of statements(m.body)) {
    if (s.header) continue;
    for (const a of s.text.matchAll(/\.append\s*\(([^()]*(?:\([^()]*\))?[^()]*)\)/g)) {
      // Only fixed text: string literals and constants.
      if (!/^\s*(?:""|[A-Z][A-Z0-9_]*|''|\d+)(?:\s*\+\s*(?:""|[A-Z][A-Z0-9_]*|''|\d+))*\s*$/.test(a[1]!)) return false;
    }
    if (mentions(s.text, others) && !RECORDS_VALUE.test(s.text) && !/^(?:[\w.<>[\],? ]+\s+)?\w+\s*=(?!=)/.test(s.text)) {
      if (!/\.append\s*\(/.test(s.text)) return false;
    }
  }
  return true;
}

/** Per String method of one class: which argument positions can reach its result. */
function analyse(
  stripped: string,
  global: Map<string, Set<string>> = new Map(),
): { methods: Map<string, Method[]>; proven: Set<string>; carries: Map<string, Set<number>> } {
  const methods = new Map<string, Method[]>();
  for (const m of javaMethods(stripped)) methods.set(m.name, [...(methods.get(m.name) ?? []), m]);
  const proven = provenHelpers(methods);
  // Start from "every argument reaches the result" and shrink until stable. Overloads share a name,
  // so a position counts as carried if it is in any declaration.
  const carries = new Map<string, Set<number>>();
  const strings = [...methods].filter(([, ds]) => ds.every((d) => /^(?:java\.lang\.)?String$/.test(d.returns)));
  for (const [name, ds] of strings) carries.set(name, new Set(ds.flatMap((d) => d.params.map((_, i) => i))));
  for (let changed = true; changed; ) {
    changed = false;
    for (const [name, ds] of strings) {
      const now = new Set<number>();
      for (const d of ds) d.params.forEach((p, i) => (clean(d, [p], proven, carries, undefined, global) ? undefined : now.add(i)));
      if (now.size < carries.get(name)!.size) {
        carries.set(name, now);
        changed = true;
      }
    }
  }
  return { methods, proven, carries };
}

const provenHelpers = (methods: Map<string, Method[]>) =>
  new Set([...methods].filter(([, ds]) => ds.every(fixedTextHelper)).map(([n]) => n));

const classOf = (stripped: string) => /\b(?:class|enum|record)\s+(\w+)/.exec(stripped)?.[1];

/** Methods, by class, whose String result holds only fixed text, whatever they are passed. Pure. */
export function literalOnlyBuilders(files: { text: string }[]): BuilderMethod[] {
  const parsed = files.map(({ text }) => ({ stripped: stripJava(text) })).map((f) => ({ ...f, cls: classOf(f.stripped) }));
  // Helpers of every class first, so a builder may call another class's proven helper.
  const global = new Map<string, Set<string>>();
  for (const f of parsed) {
    if (!f.cls) continue;
    const methods = new Map<string, Method[]>();
    for (const m of javaMethods(f.stripped)) methods.set(m.name, [...(methods.get(m.name) ?? []), m]);
    global.set(f.cls, new Set([...(global.get(f.cls) ?? []), ...provenHelpers(methods)]));
  }
  const out: BuilderMethod[] = [];
  for (const f of parsed) {
    if (!f.cls) continue;
    const { methods, carries } = analyse(f.stripped, global);
    for (const [name, c] of carries) if (!c.size && methods.get(name)!.some((d) => d.params.length)) out.push({ cls: f.cls, method: name });
  }
  return out;
}

/** Why a method isn't accepted: the first statement that may carry an argument into the text. For debugging and tests. */
export function rejection(text: string, method: string): string | undefined {
  const { methods, proven, carries } = analyse(stripJava(text));
  let reason: string | undefined;
  for (const m of methods.get(method) ?? []) clean(m, m.params, proven, carries, (s) => (reason ??= s));
  return reason;
}

/** Argument positions of a same-class String method that can reach its result. For debugging and tests. */
export function carriedArgs(text: string, method: string): number[] | undefined {
  const c = analyse(stripJava(text)).carries.get(method);
  return c && [...c].sort();
}

/** For each method name, the classes declaring a String method with it. Pure. */
export function declaredStringMethods(files: { text: string }[]): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const { text } of files) {
    const stripped = stripJava(text);
    const cls = classOf(stripped);
    if (!cls) continue;
    for (const m of javaMethods(stripped)) if (/^(?:java\.lang\.)?String$/.test(m.returns)) out.set(m.name, new Set([...(out.get(m.name) ?? []), cls]));
  }
  return out;
}
