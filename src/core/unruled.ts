import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { isIgnored } from "./ignore.js";
import { pathScope } from "./scope.js";

/**
 * Source languages Hagstone has no code rules for, by file extension. A project written in one of
 * these must not read as clean just because no rule exists to look at it. Remove an entry when
 * `rules/` gains that language.
 */
const UNRULED: Record<string, string> = {
  php: "PHP", go: "Go", rb: "Ruby", erb: "Ruby", cs: "C#", cshtml: "C#", kt: "Kotlin", kts: "Kotlin",
  swift: "Swift", rs: "Rust", c: "C/C++", h: "C/C++", cc: "C/C++", cpp: "C/C++", cxx: "C/C++", hpp: "C/C++",
  m: "Objective-C", mm: "Objective-C", scala: "Scala", groovy: "Groovy", dart: "Dart", ex: "Elixir", exs: "Elixir",
  pl: "Perl", pm: "Perl", lua: "Lua", sol: "Solidity", sh: "shell", bash: "shell", ps1: "PowerShell",
  jsp: "JSP", vue: "Vue", svelte: "Svelte",
};

/**
 * One line naming the source files no code rule covers ("code in 3 PHP files, 1 Go file ..."), or
 * undefined when there are none. Counts what the scan would otherwise report on: ignored paths are
 * left out, and so is test and example code unless `includeTests`. Symlinks are not followed.
 */
export async function unruledSources(root: string, ignores: string[], includeTests: boolean): Promise<string | undefined> {
  const counts = new Map<string, number>();
  async function walk(dir: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(join(root, dir), { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const path = dir ? `${dir}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!isIgnored(`${path}/`, ignores) && !isIgnored(path, ignores)) await walk(path);
        continue;
      }
      if (!e.isFile() || !e.name.includes(".")) continue;
      const lang = UNRULED[e.name.slice(e.name.lastIndexOf(".") + 1).toLowerCase()];
      if (!lang || isIgnored(path, ignores) || (!includeTests && pathScope(path) !== "prod")) continue;
      counts.set(lang, (counts.get(lang) ?? 0) + 1);
    }
  }
  await walk("");
  if (!counts.size) return undefined;
  const list = [...counts]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([lang, n]) => `${n} ${lang} ${n === 1 ? "file" : "files"}`)
    .join(", ");
  return `code in ${list} (Hagstone has code rules only for JavaScript/TypeScript, Python and Java)`;
}
