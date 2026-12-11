import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

/**
 * Some rules only make sense when the project uses a particular library: `js-nosql-injection`
 * matches `updateMany(...)` and `find(...)` by name, and in a project with no MongoDB driver those
 * are the project's own methods (Directus's ItemsService, a SQL query builder). A rule names the
 * packages in `metadata.requires-package`; its result is kept when a package.json between the file
 * and the scan root depends on one of them, or when no package.json is found at all (a loose file
 * or an unusual layout: keep rather than guess).
 */
export function requiredPackages(meta: Record<string, unknown> | undefined): string[] | undefined {
  const v = meta?.["requires-package"];
  if (!Array.isArray(v)) return undefined;
  const list = v.filter((x): x is string => typeof x === "string");
  return list.length ? list : undefined;
}

const DEP_FIELDS = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"] as const;

/** Returns a check `(absPath, packages) => keep?`, caching each directory's package.json. */
export function packageGate(root: string): (absPath: string, packages: readonly string[]) => boolean {
  const top = resolve(root);
  const cache = new Map<string, Set<string> | null>();
  const depsIn = (dir: string): Set<string> | null => {
    let deps = cache.get(dir);
    if (deps !== undefined) return deps;
    deps = null;
    try {
      const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as Record<string, unknown>;
      deps = new Set<string>();
      for (const field of DEP_FIELDS) {
        const section = pkg[field];
        if (section && typeof section === "object") for (const name of Object.keys(section)) deps.add(name);
      }
    } catch {
      // No package.json here, or one we can't read: look further up.
    }
    cache.set(dir, deps);
    return deps;
  };
  return (absPath, packages) => {
    let seen = false;
    for (let dir = dirname(resolve(absPath)); ; dir = dirname(dir)) {
      const deps = depsIn(dir);
      if (deps) {
        seen = true;
        if (packages.some((p) => deps.has(p))) return true;
      }
      if (dir === top || !dir.startsWith(top) || dirname(dir) === dir) break;
    }
    return !seen;
  };
}
