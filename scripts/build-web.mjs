// Builds the public website into web-dist/: the marketing site (site/) at /, the docs (docs-site/,
// Astro with base /docs) at /docs. Used by Vercel (vercel.json) and for a local check:
//   npm ci && npm ci --prefix docs-site && node scripts/build-web.mjs && npx serve web-dist
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(repo, "web-dist");

rmSync(out, { recursive: true, force: true });
execFileSync("npm", ["run", "build"], { cwd: join(repo, "docs-site"), stdio: "inherit" });
cpSync(join(repo, "site"), out, { recursive: true });
cpSync(join(repo, "docs-site", "dist"), join(out, "docs"), { recursive: true });

for (const must of ["index.html", "docs/index.html", "docs/reference/rules/index.html"]) {
  if (!existsSync(join(out, must))) throw new Error(`build-web: ${must} is missing from web-dist/`);
}
console.log(`build-web: site at /, docs at /docs → ${out}`);
