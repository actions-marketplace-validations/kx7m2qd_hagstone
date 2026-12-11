import { SEVERITY_ORDER, type Finding, type Severity } from "./finding.js";

/**
 * Where a finding sits can make it less likely to be exploitable without making it safe: SQL built in
 * a database migration, a secret in documentation or a test. Those findings stay in the report,
 * lowered one level, with the reason shown next to them (`Finding.lowered`). Nothing here removes a
 * finding, and `--fail-on` still compares against the original severity (see `gateSeverity`).
 */

/** Rules that report SQL text assembled from values, as opposed to a traced request → query flow. */
const FORMATTED_SQL_RULES = new Set(["js-sql-formatted-query", "py-sql-formatted-query", "py-sql-joined-fragments", "js-sql-quoted-in-list"]);

/**
 * Database migration directories: `migrations/` (Django, TypeORM, Knex, Alembic projects), Alembic's
 * `alembic/versions/`, Rails' `db/migrate/`, and names built on them: `predefinedMigrations/`,
 * `db-migrations/`, `migration-helpers/`, `migration_scripts/`. Only a directory segment counts, not a
 * file name, so `migrationService.ts` in app code is not one.
 */
const MIGRATION_DIR = /^(?:migrate|migrations?|.*(?:[-_]m|[a-z]M)igrations?|migrations?[-_].*)$/i;

export function isMigrationPath(relPath: string): boolean {
  const dirs = relPath.replace(/\\/g, "/").split("/").slice(0, -1);
  return dirs.some((d) => MIGRATION_DIR.test(d)) || /(?:^|\/)alembic\/versions\//.test(relPath);
}

/** Documentation: a `docs/` or `doc/` directory, or a prose file anywhere. */
const DOCS_DIR = /^(?:docs?|documentation)$/i;
const PROSE_FILE = /\.(?:md|mdx|markdown|rst|adoc|asciidoc|txt)$/i;

export function isDocsPath(relPath: string): boolean {
  const parts = relPath.replace(/\\/g, "/").split("/");
  return PROSE_FILE.test(parts.at(-1) ?? "") || parts.slice(0, -1).some((d) => DOCS_DIR.test(d));
}

/**
 * CI and test configuration: `.ci/compose.yaml`, `.github/`, `.circleci/`, `.env.test`, `compose.e2e.yaml`.
 * Credentials there usually belong to throwaway services the pipeline starts.
 */
const CI_DIR = /^(?:\.ci|ci|\.github|\.gitlab|\.circleci|\.buildkite|\.woodpecker)$/i;
const TEST_CONFIG_FILE = /^(?:\.env\.(?:test|testing|ci|e2e)(?:\.local)?|(?:docker-)?compose[.-](?:ci|test|e2e|visual-tests?)\.ya?ml)$/i;

export function isCiOrTestConfig(relPath: string): boolean {
  const parts = relPath.replace(/\\/g, "/").split("/");
  return TEST_CONFIG_FILE.test(parts.at(-1) ?? "") || parts.slice(0, -1).some((d) => CI_DIR.test(d));
}

/**
 * A third-party runtime or library copied into the repository: a bundled interpreter's standard library
 * (`libreoffice/program/python-core-3.8.16/lib/`), `site-packages/`, `third_party/`. Not code written here.
 */
const BUNDLED_SEGMENT = /^(?:site-packages|dist-packages|third[-_]?party|3rd[-_]?party|thirdparty|python[-_]?(?:core[-_]?)?\d+(?:\.\d+)+|jre|jdk[-_]?\d[\w.-]*)$/i;

export function isBundledThirdParty(relPath: string): boolean {
  return relPath.replace(/\\/g, "/").split("/").slice(0, -1).some((d) => BUNDLED_SEGMENT.test(d));
}

/** Minified bundles (`app.min.js`, `303.27a8ef6801.js`): usually a library someone else built. */
const MINIFIED_FILE = /\.min\.(?:js|css)$|[.-][0-9a-f]{8,}\.(?:js|css)$/i;

/** The secret sits in a form field's placeholder text (`placeholder="sk_live_abc123"`): an example shown to users. */
const PLACEHOLDER_ATTR = /\bplaceholder\b\s*[:=]/i;

const MIGRATION_REASON =
  "In a database migration. Migrations run once, at deploy time, and usually build SQL from the app's own table names and config rather than from requests. Lowered one level; check that no interpolated value comes from outside the app.";
const SECRET_DOCS_REASON =
  "In documentation, where credentials are usually placeholders. Lowered one level; if this is a real credential, rotate it: it is in the repository history either way.";
const SECRET_TEST_REASON =
  "In test or example code, where credentials are usually fakes. Lowered one level; if this is a real credential, rotate it: it is in the repository history either way.";

const SECRET_CI_REASON =
  "In CI or test configuration, where credentials usually belong to throwaway services the pipeline starts. Lowered one level; if this is a real credential, rotate it: it is in the repository history either way.";
const SECRET_PLACEHOLDER_REASON =
  "Used as a form field's placeholder text, which shows users an example of the format. Lowered one level; if it is a real key, rotate it: it is in the repository history either way.";

/** Translation lock files (`i18n/lock/de/app.json`) map each message key to a hash of its text. */
const TRANSLATION_LOCK = /(?:^|\/)(?:i18n|locales?|lang|translations)\/(?:[\w-]+\/)*lock\//i;
const SECRET_LOCK_REASON =
  "In a translation lock file, where each value is a hash of a message, not a credential. Lowered one level; if this is a real credential, rotate it: it is in the repository history either way.";
/** Fixture data named as such: `data/test_e_invoice.json`. */
const TEST_DATA_FILE = /(?:^|\/)test[_-][\w.-]*\.(?:json|ya?ml|xml|csv)$/i;
const BUNDLED_REASON =
  "In a third-party runtime or library bundled into the repository, not code written here. Lowered one level; if it matters, update the bundled copy to a fixed release rather than patching it.";
const SECRET_MINIFIED_REASON =
  "In a minified bundle, usually a library's built file, where such values are the library's public client IDs or identifiers. Lowered one level; if this bundle is built from your code, check whether the value is your key and rotate it.";

/**
 * Two injection rules match method names that databases don't own: `.query()` / `.execute()` (SQL) and
 * `.exists()` / `.remove()` / `.count()` / `.update()` (MongoDB). `helpers.query(handle)` may be a web
 * lookup and `file.exists(path)` a filesystem check. That can't be proven from the call, so such a
 * finding is listed as low with the reason; like every lowering, `--fail-on` still sees the original.
 */
const AMBIGUOUS_CALLS: Record<string, { call: RegExp; database: RegExp }> = {
  "js-sql-injection": {
    call: /([\w$\])]+)\s*\.\s*(?:query|execute)\s*(?:<[^()]*>)?\(/g,
    database: /db|database|conn|pool|client|knex|sequelize|prisma|^tr?x$|transaction|sql|pg|postgres|maria|oracle|clickhouse|snowflake|runner|manager|source|repo|orm|^em$|\)$|\]$/i,
  },
  "js-nosql-injection": {
    call: /(collection\s*\([^()]*\)|(?:\bdb\s*\.\s*)?[\w$\])]+)\s*\.\s*(?:exists|remove|count|update)\s*\(/g,
    database: /^[A-Z]|[Mm]odel|[Cc]ollection|mongo|^db\s*\.|\]$/,
  },
};
const SQL_TEXT = /\bselect\b[\s\S]*\bfrom\b|\binsert\s+into\b|\bupdate\b[\s\S]*\bset\b|\bdelete\s+from\b|\bwhere\b\s+\w/i;

function ambiguousCallReason(f: Finding): string | undefined {
  const rule = AMBIGUOUS_CALLS[f.ruleId];
  if (!rule) return undefined;
  const snippet = f.location.snippet ?? "";
  const calls = [...snippet.matchAll(rule.call)];
  // No such call (a more specific sink like `$queryRawUnsafe` or `find`), or one on a database: keep.
  if (!calls.length || calls.some((m) => rule.database.test(m[1]!))) return undefined;
  if (f.ruleId === "js-sql-injection" && [snippet, ...(f.dataflow ?? []).map((s) => s.snippet ?? "")].some((s) => SQL_TEXT.test(s))) return undefined;
  const call = calls[0]![0].replace(/\s*(?:<[^()]*>)?\($/, "");
  return `\`${call}()\` may not be a database call: nothing but the method name says it is. Listed as low; check what it runs. If it does query a database, treat it at the original severity.`;
}

/**
 * A redirect to a model's own URL method. Usually local, but a
 * name proves nothing, so it stays listed as low.
 */
const NAMED_REDIRECT = /\.(?:get_absolute_url\(\)|[a-z_]*(?:admin|ticket|staff|change)_url\b)|\bredirect\(\s*(?:ticket|obj|instance|source)\s*\)/;

function namedRedirectReason(f: Finding): string | undefined {
  if (f.ruleId !== "py-open-redirect") return undefined;
  const sink = f.location.snippet ?? "";
  if (!NAMED_REDIRECT.test(sink)) return undefined;
  return "The target looks like a URL the app builds or checks itself (a model's URL method), going by its name. Listed as low; confirm it can't return another site's address.";
}

/** A class named for placing keys on a hash ring or for cache keys, where a hash guards nothing. */
const NON_SECURITY_HASH_FILE = /(?:ConsistentHash|CacheKey|HashRing)\w*\.java$/;
const NON_SECURITY_HASH_REASON =
  "In a class named for consistent hashing or cache keys, where the hash spreads keys and protects nothing. Lowered one level; check that its output is never used as a password hash, token or signature.";

/** Command strings built from values: reported wherever they are, whether or not a request reaches them. */
const FORMATTED_COMMAND_RULES = new Set(["js-shell-formatted-command", "py-shell-formatted-command"]);
/** `extra/release/publish.mjs`: a project's own maintenance scripts, run by hand or by CI. */
const MAINTENANCE_DIR = /^(?:(?:packages|apps)\/[^/]+\/)?(?:extra|release|\.release|ci)\//;
const MAINTENANCE_REASON =
  "In a maintenance or release script folder, where commands are usually built from the maintainer's own input. Lowered one level; check that the app never runs this with a value from a user.";

function contextReason(f: Finding): string | undefined {
  const path = f.location.path;
  if ((f.category === "code" || f.category === "secret") && isBundledThirdParty(path)) return BUNDLED_REASON;
  if (FORMATTED_COMMAND_RULES.has(f.ruleId) && MAINTENANCE_DIR.test(path)) return MAINTENANCE_REASON;
  if (f.ruleId === "java-weak-hash" && NON_SECURITY_HASH_FILE.test(path)) return NON_SECURITY_HASH_REASON;
  if (f.category === "code" && FORMATTED_SQL_RULES.has(f.ruleId) && isMigrationPath(path)) return MIGRATION_REASON;
  if (f.category === "secret") {
    if (isDocsPath(path)) return SECRET_DOCS_REASON;
    if (f.scope === "test" || f.scope === "example" || TEST_DATA_FILE.test(path)) return SECRET_TEST_REASON;
    if (TRANSLATION_LOCK.test(path)) return SECRET_LOCK_REASON;
    if (isCiOrTestConfig(path)) return SECRET_CI_REASON;
    if (PLACEHOLDER_ATTR.test(f.location.snippet ?? "")) return SECRET_PLACEHOLDER_REASON;
    if (MINIFIED_FILE.test(path)) return SECRET_MINIFIED_REASON;
  }
  return undefined;
}

function oneLower(s: Severity): Severity {
  return SEVERITY_ORDER[Math.min(SEVERITY_ORDER.indexOf(s) + 1, SEVERITY_ORDER.length - 1)]!;
}

/** Lower findings whose location makes them less likely to matter, recording why. Mutates in place. */
export function applyContext(findings: Finding[]): void {
  for (const f of findings) {
    if (f.lowered) continue;
    const ambiguous = ambiguousCallReason(f) ?? namedRedirectReason(f);
    if (ambiguous && f.severity !== "low" && f.severity !== "info") {
      f.lowered = { reason: ambiguous, originalSeverity: f.severity };
      f.severity = "low";
      continue;
    }
    const reason = contextReason(f);
    if (!reason) continue;
    const lower = oneLower(f.severity);
    if (lower === f.severity) continue;
    f.lowered = { reason, originalSeverity: f.severity };
    f.severity = lower;
  }
}
