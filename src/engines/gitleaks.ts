import { cp, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  fingerprint,
  redactSecret,
  secretDigest,
  type Finding,
} from "../core/finding.js";
import { isDocsPath } from "../core/context.js";
import { pathScope } from "../core/scope.js";
import { toRelative } from "./paths.js";
import { run } from "./run.js";
import type { EngineOutput } from "./types.js";

export interface GitleaksLeak {
  RuleID: string;
  Description: string;
  StartLine: number;
  EndLine: number;
  StartColumn: number;
  Match: string;
  Secret: string;
  File: string;
}

const CONFIG_DIR = fileURLToPath(new URL("../../config", import.meta.url));

/** Generic heuristics are noisier than provider-specific token formats. */
const LOWER_CONFIDENCE_RULES = new Set(["generic-api-key"]);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Words a real credential doesn't contain but a placeholder does (`my-secret-key-which-should-be-changed`). */
const PLACEHOLDER =
  /chang(?:e|ed|eme)|replace|example|sample|your[-_]?|dummy|placeholder|insecure|not[-_ ]?a[-_ ]?secret|do[-_ ]?not[-_ ]?use|x{6,}/i;
/** Prose and templates, where a "key" is an illustration: README.md, docs/*.rst, .env.example, *-samples.yml. */
const DOC_FILE = /\.(?:md|mdx|markdown|rst|adoc|asciidoc|txt)$/i;
const TEMPLATE_FILE =
  /(?:^|[./_-])(?:example|sample|samples|template|dist|defaults)(?:[./_-]|$)/i;
/**
 * Database migration names (`20240618201908-add-lastActiveAt-to-apikey.js`, Django's
 * `("api", "0018_remove_ping_body")`): a timestamp or sequence number, then words.
 */
const MIGRATION_NAME =
  /^(?:\d{4,}[-_][a-z][\w-]*(?:\.(?:js|ts|py|sql|rb))?|\d{4}_[a-z]\w*)$/i;
/** `Pacific/Port_Moresby`: an IANA time zone name from a lookup table. */
const TIMEZONE = /^(?:Africa|America|Antarctica|Asia|Atlantic|Australia|Europe|Indian|Pacific)\/[A-Za-z_+-]+(?:\/[A-Za-z_+-]+)?$/;
/** Keys a provider issues for browsers and apps to ship (PostHog project keys, Stripe publishable keys). */
const PUBLISHABLE_KEY = /^(?:phc_|pk_(?:live|test)_)/;

/**
 * Our rules for hardcoded database passwords (config/gitleaks.toml). They match on where a value is
 * used, not on how random it looks, so they need their own filters for what isn't a password.
 */
export const DB_PASSWORD_RULES = new Set([
  "db-connect-hardcoded-password",
  "db-password-variable",
  "db-password-config",
  "php-db-config-password",
]);
/** Connect-call hits are certain; a name that says "db password" is very likely. */
const DB_CERTAIN_RULES = new Set(["db-connect-hardcoded-password"]);
/** `MYSQL_ALLOW_EMPTY_PASSWORD: yes`, `MYSQL_RANDOM_ROOT_PASSWORD: "1"`: a switch, not a password. */
const SWITCH_VALUE = /^(?:yes|no|true|false|on|off|0|1|y|n)$/i;
/** `dbpass="(.*?)"` in a parser: a regex, not a password. */
const PATTERN_VALUE = /\(\.\*|\.\*\?|\\[wdsS]|\[\^/;
/** `password_here`, `<password>`, `ENC(...)` (Jasypt-encrypted), `%(DB_PASS)s`. */
const DB_PLACEHOLDER = /_here$|^<.*>$|^ENC\(|^%\(|^\*+$|^\.{3}$/i;
/** CI service containers: the database exists only for the length of the job. */
const CI_CONFIG = /(?:^|\/)(?:\.github\/workflows\/|\.gitlab-ci\.ya?ml$|\.circleci\/|azure-pipelines\.ya?ml$|bitbucket-pipelines\.yml$|\.travis\.yml$|\.buildkite\/)/i;
/** docker-compose and dev containers: the password of a local container the file itself creates. */
const LOCAL_CONTAINER_FILE = /(?:^|\/)(?:(?:docker-)?compose[\w.-]*\.ya?ml|\.devcontainer\/[^/]+)$/i;
/**
 * Values docs and doc comments use as stand-ins (Sequelize's docs pass the word "password" as the
 * password; Oracle's samples use scott/tiger). They are also real weak passwords, so they are lowered, not left out.
 */
const SAMPLE_PASSWORDS = new Set([
  "password", "passwd", "pass", "secret", "tiger", "mypassword", "mysecretpassword", "yourpassword", "dbpassword",
  "db_password", "db_pass", "pwd",
]);
/** Passwords people pick first: worth saying, because they are the first ones an attacker tries. */
const COMMON_PASSWORDS = new Set([
  "password", "passw0rd", "pass", "admin", "root", "toor", "secret", "welcome", "letmein", "changeme",
  "123456", "12345678", "1234", "qwerty", "test", "default", "mysql", "postgres", "oracle", "tiger", "sa",
]);

/** Words only, ending in what the value stands for: `db-password`, `postgres-user-password`. */
const BASE64_STAND_IN = /^(?:[a-z]+[-_])+(?:password|passwd|key|secret)$/;

function decoded(value: string): string {
  return /^[A-Za-z0-9+/]{8,}={0,2}$/.test(value) ? Buffer.from(value, "base64").toString("latin1") : "";
}

/** The secret as text: itself, or its base64 decoding when that is readable ASCII. */
function readable(secret: string): string {
  if (!/^[A-Za-z0-9+/=_-]{16,}$/.test(secret)) return secret;
  const decoded = Buffer.from(secret, "base64").toString("latin1");
  return /^[\x20-\x7e]+$/.test(decoded) ? `${secret} ${decoded}` : secret;
}

/** True when a JWT's payload has an `exp` in the past: the token no longer grants anything. */
function expiredJwt(secret: string, now: number): boolean {
  const payload = secret.split(".")[1];
  if (!payload) return false;
  try {
    const exp = (
      JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
        exp?: unknown;
      }
    ).exp;
    return typeof exp === "number" && exp * 1000 < now;
  } catch {
    return false;
  }
}

/**
 * Why a gitleaks hit is not a live credential, or undefined. Only applied where the evidence is in the
 * value or the file type itself; provider-specific formats (AWS, GitHub, Stripe live keys...) are
 * never dropped for their location. Generic hits in tests are handled by scope (src/scan.ts).
 */
export function notASecret(
  l: GitleaksLeak,
  path: string,
  now = Date.now(),
  context?: string,
): string | undefined {
  if (l.RuleID === "jwt" && expiredJwt(l.Secret, now)) return "expired JWT";
  // A token pasted into documentation is a sample of the format, not a credential someone uses.
  if (
    l.RuleID === "jwt" &&
    DOC_FILE.test(path.slice(path.lastIndexOf("/") + 1))
  )
    return "documentation";
  if (
    CURL_RULES.has(l.RuleID) &&
    DOC_FILE.test(path.slice(path.lastIndexOf("/") + 1)) &&
    curlExample(context ?? l.Match)
  )
    return "documentation";
  if (PUBLISHABLE_KEY.test(l.Secret))
    return "publishable key (issued to be public)";
  if (DB_PASSWORD_RULES.has(l.RuleID)) return notADbPassword(l, path);
  if (!LOWER_CONFIDENCE_RULES.has(l.RuleID)) return undefined;
  if (TIMEZONE.test(l.Secret)) return "time zone name";
  if (UUID.test(l.Secret)) return "UUID (an identifier, not a credential)";
  if (MIGRATION_NAME.test(l.Secret)) return "migration name";
  if (PLACEHOLDER.test(readable(l.Secret))) return "placeholder value";
  // `FALLBACK_DUMMY_PASSWORD_HASH = ...`, `EXAMPLE_TOKEN: ...`: the name says it is a stand-in.
  if (
    /dummy|fake|placeholder|example|sample|not[-_ ]?a[-_ ]?secret/i.test(
      l.Match.split(l.Secret).join(" "),
    )
  )
    return "placeholder value";
  const file = path.slice(path.lastIndexOf("/") + 1);
  if (DOC_FILE.test(file)) return "documentation";
  if (TEMPLATE_FILE.test(file)) return "example or template file";
  return undefined;
}

/** Why a database-password hit is not a credential someone could use, or undefined. */
function notADbPassword(l: GitleaksLeak, path: string): string | undefined {
  if (SWITCH_VALUE.test(l.Secret)) return "on/off setting, not a password";
  if (PATTERN_VALUE.test(l.Secret)) return "pattern, not a password";
  if (PLACEHOLDER.test(l.Secret) || DB_PLACEHOLDER.test(l.Secret)) return "placeholder value";
  if (CI_CONFIG.test(path)) return "CI service database (exists only during the job)";
  const file = path.slice(path.lastIndexOf("/") + 1);
  if (DOC_FILE.test(file)) return "documentation";
  if (TEMPLATE_FILE.test(file)) return "example or template file";
  return undefined;
}

/** gitleaks rules for credentials in a curl command (`curl -u user:pass`, `-H "Authorization: ..."`). */
const CURL_RULES = new Set(["curl-auth-user", "curl-auth-header"]);
/** localhost, a bare hostname with no dot (`https://netbox/`), or an example/test domain. */
const EXAMPLE_HOST =
  /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|[\w-]+|(?:[\w-]+\.)*(?:example|test|invalid|localhost|local)(?:\.\w+)?)(?::\d+)?$/i;

/**
 * A curl command in documentation that shows how to call a local or placeholder server
 * (basic auth or a bearer token sent to `http://localhost:8090/...` or `https://netbox/api/`), or has no URL at all
 * (prose that mentions `curl -u`). A command aimed at a real host keeps being reported: a working
 * token pasted into a README is a leak.
 */
function curlExample(text: string): boolean {
  if (/<[\w -]+>|\$\{?[A-Z_]{3,}\}?/.test(text)) return true;
  const hosts = [...text.matchAll(/https?:\/\/([^\s/"'`\\]+)/gi)].map((m) =>
    (m[1] ?? "").replace(/^[^@]*@/, ""),
  );
  return hosts.every((h) => EXAMPLE_HOST.test(h));
}

/** Stripe test-mode keys (`sk_test_`, `rk_test_`) can't move money or read live data. */
const TEST_MODE_KEY = /^(?:sk|rk|pk)_test_/;

/** The hit's lines and the three after it (a curl command continues with `\`), or undefined. */
function linesAround(l: GitleaksLeak, cwd: string): string | undefined {
  try {
    return readFileSync(resolve(cwd, l.File), "utf8")
      .split(/\r?\n/)
      .slice(l.StartLine - 1, l.EndLine + 3)
      .join("\n");
  } catch {
    return undefined;
  }
}

/**
 * One finding per secret value: the same credential copied into many files (generated manifests for
 * each platform, a username equal to its password) is one thing to rotate. The copy in shipped code
 * is reported, preferring it over test, example and docs copies, and the message names the others.
 */
export function normalizeGitleaks(
  root: string,
  leaks: GitleaksLeak[],
): Finding[] {
  const byValue = new Map<string, { leak: GitleaksLeak; hash: string }[]>();
  const seen = new Set<string>();
  for (const l of leaks) {
    const at = `${l.File}\0${l.StartLine}\0${l.Secret}`;
    if (seen.has(at)) continue;
    seen.add(at);
    const hash = secretDigest(l.Secret);
    byValue.set(hash, [...(byValue.get(hash) ?? []), { leak: l, hash }]);
  }
  const rank = (l: GitleaksLeak) => {
    const rel = toRelative(root, l.File);
    return (pathScope(rel) === "prod" ? 0 : 2) + (isDocsPath(rel) ? 1 : 0);
  };
  const out: Finding[] = [];
  for (const group of byValue.values()) {
    group.sort(
      (a, b) =>
        rank(a.leak) - rank(b.leak) ||
        toRelative(root, a.leak.File).localeCompare(
          toRelative(root, b.leak.File),
        ) ||
        a.leak.StartLine - b.leak.StartLine,
    );
    const [first, ...rest] = group;
    const f = toFinding(root, first!.leak, first!.hash);
    if (rest.length) {
      const where = [
        ...new Set(
          rest.map(
            (r) => `${toRelative(root, r.leak.File)}:${r.leak.StartLine}`,
          ),
        ),
      ];
      f.message += ` The same value also appears in ${rest.length} other place${rest.length === 1 ? "" : "s"}: ${where.slice(0, 5).join(", ")}${where.length > 5 ? ` and ${where.length - 5} more` : ""}.`;
    }
    out.push(f);
  }
  return out;
}

function toFinding(root: string, l: GitleaksLeak, secretHash: string): Finding {
  const path = toRelative(root, l.File);
  const redacted = redactSecret(l.Secret);
  if (DB_PASSWORD_RULES.has(l.RuleID)) return dbFinding(path, l, secretHash, redacted);
  const generic = LOWER_CONFIDENCE_RULES.has(l.RuleID);
  return {
    id: fingerprint("gitleaks", l.RuleID, path, secretHash),
    category: "secret",
    engine: "gitleaks",
    ruleId: l.RuleID,
    title: `Hardcoded secret (${l.RuleID})`,
    message:
      `${l.Description} Value: ${redacted}. Revoke and rotate this credential, then load it from ` +
      `an environment variable or a secrets manager. Removing it from the file is not enough if it was committed.`,
    severity: generic
      ? "medium"
      : TEST_MODE_KEY.test(l.Secret)
        ? "low"
        : "high",
    confidence: generic ? "medium" : "high",
    location: {
      path,
      startLine: l.StartLine,
      endLine: l.EndLine,
      startColumn: l.StartColumn,
      snippet: l.Match.split(l.Secret).join(redacted),
    },
    cwe: ["CWE-798"],
    owasp: ["A07:2021 - Identification and Authentication Failures"],
  } satisfies Finding;
}

function dbFinding(path: string, l: GitleaksLeak, secretHash: string, redacted: string): Finding {
  const local = LOCAL_CONTAINER_FILE.test(path);
  // A Kubernetes Secret holds base64, which can encode a stand-in such as the words "db-password".
  const sample = SAMPLE_PASSWORDS.has(l.Secret.toLowerCase()) || BASE64_STAND_IN.test(decoded(l.Secret));
  const common = COMMON_PASSWORDS.has(l.Secret.toLowerCase());
  const message =
    `A database password is written into ${local ? "this container setup file" : "the code"} (value: ${redacted}). ` +
    (sample
      ? "The value looks like a stand-in from an example, so this is rated low; if it is the real password, treat it as high. "
      : common
        ? "It is also a common default, so it is among the first passwords an attacker tries. "
        : "") +
    (local
      ? "It sets the password of a container this file creates, so the risk is low if that container is only for local " +
        "development; keep it out of any compose file used for staging or production. "
      : "Anyone who can read the code or a copy of the build can log in to the database. ") +
    "Load it from an environment variable or a secrets manager, then change the database password: " +
    "removing it from the file is not enough if it was committed.";
  return {
    id: fingerprint("gitleaks", l.RuleID, path, secretHash),
    category: "secret",
    engine: "gitleaks",
    ruleId: l.RuleID,
    title: "Hardcoded database password",
    message,
    severity: local || sample ? "low" : "high",
    confidence: DB_CERTAIN_RULES.has(l.RuleID) ? "high" : "medium",
    location: {
      path,
      startLine: l.StartLine,
      endLine: l.EndLine,
      startColumn: l.StartColumn,
      snippet: l.Match.split(l.Secret).join(redacted),
    },
    cwe: ["CWE-798"],
    owasp: ["A07:2021 - Identification and Authentication Failures"],
  } satisfies Finding;
}

/**
 * Gitleaks always honours `<source>/.gitleaksignore`, whatever `--gitleaks-ignore-path` says.
 * Only the root one is read (nested ones are not), so when it exists we scan a copy without it.
 * Matched case-insensitively because macOS and Windows filesystems usually are.
 */
async function rootIgnoreFiles(root: string): Promise<string[]> {
  return (await readdir(root)).filter(
    (name) => name.toLowerCase() === ".gitleaksignore",
  );
}

export async function runGitleaks(
  bin: string,
  root: string,
): Promise<EngineOutput> {
  const warnings: string[] = [];
  const ignoreFiles = await rootIgnoreFiles(root);
  let cwd = root;
  let copy: string | undefined;
  if (ignoreFiles.length > 0) {
    warnings.push(
      `gitleaks: ignored the repository's ${ignoreFiles.join(", ")}; a scanned repo cannot allowlist its own secrets`,
    );
    copy = await mkdtemp(join(tmpdir(), "hagstone-gitleaks-"));
    const skip = new Set(ignoreFiles.map((name) => join(root, name)));
    await cp(root, copy, {
      recursive: true,
      verbatimSymlinks: true,
      filter: (src) => !skip.has(src),
    });
    cwd = copy;
  }
  try {
    const res = await run(
      bin,
      [
        "dir",
        "--report-format=json",
        "--report-path=-",
        "--no-banner",
        "--exit-code=0",
        "--log-level=error",
        // The scanned repo must not be able to allowlist its own secrets: use our
        // config, not its .gitleaks.toml / .gitleaksignore / `gitleaks:allow` comments.
        `--config=${CONFIG_DIR}/gitleaks.toml`,
        `--gitleaks-ignore-path=${CONFIG_DIR}`,
        "--ignore-gitleaks-allow",
        "--",
        ".",
      ],
      { cwd },
    );
    if (res.code !== 0)
      throw new Error(
        `gitleaks exited ${res.code}: ${res.stderr.trim().slice(0, 500)}`,
      );
    const all = JSON.parse(res.stdout || "[]") as GitleaksLeak[];
    const dropped = new Map<string, number>();
    // Paths are relative to cwd (".") so they map onto the real root unchanged.
    const leaks = all.filter((l) => {
      const rel = toRelative(root, l.File);
      const why = notASecret(
        l,
        rel,
        Date.now(),
        CURL_RULES.has(l.RuleID) ? linesAround(l, cwd) : undefined,
      );
      if (why) dropped.set(why, (dropped.get(why) ?? 0) + 1);
      return !why;
    });
    if (dropped.size) {
      const n = [...dropped.values()].reduce((a, b) => a + b, 0);
      const why = [...dropped].map(([k, v]) => `${v} ${k}`).join(", ");
      warnings.push(
        `gitleaks: ${n} match${n === 1 ? "" : "es"} that ${n === 1 ? "isn't a credential" : "aren't credentials"} left out (${why})`,
      );
    }
    return { findings: normalizeGitleaks(root, leaks), warnings };
  } finally {
    if (copy) await rm(copy, { recursive: true, force: true });
  }
}
