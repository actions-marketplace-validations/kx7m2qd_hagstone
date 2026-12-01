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
/** Keys a provider issues for browsers and apps to ship (PostHog project keys, Stripe publishable keys). */
const PUBLISHABLE_KEY = /^(?:phc_|pk_(?:live|test)_)/;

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
  if (!LOWER_CONFIDENCE_RULES.has(l.RuleID)) return undefined;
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
  for (const l of leaks) {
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
