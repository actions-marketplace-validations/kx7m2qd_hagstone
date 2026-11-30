import { cp, mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { fingerprint, redactSecret, secretDigest, type Finding } from "../core/finding.js";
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
const PLACEHOLDER = /chang(?:e|ed|eme)|replace|example|sample|your[-_]?|dummy|placeholder|insecure|not[-_ ]?a[-_ ]?secret|do[-_ ]?not[-_ ]?use|x{6,}/i;
/** Prose and templates, where a "key" is an illustration: README.md, docs/*.rst, .env.example, *-samples.yml. */
const DOC_FILE = /\.(?:md|mdx|markdown|rst|adoc|asciidoc|txt)$/i;
const TEMPLATE_FILE = /(?:^|[./_-])(?:example|sample|samples|template|dist|defaults)(?:[./_-]|$)/i;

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
    const exp = (JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { exp?: unknown }).exp;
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
export function notASecret(l: GitleaksLeak, path: string, now = Date.now()): string | undefined {
  if (l.RuleID === "jwt" && expiredJwt(l.Secret, now)) return "expired JWT";
  // A token pasted into documentation is a sample of the format, not a credential someone uses.
  if (l.RuleID === "jwt" && DOC_FILE.test(path.slice(path.lastIndexOf("/") + 1))) return "documentation";
  if (!LOWER_CONFIDENCE_RULES.has(l.RuleID)) return undefined;
  if (UUID.test(l.Secret)) return "UUID (an identifier, not a credential)";
  if (PLACEHOLDER.test(readable(l.Secret))) return "placeholder value";
  const file = path.slice(path.lastIndexOf("/") + 1);
  if (DOC_FILE.test(file)) return "documentation";
  if (TEMPLATE_FILE.test(file)) return "example or template file";
  return undefined;
}

/** Stripe test-mode keys (`sk_test_`, `rk_test_`) can't move money or read live data. */
const TEST_MODE_KEY = /^(?:sk|rk|pk)_test_/;

export function normalizeGitleaks(root: string, leaks: GitleaksLeak[]): Finding[] {
  return leaks.map((l) => {
    const path = toRelative(root, l.File);
    const secretHash = secretDigest(l.Secret);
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
      severity: generic ? "medium" : TEST_MODE_KEY.test(l.Secret) ? "low" : "high",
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
  });
}

/**
 * Gitleaks always honours `<source>/.gitleaksignore`, whatever `--gitleaks-ignore-path` says.
 * Only the root one is read (nested ones are not), so when it exists we scan a copy without it.
 * Matched case-insensitively because macOS and Windows filesystems usually are.
 */
async function rootIgnoreFiles(root: string): Promise<string[]> {
  return (await readdir(root)).filter((name) => name.toLowerCase() === ".gitleaksignore");
}

export async function runGitleaks(bin: string, root: string): Promise<EngineOutput> {
  const warnings: string[] = [];
  const ignoreFiles = await rootIgnoreFiles(root);
  let cwd = root;
  let copy: string | undefined;
  if (ignoreFiles.length > 0) {
    warnings.push(`gitleaks: ignored the repository's ${ignoreFiles.join(", ")}; a scanned repo cannot allowlist its own secrets`);
    copy = await mkdtemp(join(tmpdir(), "hagstone-gitleaks-"));
    const skip = new Set(ignoreFiles.map((name) => join(root, name)));
    await cp(root, copy, { recursive: true, verbatimSymlinks: true, filter: (src) => !skip.has(src) });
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
    if (res.code !== 0) throw new Error(`gitleaks exited ${res.code}: ${res.stderr.trim().slice(0, 500)}`);
    const all = JSON.parse(res.stdout || "[]") as GitleaksLeak[];
    const dropped = new Map<string, number>();
    // Paths are relative to cwd (".") so they map onto the real root unchanged.
    const leaks = all.filter((l) => {
      const why = notASecret(l, toRelative(root, l.File));
      if (why) dropped.set(why, (dropped.get(why) ?? 0) + 1);
      return !why;
    });
    if (dropped.size) {
      const n = [...dropped.values()].reduce((a, b) => a + b, 0);
      const why = [...dropped].map(([k, v]) => `${v} ${k}`).join(", ");
      warnings.push(`gitleaks: ${n} match${n === 1 ? "" : "es"} that ${n === 1 ? "isn't a credential" : "aren't credentials"} left out (${why})`);
    }
    return { findings: normalizeGitleaks(root, leaks), warnings };
  } finally {
    if (copy) await rm(copy, { recursive: true, force: true });
  }
}
