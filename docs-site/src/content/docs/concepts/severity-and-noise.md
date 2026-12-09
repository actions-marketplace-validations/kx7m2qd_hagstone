---
title: Severity and noise
description: How severity and confidence are set, and everything Hagstone does by default to keep the list short.
---

## Severity

| Severity | Meaning | Examples |
|---|---|---|
| `critical` | Exploitable from outside with little effort; full compromise of data or the server. | SQL injection, command injection, a leaked cloud key, a malicious package |
| `high` | Serious, usually exploitable. | XSS, path traversal, SSRF, a dependency with a high-severity advisory, a public bucket |
| `medium` | Real, but needs more conditions to exploit, or limits damage less. | Weak hashing for passwords, a missing auth check on a non-admin route |
| `low` | Worth fixing when you're in the file. | |
| `info` | Context, not a problem on its own. | |

Code rule severities are set per rule (see the [catalogue](/docs/reference/rules/)). Dependency severity is the worst advisory's. IaC severity is Trivy's.

## Confidence

How sure a rule is that a match is a real issue:

- **`high`**: the rule follows untrusted input from where it enters to where it's used, and stops at sanitizers. Rarely wrong.
- **`medium`**: a risky pattern in a context that's usually dangerous.
- **`low`**: a pattern that's sometimes fine. Worth a look.

## The gate

`--fail-on <severity>` fails the scan (exit `1`) when any reported finding is at least that severe. Default: `high`. `none` never fails on findings.

## What's quiet by default

Each of these is counted in the report, so nothing disappears silently.

### Unused dependencies are lowered

A vulnerable npm or PyPI package that only tests, build tools or dev dependencies use never runs where your app is deployed: it is hidden and counted, and doesn't fail the gate (`--include-dev-deps` lists it again). One that your production dependencies install but nothing imports is shown one severity level lower; the gate still uses the **original** severity, unless you pass `--trust-reachability`. [Reachability](/docs/guides/dependencies/#reachability) explains how it's worked out.

### Test, example and dev-script code

Code and dependency findings in test, example and dev-script code are hidden and counted. A path counts as one of these when:

- a folder in it is named like `test`, `tests`, `__tests__`, `spec`, `e2e`, `fixtures`, `mocks`, `testdata`, `examples`, `samples`, `demo` or `playground`;
- it's in a top-level `scripts/` or `tools/` folder, one at a monorepo package's root (`packages/web/scripts/`), or one a level down outside a source tree (`server/scripts/`), which hold build and maintenance scripts rather than the app;
- it's in a developer-environment folder: `.devcontainer`, `.codesandbox`, `.github`, `.vscode`, `.claude` and similar;
- it's a build script at a project or package root (`build.js`, `release.mjs`, `gulpfile.js`);
- or the file is named like `*.test.ts`, `*.spec.js`, `*.stories.tsx`, `setupTests.ts`, `vitest.setup.ts`, `test_*.py`, `*_test.py`, `conftest.py`, `UserServiceTest.java` or `OrderIT.java`.

**Malicious packages and provider-format secrets are always shown**, wherever they are: an AWS, GitHub or Stripe key in a test file is still a leaked key. Generic high-entropy matches (`generic-api-key`), private keys and JWTs in test code are hidden with the rest: in test fixtures they are almost always sample data, throwaway TLS keys and sample tokens. `--include-tests` shows everything.

### Secret matches that aren't credentials

Gitleaks' generic rule matches any long random-looking value next to a word like "key" or "token". Hagstone leaves out generic matches whose value is a UUID (an identifier), a placeholder (`change-me`, `your-key-here`, or base64 of one), or that sit in documentation (`.md`, `.rst`, `.txt`) or template files (`.env.example`, `*-sample.yml`). JWTs whose `exp` has passed, and JWTs in documentation (samples of the format), are left out too. A warning line counts what was left out. Stripe test-mode keys (`sk_test_`, `rk_test_`) are reported as low.

### Hardcoded database passwords

A short, guessable database password (`$pass = 'welcome'`) doesn't look random, so Gitleaks' built-in rules miss it. Hagstone adds rules that look at where a value is used instead:

- a literal password in a connect call: PHP `mysqli_connect`, `new mysqli`, `new PDO`; Java `DriverManager.getConnection`; Python `psycopg2`, `pymysql`, `mysql.connector`, `oracledb` and similar; Node `createConnection`, `createPool`, `new Pool`, `new Client`, `new Sequelize`;
- a literal assigned to a name that says it's a database password: `$g_db_pass`, `DB_PASSWORD`, `define('DB_PASSWORD', …)`, `'db_pass' => …`;
- the same in config files, where values are often unquoted: `DB_PASSWORD=…` in `.env`, `spring.datasource.password=…`, `PGPASSWORD=…`;
- a plain `$pass` or `$password` inside a PHP file that is the database connection (`config/db.php`, `db_connect.php`).

Values read at run time (`getenv(…)`, `process.env.…`, `${DB_PASSWORD}`) never match. The same password in several files is one finding that names the other places.

Left out, and counted in the warning line: on/off settings (`MYSQL_ALLOW_EMPTY_PASSWORD: yes`), regex patterns, placeholders (`password_here`, `<password>`, `ENC(…)`), passwords of CI service databases (`.github/workflows`, `.gitlab-ci.yml`: the database only exists during the job), documentation and template files. Reported as low, with the reason in the message: the password of a container a `docker-compose.yml` or `.devcontainer` file creates, and stand-in values from examples (`password`, `secret`, Oracle's `tiger`).

### IaC hardening

Infrastructure checks that don't expose anything on their own are hidden. `--include-hardening` shows them. [Details](/docs/guides/infrastructure-as-code/#exposure-first-hardening-hidden).

### Install scripts

Reported only alongside another supply-chain signal. [Details](/docs/guides/supply-chain/).

### Grouping

One finding per package to upgrade, not one per advisory. For container images, one per source package.

### Your baseline

Once you've [baselined](/docs/guides/existing-codebase/), only new findings, and old ones that got worse, are reported.

### Commands in maintenance scripts

A shell command built from values in a top-level `extra/`, `release/`, `.release/` or `ci/` folder (or one at a monorepo package's root) is shown one level lower, with the reason: such commands are usually built from the maintainer's own input. `--fail-on` still uses the original severity.

### TLS checks turned off on purpose

In JavaScript and TypeScript, `rejectUnauthorized: false` is shown one level lower when the same file reads the result (`socket.authorized` or `authorizationError`), as certificate checkers do. The reason quotes that line, and `--fail-on` still uses the original severity. New in 0.8.0.

### CSRF exemptions on token-authenticated views

In Python, a CSRF-exempt view is shown one level lower when it identifies the caller by an `Authorization` header or an API key and never touches the session or cookies. The reason quotes the line, and `--fail-on` still uses the original severity. New in 0.8.0. After 0.8.0 it also follows a decorator on the view (`@authorize`, defined in the same file or imported from the project) whose own code reads the API key header, and it counts a webhook secret header (`X-Telegram-Bot-Api-Secret-Token`, `X-Hub-Signature`) as the caller's credential.

### Error messages chosen by a function

In JavaScript and TypeScript, an XSS finding on `res.send(message)` is lowered to low when `message` comes from a function whose returns are all fixed strings or empty. The reason names the function, and `--fail-on` still uses the original severity. New in 0.8.0.

### Redirects to a route the app builds

In Python, an open redirect is shown one level lower when the target is a `url_for` or `reverse` call, a variable only ever assigned one, or a function that only returns one. Calls that take `**` arguments don't count. The reason quotes what built it, and `--fail-on` still uses the original severity. New in 0.8.0.

### Commands built from the app's own configuration

In JavaScript and TypeScript, a shell command passed to `exec` or `execSync` is shown one level lower when every changing part of it traces, within the same function, to the process's startup data (`process.argv`, `process.env`, `__dirname`, `os.homedir()`) or the app's own config object (`obj.args`, `this.config`). A function parameter, request data, a call Hagstone doesn't know, or a name it can't trace keeps the finding as it is. The reason quotes the command, and `--fail-on` still uses the original severity. New after 0.8.0.

## A shorter report: `--brief`

Optional, and new in 0.8.0. By default the text report lists every finding it shows.

```sh
hagstone scan . --brief
```

With `--brief`, code findings that are **medium or lower** and come from a rule that isn't `high` confidence are counted by severity and type instead of listed one by one. Always listed: every critical and high finding, findings that came back from your baseline, and secrets, dependencies, infrastructure and licenses.

It changes only the text report. JSON, SARIF and the exit code cover every finding, and the report says how many of the counted ones are at or above `--fail-on`.

A counted finding can still be real, so read the full report before a release. We're trying `--brief` as an option first: if it folded something you needed, [open an issue](https://github.com/kx7m2qd/hagstone/issues).

## See everything

```sh
hagstone scan . --include-tests --include-dev-deps --include-hardening --no-reachability --no-baseline --fail-on none
```
