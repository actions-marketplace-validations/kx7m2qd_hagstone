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

### IaC hardening

Infrastructure checks that don't expose anything on their own are hidden. `--include-hardening` shows them. [Details](/docs/guides/infrastructure-as-code/#exposure-first-hardening-hidden).

### Install scripts

Reported only alongside another supply-chain signal. [Details](/docs/guides/supply-chain/).

### Grouping

One finding per package to upgrade, not one per advisory. For container images, one per source package.

### Your baseline

Once you've [baselined](/docs/guides/existing-codebase/), only new findings, and old ones that got worse, are reported.

## See everything

```sh
hagstone scan . --include-tests --include-dev-deps --include-hardening --no-reachability --no-baseline --fail-on none
```
