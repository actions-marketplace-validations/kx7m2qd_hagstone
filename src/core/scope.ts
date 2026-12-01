/**
 * Where a file sits in a project: shipped code, tests, or examples. Test and example code is not
 * deployed, so code and dependency findings there are hidden by default (`--include-tests` shows
 * them), and an import that only appears there doesn't make a dependency reachable in production.
 */
export type PathScope = "prod" | "test" | "example" | "tooling";

/** Directory names that hold tests or test data, including seed data for development databases (`seed/`, `seeders/`) (`test/`, `__tests__/`, `e2e/`, `integration-tests/`, `tests-next/`, `backend-test-utils/`). */
const TEST_DIR =
  /^(?:__)?(?:tests?|specs?|testing|e2e|fixtures?|mocks?(?:[-_]?(?:data|responses?|server|api))?|testdata|test[-_]data)(?:__)?$|[-_](?:tests?|e2e|specs?)$|^(?:tests?|e2e)[-_][a-z0-9]+$|[-_]test[-_](?:utils?|helpers?|support)$|^(?:seeds?|seeders?|seed[-_]data)$/i;
/** Test files outside a test directory. */
const TEST_FILE =
  /\.(?:test|spec|e2e|cy|stories|story)\.[cm]?[jt]sx?$|^test_.*\.py$|_test\.py$|^conftest\.py$|^tests?\.py$|^(?:dummy|fake)[-_][\w-]*\.(?:py|[cm]?[jt]s)$|^(?:setup-?tests?|tests?-?setup|(?:jest|vitest|karma)[.-]setup)\.[cm]?[jt]sx?$/i;
/** JVM test classes by naming convention (`UserServiceTest`, `OrderIT`, `TestUtils`). Case-sensitive, so `Contest.java` isn't one. */
const JVM_TEST_FILE = /[a-z0-9](?:Test|Tests|TestCase|IT|ITCase)\.(?:java|kt)$|^Test[A-Z]\w*\.(?:java|kt)$/;
const EXAMPLE_DIR = /^(?:examples?|samples?|demos?|playground)$/i;
/**
 * Build and maintenance scripts: a top-level `scripts/` or `tools/` directory, or one at a monorepo
 * package's root (`packages/web/scripts/`). Only there: `src/app/tools/` is an app route, not tooling.
 */
const TOOLING_DIR = /^(?:(?:packages|apps|libs|services)\/[^/]+\/)?(?:scripts|tools)\//;
/** `server/scripts/`, `backend/tools/`: a scripts folder one level down, outside source trees (`src/`, `app/`, `lib/`). */
const NESTED_TOOLING_DIR = /^(?!(?:src|app|lib|pages|routes)\/)[^/]+\/(?:scripts|tools)\//;
/** Developer-environment folders: dev containers, sandboxes, editor and agent config, CI. Never deployed. */
const DEV_ENV_DIR = /^\.(?:devcontainer|codesandbox|stackblitz|gitpod|vscode|idea|claude|cursor|github|gitlab|circleci|husky|storybook)$/i;
/** Build and release scripts at a project or package root (`build.js`, `release.mjs`, `gulpfile.js`). */
const ROOT_BUILD_FILE = /^(?:build|release|bundle|esbuild|gulpfile|gruntfile|Jakefile)\.[cm]?[jt]s$/i;

/** A JVM source root: the directories below it are a package name (`com/example/shop`), not a layout. */
const JVM_SOURCE_ROOT = /^(?:java|kotlin|scala|groovy)$/;

export function pathScope(relPath: string): PathScope {
  const all = relPath.replace(/\\/g, "/").replace(/^\.\//, "").split("/");
  const file = all.pop() ?? "";
  // `src/main/java/com/example/...`: only the directories up to the source root say what this is.
  const root = all.findIndex((s, i) => JVM_SOURCE_ROOT.test(s) && i > 0 && /^(?:main|test|it|integrationTest)$/.test(all[i - 1]!));
  const segments = root >= 0 ? all.slice(0, root) : all;
  if (segments.some((s) => TEST_DIR.test(s)) || TEST_FILE.test(file) || JVM_TEST_FILE.test(file)) return "test";
  if (segments.some((s) => EXAMPLE_DIR.test(s))) return "example";
  const dir = `${all.join("/")}/`;
  if (TOOLING_DIR.test(dir) || NESTED_TOOLING_DIR.test(dir) || all.some((s) => DEV_ENV_DIR.test(s))) return "tooling";
  const packageRoot = all.length === 0 || (all.length === 2 && /^(?:packages|apps|libs|services)$/.test(all[0]!));
  if (packageRoot && ROOT_BUILD_FILE.test(file)) return "tooling";
  return "prod";
}

/** Files only read by build, lint and test tools (`jest.config.ts`, `.eslintrc.js`, `setup.py`). */
const DEV_CONFIG_FILE =
  /\.config\.[cm]?[jt]s$|^(?:jest|vitest|karma|babel|webpack|rollup|gulpfile|gruntfile|playwright|cypress|eslint|prettier|commitlint|lint-staged)\b[\w.-]*\.(?:[cm]?[jt]s|json)$|^\.[\w-]+rc(?:\.(?:json|ya?ml|[cm]?js))?$|^(?:setup|noxfile|fabfile|tasks)\.py$/i;
/** Documentation build config (Sphinx's `docs/conf.py`, `mkdocs.yml`): read when building the docs site. */
const DOCS_CONFIG = /(?:^|\/)docs?\/(?:source\/)?conf\.py$|(?:^|\/)mkdocs\.ya?ml$/;
/** Tooling that runs the deployed app rather than building or testing it. */
const RUNTIME_TOOLING = /^(?:Dockerfile.*|Containerfile|Procfile)$/;

/**
 * True when evidence found at this path only shows a package is used while developing: test and
 * example code, tool config, and tooling such as package.json scripts, CI files and Makefiles.
 * Dockerfiles and Procfiles run the deployed app, so they count as production.
 */
export function isDevContext(relPath: string, tooling: boolean): boolean {
  if (pathScope(relPath) !== "prod") return true;
  const file = relPath.replace(/\\/g, "/").split("/").pop() ?? "";
  if (RUNTIME_TOOLING.test(file)) return false;
  if (DOCS_CONFIG.test(relPath.replace(/\\/g, "/"))) return true;
  return tooling || DEV_CONFIG_FILE.test(file);
}
