import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Finding } from "../src/core/finding.js";
import { applyCertificateChecks, applyCsrfContext, applyFixedMessages, applyGuards, applyOperatorCommands, applyPurpose } from "../src/core/guards.js";

const finding = (ruleId: string, path: string, line: number, snippet: string): Finding => ({
  id: `${ruleId}:${path}:${line}`,
  engine: "opengrep",
  category: "code",
  ruleId,
  title: ruleId,
  message: "",
  severity: "medium",
  location: { path, startLine: line, snippet },
  cwe: [],
  owasp: [],
});

describe("checks before a redirect, file path or URL use", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-guards-"));
    await writeFile(
      join(root, "views.py"),
      `def login_done(request):
    redirect_url = request.GET.get("next")
    if redirect_url and _allow_redirect(redirect_url):
        return redirect(redirect_url)


def signup(request):
    form = SignupForm(request.POST)
    if not form.is_valid():
        return HttpResponseBadRequest()
    nxt = request.GET.get("next")
    return redirect(nxt)


def pushover(request):
    subscription_url = (
        settings.PUSHOVER_SUBSCRIPTION_URL
        + "?"
        + urlencode({"success": request.GET.get("s")})
    )
    return redirect(subscription_url)


def relative(request):
    return redirect("/" + request.GET.get("next"))
`,
    );
    await writeFile(
      join(root, "Download.java"),
      `class Download {
    public void fileDownload(String fileName, HttpServletResponse response) throws Exception {
        if (!FileUtils.checkAllowDownload(fileName)) {
            throw new Exception("not allowed");
        }
        String filePath = RuoYiConfig.getDownloadPath() + fileName;
        FileUtils.writeBytes(filePath, response.getOutputStream());
    }
}
`,
    );
  });
  afterAll(() => rm(root, { recursive: true, force: true }));

  it("lowers a use inside an allowlist check, quoting the check", async () => {
    const f = finding("py-open-redirect", "views.py", 4, "return redirect(redirect_url)");
    await applyGuards([f], root);
    expect(f.severity).toBe("low");
    expect(f.lowered?.originalSeverity).toBe("medium");
    expect(f.lowered?.reason).toContain("_allow_redirect(redirect_url)");
  });

  it("keeps a redirect after a form check that says nothing about the target", async () => {
    const f = finding("py-open-redirect", "views.py", 12, "return redirect(nxt)");
    await applyGuards([f], root);
    expect(f.severity).toBe("medium");
    expect(f.lowered).toBeUndefined();
  });

  it("lowers a redirect to a fixed address with request data only in the query", async () => {
    const f = finding("py-open-redirect", "views.py", 21, "return redirect(subscription_url)");
    await applyGuards([f], root);
    expect(f.lowered?.reason).toContain("settings.PUSHOVER_SUBSCRIPTION_URL");
  });

  it("keeps a bare leading slash: `//evil.com` is another site", async () => {
    const f = finding("py-open-redirect", "views.py", 25, 'return redirect("/" + request.GET.get("next"))');
    await applyGuards([f], root);
    expect(f.lowered).toBeUndefined();
  });

  it("follows the value back through the variable it was built from", async () => {
    const f = finding("java-path-traversal", "Download.java", 7, "FileUtils.writeBytes(filePath, response.getOutputStream());");
    await applyGuards([f], root);
    expect(f.lowered?.reason).toContain("checkAllowDownload(fileName)");
  });

  it("leaves other rules alone", async () => {
    const f = finding("py-sql-injection", "views.py", 4, "return redirect(redirect_url)");
    await applyGuards([f], root);
    expect(f.lowered).toBeUndefined();
  });
});

describe("weak hash and weak random, by what the value is for", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-purpose-"));
    await writeFile(
      join(root, "digest.ts"),
      `export function digestHeader(username: string, realm: string, password: string, nonce: string) {
  const ha1 = md5(\`\${username}:\${realm}:\${password}\`);
  const ha2 = md5(\`GET:/\`);
  return md5(\`\${ha1}:\${nonce}:\${ha2}\`);
}

export function storePassword(password: string) {
  return md5(password);
}

export function cacheKey(url: string) {
  return createHash("md5").update(url).digest("hex");
}
`,
    );
  });
  afterAll(() => rm(root, { recursive: true, force: true }));

  it("lowers MD5 that HTTP Digest authentication requires, and keeps it for passwords", async () => {
    const { applyPurpose } = await import("../src/core/guards.js");
    const digest = finding("js-weak-hash", "digest.ts", 4, "return md5(...)");
    const password = finding("js-weak-hash", "digest.ts", 8, "return md5(password);");
    const cache = finding("js-weak-hash", "digest.ts", 12, 'return createHash("md5").update(url).digest("hex");');
    await applyPurpose([digest, password, cache], root);
    expect(digest.lowered?.reason).toMatch(/Digest authentication/);
    expect(password.lowered).toBeUndefined();
    expect(cache.lowered?.reason).toMatch(/identifier/);
  });
});

describe("guard shapes from real projects", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-guards2-"));
    await writeFile(
      join(root, "auth.py"),
      `def login():
    user = check()
    if request.args.get("next") and validators.is_safe_url(
        request.args.get("next")
    ):
        return redirect(request.args.get("next"))


def login_unchecked():
    if request.args.get("next"):
        return redirect(request.args.get("next"))


def start(request):
    url = reverse(
        "cfp:event.submit",
        kwargs={"event": request.event.slug},
    )
    if request.GET:
        url += f"?{request.GET.urlencode()}"
    return redirect(url)


def start_bad(request):
    url = reverse("home")
    url += request.GET.get("next")
    return redirect(url)


def redirect_view(request):
    signer = signing.Signer(salt="safe-redirect")
    try:
        url = signer.unsign(request.GET.get("url", ""))
    except signing.BadSignature:
        return HttpResponseBadRequest("Invalid parameter")
    return HttpResponseRedirect(url)
`,
    );
    await writeFile(
      join(root, "Upload.java"),
      `class Upload {
    private Path createUploadDirectory(String requestedPath) throws IOException {
        String value = requestedPath == null ? "" : requestedPath.replace('\\\\', '/');
        if (value.startsWith("/") || value.indexOf(':') >= 0) {
            throw new SecurityException("Absolute paths are not allowed");
        }
        Path relative = Paths.get(value);
        return relative;
    }

    private Path logged(String requestedPath) {
        if (requestedPath.contains("..")) {
            log.warn("odd path");
        }
        return Paths.get(requestedPath);
    }
}
`,
    );
  });
  afterAll(() => rm(root, { recursive: true, force: true }));

  it("matches a check and a use that read the same request value inline, over a multi-line condition", async () => {
    const f = finding("py-open-redirect", "auth.py", 6, 'return redirect(request.args.get("next"))');
    await applyGuards([f], root);
    expect(f.lowered?.reason).toContain("is_safe_url");
  });

  it("keeps an inline read that is only tested for presence", async () => {
    const f = finding("py-open-redirect", "auth.py", 11, 'return redirect(request.args.get("next"))');
    await applyGuards([f], root);
    expect(f.lowered).toBeUndefined();
  });

  it("treats `url = reverse(...)` then only `url += \"?...\"` as a fixed address", async () => {
    const f = finding("py-open-redirect", "auth.py", 21, "return redirect(url)");
    await applyGuards([f], root);
    expect(f.lowered?.reason).toContain("reverse(");
  });

  it("keeps `url += request data` without a `?`: the request picks the path", async () => {
    const f = finding("py-open-redirect", "auth.py", 27, "return redirect(url)");
    await applyGuards([f], root);
    expect(f.lowered).toBeUndefined();
  });

  it("lowers a value that comes out of a signature check", async () => {
    const f = finding("py-open-redirect", "auth.py", 36, "return HttpResponseRedirect(url)");
    await applyGuards([f], root);
    expect(f.lowered?.reason).toContain("signer.unsign");
  });

  it("lowers a path after `if (bad shape) throw`", async () => {
    const f = finding("java-path-traversal", "Upload.java", 7, "Path relative = Paths.get(value);");
    await applyGuards([f], root);
    expect(f.lowered?.reason).toContain('value.startsWith("/")');
  });

  it("keeps a traversal test that only logs", async () => {
    const f = finding("java-path-traversal", "Upload.java", 15, "return Paths.get(requestedPath);");
    await applyGuards([f], root);
    expect(f.lowered).toBeUndefined();
  });
});

describe("TLS verification off, with the result read afterwards", () => {
  let root: string;
  const off = "tls.connect({ host, rejectUnauthorized: false })";
  const run = async (source: string, snippet = off) => {
    await writeFile(join(root, "a.ts"), source);
    const f = finding("js-tls-verification-disabled", "a.ts", 1, snippet);
    await applyCertificateChecks([f], root);
    return f;
  };
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-tls-"));
  });
  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it("lowers it and quotes the line that reads the result", async () => {
    const f = await run(`const socket = ${off};\nconst trusted = socket.authorized;\n`);
    expect(f.severity).toBe("low");
    expect(f.lowered?.originalSeverity).toBe("medium");
    expect(f.lowered?.reason).toContain("a.ts:2");
  });

  it("keeps it when nothing reads the result", async () => {
    for (const source of [
      `const socket = ${off};\n`,
      `const socket = ${off};\n// TODO: check socket.authorized\n`,
      `const socket = ${off};\nlog("socket.authorized");\nif (user.authorized) go();\n`,
    ])
      expect((await run(source)).severity).toBe("medium");
  });

  it("keeps the process-wide switch, which no single check covers", async () => {
    const f = await run(`process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\nconst t = socket.authorized;\n`, 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"');
    expect(f.severity).toBe("medium");
  });
});

describe("CSRF exemption on a view that authenticates without cookies", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-csrf-"));
  });
  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });
  const severity = async (body: string) => {
    await writeFile(join(root, "v.py"), `@csrf_exempt\ndef hook(\n    request: HttpRequest,\n) -> HttpResponse:\n${body}\n\ndef other(request):\n    return request.user\n`);
    const f = finding("py-csrf-disabled", "v.py", 1, "@csrf_exempt");
    await applyCsrfContext([f], root);
    return f.severity;
  };

  it("lowers header and API key authentication", async () => {
    for (const body of [
      '    key = request.headers.get("Authorization")\n    return ok(key)',
      '    if "Authorization" in request.headers:\n        return ok()',
      "    profile = validate_api_key(request, role, key)\n    return ok(profile)",
    ])
      expect(await severity(body)).toBe("low");
  });

  it("follows a decorator that reads an API key or webhook secret, in the file or imported", async () => {
    await writeFile(join(root, "decorators.py"), `def authorize(f):\n    def wrapper(request, *a):\n        if "X-Api-Key" in request.headers:\n            key = request.headers["X-Api-Key"]\n        return f(request, *a)\n    return wrapper\n`);
    const imported = `from decorators import authorize\n\n@cors("GET")\n@csrf_exempt\n@authorize\ndef pings(request, code):\n    return ok(code)\n`;
    await writeFile(join(root, "api.py"), imported);
    const f = finding("py-csrf-disabled", "api.py", 3, '@cors("GET")');
    await applyCsrfContext([f], root);
    expect(f.severity).toBe("low");
    expect(f.lowered?.reason).toContain("@authorize");
    expect(await severity('    t = request.headers.get("X-Telegram-Bot-Api-Secret-Token")\n    return ok(t)')).toBe("low");
  });

  it("keeps it when the decorator uses the session, or isn't found", async () => {
    for (const deco of [
      `def authorize(f):\n    def wrapper(request, *a):\n        key = request.headers.get("X-Api-Key") or request.session.get("key")\n        return f(request, *a)\n    return wrapper\n`,
      `def authorize(f):\n    def wrapper(request, *a):\n        return f(request, *a)\n    return wrapper\n`,
    ]) {
      await writeFile(join(root, "decorators.py"), deco);
      await writeFile(join(root, "api.py"), `from decorators import authorize\n\n@csrf_exempt\n@authorize\ndef pings(request, code):\n    return ok(code)\n`);
      const f = finding("py-csrf-disabled", "api.py", 3, "@csrf_exempt");
      await applyCsrfContext([f], root);
      expect(f.severity).toBe("medium");
    }
    await writeFile(join(root, "api.py"), `from elsewhere import authorize\n\n@csrf_exempt\n@authorize\ndef pings(request, code):\n    return ok(code)\n`);
    const f = finding("py-csrf-disabled", "api.py", 3, "@csrf_exempt");
    await applyCsrfContext([f], root);
    expect(f.severity).toBe("medium");
  });

  it("keeps it when a decorator above or below requires a login", async () => {
    const body = '    return ok(request.headers.get("Authorization"))\n';
    for (const source of [`@csrf_exempt\n@login_required\ndef hook(request):\n${body}`, `@staff_member_required\n@csrf_exempt\ndef hook(request):\n${body}`]) {
      await writeFile(join(root, "d.py"), source);
      const f = finding("py-csrf-disabled", "d.py", source.split("\n").indexOf("@csrf_exempt") + 1, "@csrf_exempt");
      await applyCsrfContext([f], root);
      expect(f.severity).toBe("medium");
    }
  });

  it("keeps it when the session can identify the caller, or nothing proves otherwise", async () => {
    for (const body of [
      '    if "Authorization" in request.headers:\n        return ok()\n    return act(request.user)',
      "    return api_fetch_api_key(request, username, password)",
      '    # validate_api_key(request) would go here\n    return act(request.POST["id"])',
      "    return ok()",
    ])
      expect(await severity(body)).toBe("medium");
  });
});

describe("XSS where only a function's fixed strings are sent", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-msg-"));
    await writeFile(join(root, "check.ts"), "const validate = (id: string): string | null => {\n  if (!id) {\n    return 'id-required';\n  }\n  return null;\n};\nexport { validate };\n");
  });
  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });
  const severity = async (helper: string, use = "  const error = check(req.query.id);\n  res.send(error);") => {
    const source = `${helper}\napp.get('/', (req, res) => {\n${use}\n});\n`;
    await writeFile(join(root, "app.ts"), source);
    const line = source.split("\n").findIndex((l) => l.includes(".send(")) + 1;
    const f = { ...finding("js-xss", "app.ts", line, "res.send(error)"), severity: "high" as const };
    await applyFixedMessages([f], root);
    return f.severity;
  };
  const fixed = "function check(id) {\n  if (!id) return 'id-required';\n  return null;\n}";

  it("lowers fixed messages, local or imported", async () => {
    expect(await severity(fixed)).toBe("low");
    expect(await severity(fixed, "  const error = check(req.query.id);\n  if (error) {\n    res.status(403);\n    res.send(error);\n  }")).toBe("low");
    expect(await severity(fixed, "  const error = req ? check(req.query.id) : null;\n  res.status(400).send(error);")).toBe("low");
    expect(await severity("import { validate } from './check.js';", "  const error = validate(req.query.id);\n  res.send(error);")).toBe("low");
  });

  it("keeps it when the text can carry request data, or nothing proves otherwise", async () => {
    for (const helper of [
      "function check(id) {\n  if (!id) return 'id-required';\n  return id;\n}",
      "function check(id) {\n  return `no file ${id}`;\n}",
      "function check(id) {\n  return 'no file ' + id;\n}",
      "function check(id) {\n  return '<b>missing</b>';\n}",
      "function check(id) {\n  return id\n    ? 'a' : id;\n}",
      "const check = (id) => id;",
      "import { check } from 'some-package';",
    ])
      expect(await severity(helper)).toBe("high");
    for (const use of [
      "  let error = check(req.query.id);\n  error = req.query.id;\n  res.send(error);",
      "  const error = check(1) + req.query.id;\n  res.send(error);",
      "  const error = check(1) || req.query.id;\n  res.send(error);",
      "  const error = req.query.id;\n  if (error) {\n    const error = check(1);\n  }\n  res.send(error);",
      "  const error = check(1);\n  list.map((error) =>\n    res.send(error));",
    ])
      expect(await severity(fixed, use)).toBe("high");
  });
});

describe("redirects to a route the app builds", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-route-"));
  });
  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });
  const severity = async (source: string) => {
    await writeFile(join(root, "v.py"), source);
    const line = source.split("\n").findIndex((l) => l.includes("redirect(")) + 1;
    const f = finding("py-open-redirect", "v.py", line, source.split("\n")[line - 1]!);
    await applyGuards([f], root);
    return f.severity;
  };

  it("lowers a direct call, a variable and a helper", async () => {
    for (const source of [
      "def a(id):\n    return redirect(url_for('x.show', id=id))\n",
      "def a(id):\n    url = url_for('x.list', id=id)\n    if found(id):\n        url = url_for(\n            'x.show',\n            id=id,\n        )\n    return redirect(url, 302 if debug else 301)\n",
      "def login(next_url):\n    if not next_url:\n        next_url = request.url\n    return redirect(url_for_login(next_url))\n\ndef url_for_login(n=None):\n    if n == '/':\n        n = None\n    return url_for('auth.login', next=n)\n",
    ])
      expect(await severity(source)).toBe("low");
  });

  it("keeps it when the target can come from the request", async () => {
    for (const source of [
      "def a():\n    return redirect(url_for('x.show', **request.args))\n",
      "def a():\n    return redirect(url_for('x') + request.args['p'])\n",
      "def a():\n    return redirect(url_for('x') or request.args['p'])\n",
      "def a():\n    url = url_for('x')\n    if request.args:\n        url = request.args['next']\n    return redirect(url)\n",
      "def a():\n    url = request.args['next']\n    return redirect(url)\n",
      "def a(url):\n    if not url:\n        url = url_for('x')\n    return redirect(url)\n",
      "def a():\n    if x:\n        url = url_for('x')\n    return redirect(url)\n",
      "def a():\n    url = url_for('x')\n    for url in request.args:\n        pass\n    return redirect(url)\n",
      "def a():\n    return redirect(pick(request.args['n']))\n\ndef pick(n):\n    if n:\n        return n\n    return url_for('x')\n",
    ])
      expect(await severity(source)).toBe("medium");
  });
});

describe("shell commands built only from operator or process data", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-operator-"));
  });
  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });
  /** The severity of the `exec` call in `body` after the pass. Column 1-based, at the call's first argument. */
  const severity = async (body: string) => {
    const source = `const child_process = require('child_process');\n${body}\n`;
    await writeFile(join(root, "tool.js"), source);
    const lines = source.split("\n");
    const line = lines.findIndex((l) => l.includes("exec(")) + 1;
    const f = finding("js-shell-formatted-command", "tool.js", line, lines[line - 1]!);
    f.location.startColumn = lines[line - 1]!.indexOf("exec(") + 6;
    await applyOperatorCommands([f], root);
    return f.severity;
  };

  it("lowers commands whose changing parts are config, startup data or paths from them", async () => {
    expect(await severity("function f(obj) {\n  const npm = (typeof obj.args.npmpath == 'string') ? obj.args.npmpath : 'npm';\n  child_process.exec(npm + ' view pkg', {}, cb);\n}")).toBe("low");
    expect(await severity("function f() {\n  var p = require('path').join(__dirname, 'bin');\n  if (process.platform == 'win32') { p = p + '.exe'; }\n  child_process.exec('\"' + p + '\" --version', {}, cb);\n}")).toBe("low");
    expect(await severity("function f() {\n  child_process.exec(`rm ${process.env.HOME}/x`, {}, cb);\n}")).toBe("low");
  });

  it("keeps parameters, request data and anything it can't trace", async () => {
    for (const body of [
      "function f(name) {\n  child_process.exec('rm ' + name, {}, cb);\n}",
      "function f(req) {\n  child_process.exec('rm ' + req.query.file, {}, cb);\n}",
      "function f(name) {\n  name = 'x';\n  child_process.exec('rm ' + name, {}, cb);\n}",
      "function f() {\n  const n = readName();\n  child_process.exec('rm ' + n, {}, cb);\n}",
      "function f() {\n  child_process.exec('rm ' + lookup(), {}, cb);\n}",
      "function f() {\n  const v = process.env.A;\n  const w = v + other;\n  child_process.exec('rm ' + w, {}, cb);\n}",
      "function f() {\n  let n = process.env.A;\n  n += req.query.x;\n  child_process.exec('rm ' + n, {}, cb);\n}",
      "function f(opts) {\n  child_process.exec('rm ' + opts.file, {}, cb);\n}",
      "function f(cb) {\n  const p = process.env.A;\n  list.forEach((p) => child_process.exec('rm ' + p, {}, cb));\n}",
    ])
      expect(await severity(body)).toBe("medium");
  });
});

describe("CSRF-exempt views where a forged request gains nothing", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-csrf-"));
    await writeFile(join(root, "decorators.py"), `def authorize(f):\n    def wrapper(request, *a):\n        key = request.headers["X-Api-Key"]\n        return f(request, *a)\n    return wrapper\n`);
  });
  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const severity = async (source: string) => {
    await writeFile(join(root, "v.py"), source);
    const f = finding("py-csrf-disabled", "v.py", source.split("\n").indexOf("@csrf_exempt") + 1, "@csrf_exempt");
    await applyCsrfContext([f], root);
    return f.severity;
  };
  const view = (body: string, signature = "request, code: UUID", extra = "") => `@csrf_exempt\ndef v(${signature}):\n${body}\n${extra}`;
  const dispatcher = (deco: string) =>
    `from decorators import authorize\n\n@csrf_exempt\ndef v(request, code):\n    if request.method == "POST":\n        return create(request, code)\n\n    return show(request, code)\n\n\n${deco}\ndef create(request, code):\n    return ok()\n\n\n@authorize\ndef show(request, code):\n    return ok()\n`;

  it("lowers a secret-URL callback, a query-only view and a dispatcher to guarded functions", async () => {
    for (const source of [
      view('    n = Note.objects.get(code=code)\n    n.error = request.POST["error"]\n    return HttpResponse()'),
      view('    form = SearchForm(request.GET)\n    return render(request, "r.html", {})', "request"),
      view("    p = Project.objects.get(ping_key=ping_key)\n    return ping(request, p)", "request, ping_key: str", "\ndef ping(request, p):\n    return ok(request.body, request.META)\n"),
      dispatcher("@authorize"),
    ])
      expect(await severity(source), source).toBe("low");
  });

  it("keeps it when a forged request could matter, or it can't tell", async () => {
    for (const source of [
      // A site-wide login could protect this one, and the id is guessable.
      view('    Note.objects.get(id=request.POST["id"]).delete()', "request"),
      view('    Note.objects.get(id=pk).delete()\n    return ok(request.POST)', "request, pk: int"),
      view("    Note.objects.filter(owner=request.user, code=code).delete()"),
      view('    user = authenticate(code, request.POST["u"])\n    login(request, user)'),
      view("    return unknown_helper(request, code)"),
      view("    return self.handle(request, code)"),
      view("    r = request\n    return ok(code)"),
      view('    return ok(code, request.META["HTTP_COOKIE"])'),
      view("    return remove(request, code)", "request, code: UUID", "\ndef remove(request, code):\n    request.user.delete()\n"),
      "@csrf_exempt\n@login_required\ndef v(request, code: UUID):\n    return ok(code)\n",
      "@csrf_exempt\n@some_decorator\ndef v(request, code: UUID):\n    return ok(code)\n",
      dispatcher("@unknown_guard"),
    ])
      expect(await severity(source), source).toBe("medium");
  });
});

describe("a weak hash that only names a rate-limit counter", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-counter-"));
  });
  afterAll(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const severity = async (body: string[]) => {
    await writeFile(join(root, "m.py"), ["def authorize_login(email, password):", ...body.map((l) => `    ${l}`), ""].join("\n"));
    const line = body.findIndex((l) => l.includes("hexdigest")) + 2;
    const f = finding("py-weak-hash", "m.py", line, "h = hashlib.sha1(...)");
    await applyPurpose([f], root);
    return f.severity;
  };
  const salted = "salted = (email + settings.SECRET_KEY).encode()";
  const digest = "h = hashlib.sha1(salted).hexdigest()";

  it("lowers it", async () => {
    expect(await severity([salted, digest, "", 'return TokenBucket.authorize(f"pw-{h}", 20, 3600)'])).toBe("low");
  });

  it("keeps it when the digest goes anywhere else, or is of a password", async () => {
    for (const body of [
      [salted, digest, 'save(h)', 'return TokenBucket.authorize(f"pw-{h}", 20, 3600)'],
      [salted, digest, "return h"],
      [salted, digest],
      [salted, digest, 'return sign_token(f"pw-{h}")'],
      ["salted = (password + settings.SECRET_KEY).encode()", digest, 'return TokenBucket.authorize(f"pw-{h}", 20, 3600)'],
    ])
      expect(await severity(body), body.join(" | ")).toBe("medium");
  });
});
