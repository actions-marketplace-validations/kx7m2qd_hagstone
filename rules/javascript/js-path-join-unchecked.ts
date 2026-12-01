import path from 'path';
import fs from 'fs';

export function resolveTemplate(basepath: string, to: string) {
  // ruleid: js-path-join-unchecked
  return path.resolve(basepath, to);
}

export function resolveChecked(basepath: string, to: string) {
  // ok: js-path-join-unchecked
  const resolved = path.resolve(basepath, to);
  if (resolved !== basepath && resolved.indexOf(basepath + path.sep) !== 0) {
    throw new Error('outside root');
  }
  return resolved;
}

export const safeStatic = (staticPath: string, requestUrl: string) => {
  const root = path.resolve(staticPath);
  // ok: js-path-join-unchecked
  const resolvedPath = path.resolve(root, requestUrl);
  const rel = path.relative(root, resolvedPath);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return;
  }
  return resolvedPath;
};

export function startsWithCheck(root: string, name: string) {
  // ok: js-path-join-unchecked
  const p = path.join(root, name);
  if (!p.startsWith(root + path.sep)) throw new Error('bad');
  return fs.readFileSync(p);
}

export function basenameSafe(root: string, name: string) {
  // ok: js-path-join-unchecked
  return fs.readFileSync(path.join(root, path.basename(name)));
}

export function writeKey(tempDir: string, key: string, data: Buffer) {
  // ruleid: js-path-join-unchecked
  const filePath = path.join(tempDir, key);
  fs.writeFileSync(filePath, data);
}

export function constantSeg(root: string) {
  // ok: js-path-join-unchecked
  return path.join(root, 'index.html');
}

const INDEX = 'index.html';

export const hasIndex = (staticPath: string) =>
  // ok: js-path-join-unchecked
  fs.existsSync(path.join(staticPath, INDEX));

export const loadPartial = (dir: string, name: string) =>
  // ruleid: js-path-join-unchecked
  fs.readFileSync(path.join(dir, name), 'utf8');

export const read = function (root: string, rel: string) {
  // ruleid: js-path-join-unchecked
  return fs.readFileSync(path.join(root, rel));
};

export const download = (req: any, res: any) => {
  // ok: js-path-join-unchecked
  const file = path.join('/srv/uploads', req.query.name);
  res.sendFile(file);
};

const ORDER_ID = /^BB[0-9A-Z]{14}$/;
export function readOrder(dir: string, id: string) {
  if (!ORDER_ID.test(id)) return undefined;
  // ok: js-path-join-unchecked
  return fs.readFileSync(path.join(dir, `${id}.json`), 'utf8');
}

export function readSlug(dir: string, slug: string) {
  if (!/^[a-z0-9-]+$/.test(slug)) {
    throw new Error('bad slug');
  }
  // ok: js-path-join-unchecked
  return fs.readFileSync(path.join(dir, slug));
}

export function readAfterUnrelatedCheck(dir: string, name: string) {
  if (name.length > 100) return undefined;
  // ruleid: js-path-join-unchecked
  return fs.readFileSync(path.join(dir, name));
}

export function listDir(dir: string) {
  // ok: js-path-join-unchecked
  return fs.readdirSync(dir).map((entry) => path.join(dir, entry));
}

export function copyAll(files: string[], outDir: string) {
  files.forEach(function (f) {
    // ok: js-path-join-unchecked
    fs.copyFileSync(f, path.join(outDir, f));
  });
}

export function nested(root: string, rel: string) {
  return [1].map(() =>
    // ruleid: js-path-join-unchecked
    fs.readFileSync(path.join(root, rel)),
  );
}

export function exportTree(root: string, title: string) {
  // ok: js-path-join-unchecked
  return path.join(root, `${serializeFilename(title)}.md`);
}

export function exportRaw(root: string, title: string) {
  // ruleid: js-path-join-unchecked
  return path.join(root, `${title}.md`);
}

export const i18nOptions = (localesDir: string) => ({
  backend: {
    // ok: js-path-join-unchecked
    loadPath: (language: string) => path.join(localesDir, language, 'translation.json'),
  },
});

export function exportEscaped(root: string, title: string) {
  // ruleid: js-path-join-unchecked
  return path.join(root, escapeHtml(title));
}

declare function serializeFilename(s: string): string;
declare function escapeHtml(s: string): string;

function schemaDirFor(nodesRoot: string, schemaPath: string, sourceDir: string): string {
  // ok: js-path-join-unchecked
  const schemaDir = path.join(nodesRoot, schemaPath);
  return isContainedWithin(nodesRoot, schemaDir) ? schemaDir : sourceDir;
}

function attachmentPath(param1: string, filename: string) {
  // ok: js-path-join-unchecked
  return joinUnder(path.join("nc", param1, "uploads"), ...filename.split("/"));
}

function checkedTooLate(root: string, name: string) {
  // ruleid: js-path-join-unchecked
  const p = path.join(root, name);
  fs.readFileSync(p);
  return isContainedWithin(root, p);
}

function guarded(root: string, name: string) {
  // ok: js-path-join-unchecked
  const p = path.join(root, name);
  if (!isPathInside(p, root)) throw new Error("outside");
  return fs.readFileSync(p);
}
