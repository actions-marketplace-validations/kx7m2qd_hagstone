import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { packageGate, requiredPackages } from "../src/engines/package-gate.js";

const root = mkdtempSync(join(tmpdir(), "hagstone-gate-"));
const write = (rel: string, text: string) => {
  mkdirSync(join(root, rel, ".."), { recursive: true });
  writeFileSync(join(root, rel), text);
};
afterAll(() => rmSync(root, { recursive: true, force: true }));

// A monorepo like Directus: the API package uses knex, not MongoDB. A second app uses mongoose.
write("package.json", JSON.stringify({ name: "mono", devDependencies: { typescript: "5" } }));
write("api/package.json", JSON.stringify({ dependencies: { knex: "3" } }));
write("api/src/controllers/items.ts", "");
write("shop/package.json", JSON.stringify({ dependencies: { mongoose: "8" } }));
write("shop/src/orders.js", "");
write("shop/src/broken/package.json", "{ not json");
write("shop/src/broken/x.js", "");

const MONGO = ["mongodb", "mongoose"];

describe("packageGate", () => {
  const keep = packageGate(root);
  it("drops a match when no package.json above the file depends on the package", () => {
    expect(keep(join(root, "api/src/controllers/items.ts"), MONGO)).toBe(false);
  });
  it("keeps a match when the nearest package depends on it", () => {
    expect(keep(join(root, "shop/src/orders.js"), MONGO)).toBe(true);
    expect(keep(join(root, "shop/src/broken/x.js"), MONGO)).toBe(true);
  });
  it("keeps a match when a package further up depends on it", () => {
    const up = mkdtempSync(join(tmpdir(), "hagstone-gate-up-"));
    writeFileSync(join(up, "package.json"), JSON.stringify({ dependencies: { mongodb: "6" } }));
    mkdirSync(join(up, "app/dao"), { recursive: true });
    writeFileSync(join(up, "app/dao/user-dao.js"), "");
    expect(packageGate(up)(join(up, "app/dao/user-dao.js"), MONGO)).toBe(true);
    rmSync(up, { recursive: true, force: true });
  });
  it("keeps a match when there is no package.json at all", () => {
    const bare = mkdtempSync(join(tmpdir(), "hagstone-gate-bare-"));
    expect(packageGate(bare)(join(bare, "src/a.js"), MONGO)).toBe(true);
    rmSync(bare, { recursive: true, force: true });
  });
});

describe("requiredPackages", () => {
  it("reads the rule's list and ignores anything else", () => {
    expect(requiredPackages({ "requires-package": ["mongodb", 3, "marsdb"] })).toEqual(["mongodb", "marsdb"]);
    expect(requiredPackages({ "requires-package": [] })).toBeUndefined();
    expect(requiredPackages({ confidence: "high" })).toBeUndefined();
    expect(requiredPackages(undefined)).toBeUndefined();
  });
});
