import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { centralFetcher, interpolate, parsePom, resolveVersionless, syntheticPom, type Coord } from "../src/engines/maven-resolve.js";

const pom = (body: string) => `<?xml version="1.0"?>\n<project>\n${body}\n</project>\n`;

/** A fake Maven Central: Spring-Boot-like parent → dependencies BOM (properties) → imported jackson BOM. */
const central: Record<string, string> = {
  "org.example:starter-parent:3.2.0": pom(`
  <parent><groupId>org.example</groupId><artifactId>boot-dependencies</artifactId><version>3.2.0</version></parent>
  <artifactId>starter-parent</artifactId>
  <properties><java.version>17</java.version></properties>`),
  "org.example:boot-dependencies:3.2.0": pom(`
  <groupId>org.example</groupId><artifactId>boot-dependencies</artifactId><version>3.2.0</version>
  <properties><snakeyaml.version>2.2</snakeyaml.version><jackson-bom.version>2.15.3</jackson-bom.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>\${snakeyaml.version}</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>boot-web</artifactId><version>\${project.version}</version></dependency>
    <dependency><groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId><version>\${jackson-bom.version}</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>`),
  "com.fasterxml.jackson:jackson-bom:2.15.3": pom(`
  <groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId><version>2.15.3</version>
  <dependencyManagement><dependencies>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.3</version></dependency>
  </dependencies></dependencyManagement>`),
};
const asked: string[] = [];
const fakeFetch = async (c: Coord) => (asked.push(`${c.g}:${c.a}:${c.v}`), central[`${c.g}:${c.a}:${c.v}`]);

describe("Maven versions set by parent POMs and BOMs", () => {
  let root: string;
  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), "hagstone-maven-"));
    await writeFile(
      join(root, "pom.xml"),
      pom(`
  <!-- <parent><artifactId>commented-out</artifactId></parent> -->
  <parent><groupId>org.example</groupId><artifactId>starter-parent</artifactId><version>3.2.0</version></parent>
  <groupId>com.shop</groupId><artifactId>shop-parent</artifactId><version>1.0.0</version>
  <properties><snakeyaml.version>2.0</snakeyaml.version></properties>
  <repositories><repository><url>https://evil.example/repo</url></repository></repositories>
  <modules><module>web</module></modules>`),
    );
    await mkdir(join(root, "web"));
    await writeFile(
      join(root, "web", "pom.xml"),
      pom(`
  <parent><groupId>com.shop</groupId><artifactId>shop-parent</artifactId><version>1.0.0</version></parent>
  <artifactId>shop-web</artifactId>
  <dependencies>
    <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId></dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>
    <dependency><groupId>org.example</groupId><artifactId>boot-web</artifactId></dependency>
    <dependency><groupId>com.unknown</groupId><artifactId>mystery</artifactId></dependency>
  </dependencies>`),
    );
  });
  afterAll(() => rm(root, { recursive: true, force: true }));

  it("parses a pom's parent, properties and managed versions, ignoring comments", () => {
    const p = parsePom(central["org.example:boot-dependencies:3.2.0"]!);
    expect(p.g).toBe("org.example");
    expect(p.props.get("snakeyaml.version")).toBe("2.2");
    expect(p.managed.map((d) => d.a)).toEqual(["snakeyaml", "boot-web", "jackson-bom"]);
    expect(parsePom(pom(`<!-- <parent><groupId>x</groupId><artifactId>y</artifactId><version>1</version></parent> -->`)).parent).toBeUndefined();
  });

  it("interpolates properties, and gives up on unknown ones", () => {
    const props = new Map([["a", "${b}"], ["b", "1.2"]]);
    expect(interpolate("${a}", props)).toBe("1.2");
    expect(interpolate("${nope}", props)).toBeUndefined();
  });

  it("resolves through a local parent, a remote parent chain and an imported BOM; a project property overrides the BOM's", async () => {
    const [r] = await resolveVersionless(
      root,
      new Map([["web/pom.xml", ["org.yaml:snakeyaml", "com.fasterxml.jackson.core:jackson-databind", "org.example:boot-web", "com.unknown:mystery"]]]),
      fakeFetch,
    );
    expect(r!.packages).toEqual([
      // shop-parent sets snakeyaml.version=2.0, overriding the BOM's 2.2 (as Maven does).
      { name: "org.yaml:snakeyaml", version: "2.0" },
      { name: "com.fasterxml.jackson.core:jackson-databind", version: "2.15.3" },
      // An inherited \${project.version} takes the child project's version, as in Maven.
      { name: "org.example:boot-web", version: "1.0.0" },
    ]);
    expect(r!.unresolved).toEqual(["com.unknown:mystery"]);
    expect(r!.from[0]).toBe("shop-parent 1.0.0");
    // Local modules are read from disk; only public coordinates are asked for, never the pom's own <repositories>.
    expect(asked).not.toContain("com.shop:shop-parent:1.0.0");
    expect(asked).toContain("org.example:starter-parent:3.2.0");
  });

  it("writes a pom osv-scanner can read, without markup from package names", () => {
    const x = syntheticPom([{ name: "org.yaml:snakeyaml", version: "2.0" }]);
    expect(x).toContain("<artifactId>snakeyaml</artifactId><version>2.0</version>");
  });

  it("offline, reads only the cache; refuses odd coordinates", async () => {
    const dir = await mkdtemp(join(tmpdir(), "hagstone-poms-"));
    let calls = 0;
    const net = (async () => {
      calls++;
      return new Response("<project></project>");
    }) as unknown as typeof fetch;
    const off = centralFetcher(dir, { offline: true, fetch: net });
    expect(await off({ g: "org.example", a: "x", v: "1" })).toBeUndefined();
    const on = centralFetcher(dir, { fetch: net });
    expect(await on({ g: "org.example", a: "x", v: "../../etc" })).toBeUndefined();
    expect(await on({ g: "org.example", a: "x", v: "1" })).toContain("<project>");
    expect(await off({ g: "org.example", a: "x", v: "1" })).toContain("<project>");
    expect(calls).toBe(1);
    await rm(dir, { recursive: true, force: true });
  });

  it("imports a BOM named entirely by properties (Quarkus)", async () => {
    const dir = await mkdtemp(join(tmpdir(), "hagstone-quarkus-"));
    await writeFile(
      join(dir, "pom.xml"),
      pom(`
  <groupId>io.app</groupId><artifactId>app</artifactId><version>1</version>
  <properties>
    <quarkus.platform.group-id>com.fasterxml.jackson</quarkus.platform.group-id>
    <quarkus.platform.artifact-id>jackson-bom</quarkus.platform.artifact-id>
    <quarkus.platform.version>2.15.3</quarkus.platform.version>
  </properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>\${quarkus.platform.group-id}</groupId><artifactId>\${quarkus.platform.artifact-id}</artifactId><version>\${quarkus.platform.version}</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency></dependencies>`),
    );
    const [r] = await resolveVersionless(dir, new Map([["pom.xml", ["com.fasterxml.jackson.core:jackson-databind"]]]), fakeFetch);
    expect(r!.packages).toEqual([{ name: "com.fasterxml.jackson.core:jackson-databind", version: "2.15.3" }]);
    expect(r!.from).toContain("jackson-bom 2.15.3");
    await rm(dir, { recursive: true, force: true });
  });
});
