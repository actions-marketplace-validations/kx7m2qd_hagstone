import { describe, expect, it } from "vitest";
import { retryWhileUnpacking } from "../src/engines/opengrep.js";

const conflict = { stdout: "", stderr: "Error, failed to open 'C:\\Users\\r\\opengrep\\x.pyd' for writing." };
const report = { stdout: '{"results":[],"errors":[]}', stderr: "" };

async function run(replies: Array<typeof report>) {
  const waits: number[] = [];
  let calls = 0;
  const res = await retryWhileUnpacking(
    async () => replies[Math.min(calls++, replies.length - 1)]!,
    async (ms) => waits.push(ms),
  );
  return { res, calls, waits };
}

describe("Opengrep unpacking at the same time as another run", () => {
  it("waits and tries again until the report arrives", async () => {
    const { res, calls, waits } = await run([conflict, conflict, report]);
    expect(res).toBe(report);
    expect(calls).toBe(3);
    expect(waits).toEqual([2000, 5000]);
  });

  it("gives up after a few tries, so the failure is still reported", async () => {
    const { res, calls } = await run([conflict]);
    expect(res).toBe(conflict);
    expect(calls).toBe(4);
  });

  it("doesn't retry other failures", async () => {
    const { calls } = await run([{ stdout: "", stderr: "invalid rule" }]);
    expect(calls).toBe(1);
  });
});
