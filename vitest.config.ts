import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Windows CI runners can take several seconds on plain file and git work: 5s (the default) failed
    // there on tests that pass everywhere else.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
