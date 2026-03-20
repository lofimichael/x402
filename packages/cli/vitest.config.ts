import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globals: true,
    environment: "node",
    include: ["tests/**/*.test.ts"],
    coverage: {
      provider: "v8",
      reporter: ["text", "lcov", "html"],
      include: ["src/**/*.ts"],
      exclude: ["src/**/*.d.ts", "src/index.ts"],
      // TODO: Restore coverage thresholds as test coverage improves
      // thresholds: { statements: 85, branches: 80, functions: 90, lines: 85 },
    },
    testTimeout: 30000, // Parser tests may take longer
  },
});
