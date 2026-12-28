// The public quis repository's test config (written by the export tool): the TypeScript AAM
// packages, and the Claude Code plugin's mod under a stand-in for Claude Code's mod runtime. Each
// package's `test` script runs `vitest run --root ../.. <its dir>` against it.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: [
      'packages/**/*.test.ts?(x)',
      'apps/aam-browser/**/*.test.ts?(x)',
      'apps/aam/integrations/claude-code/test-node/**/*.test.mts',
    ],
    exclude: ['**/node_modules/**', '**/dist/**', '**/target/**'],
    // Random tests take seconds on a busy machine or a small CI runner: the limit is for what hangs.
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
