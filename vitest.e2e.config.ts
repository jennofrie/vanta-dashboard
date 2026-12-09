import { defineConfig } from 'vitest/config'

// End-to-end: launches the built Electron app (run `npm run e2e`, which builds first).
export default defineConfig({
  test: {
    name: 'e2e',
    environment: 'node',
    include: ['e2e/**/*.e2e.ts'],
    testTimeout: 90_000,
    hookTimeout: 90_000,
    fileParallelism: false
  }
})
