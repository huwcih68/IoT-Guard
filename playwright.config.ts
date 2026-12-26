import { defineConfig } from '@playwright/test'
export default defineConfig({
  testDir: 'tests/e2e',
  outputDir: '.tools/test-results',
  workers: 1,
  timeout: 90000,
  expect: { timeout: 15000 },
  use: {
    baseURL: 'http://127.0.0.1:1431',
    channel: process.env.PW_CHANNEL ?? 'chrome',
    viewport: { width: 1440, height: 900 },
    reducedMotion: 'reduce',
  },
  webServer: {
    command: 'pnpm dev --port 1431',
    url: 'http://127.0.0.1:1431',
    reuseExistingServer: true,
    timeout: 120000,
  },
})
