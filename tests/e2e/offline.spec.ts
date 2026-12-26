import { test, expect } from '@playwright/test'
import { empty, type Snapshot, type Request } from '../../src/types'

test('offline activation and scoring controls obey the backend compatibility flag', async ({ page }) => {
  const db: Snapshot = {
    ...empty,
    datasets: [{ name: 'Example dataset', raw: true, processed: false }],
    models: ['random_forest', 'autoencoder', 'xgboost'].map((id) => ({
      id,
      version: 'fixture',
      dataset: 'UI test',
      features: [],
      importance: {},
      status: 'Offline Only',
      trained_at: '',
      threshold: 0.4,
      training_seconds: 0,
      size_bytes: 0,
      metrics: {},
      sha256: '',
    })),
    offline: { active: null, previous: null, predictions: [], compatible: true },
    rules: [
      {
        id: 'IOT-017',
        name: 'DNS failures',
        description: 'Ratio',
        threshold: 0.5,
        severity: 'High',
        cooldown: 60,
        required: ['dns'],
        action: 'Verify replies',
      },
    ],
  }
  await page.addInitScript((initial) => {
    const offline = initial.offline!
    Object.assign(window, {
      isTauri: true,
      __TAURI_INTERNALS__: {
        invoke: async (_cmd: string, { request: r }: { request: Request }) => {
          if (r.op === 'import_indicators') {
            initial.indicators = [
              { value: 'alert.test', source: 'Test fixture', confidence: 0.75, expires: null },
            ]
          }
          if (r.op === 'activate') {
            offline.previous = offline.active
            offline.active = r.model ?? null
          }
          if (r.op === 'rollback') {
            const before = offline.active
            offline.active = offline.previous
            offline.previous = before
          }
          if (r.op === 'score' && offline.active)
            offline.predictions = [
              {
                model: offline.active,
                origin: '192.0.2.44',
                ts: 1767225600000,
                score: 0.2,
                threshold: 0.4,
                flagged: false,
                connections: 3,
              },
            ]
          return structuredClone(initial)
        },
      },
    })
  }, db)
  await page.goto('/#/ai')
  await expect(page.getByText('Example dataset')).toBeVisible()
  const score = page.getByRole('button', { name: 'Score session' })
  await expect(score).toBeDisabled()
  await expect(page.getByLabel('Offline model').locator('option')).toHaveCount(2)
  await page.getByText('Activate offline').click()
  await expect(score).toBeEnabled()
  await page.getByLabel('Offline model').selectOption('autoencoder')
  await page.getByText('Activate offline').click()
  await page.getByText('Rollback', { exact: true }).click()
  await score.click()
  await expect(page.getByText('192.0.2.44')).toBeVisible()
  await page.locator('nav a[href="#/rules"]').click()
  await page.getByText('DNS failures').click()
  for (const value of ['0', '2']) {
    await page.getByRole('spinbutton').fill(value)
    await expect(page.getByRole('button', { name: 'Save rule' })).toBeDisabled()
  }
  await page.getByRole('spinbutton').fill('0.5')
  await expect(page.getByRole('button', { name: 'Save rule' })).toBeEnabled()
  await page.keyboard.press('Escape')
  await page.locator('nav a[href="#/intelligence"]').click()
  await page.getByRole('button', { name: 'Import IOC CSV' }).click()
  await expect(page.getByText('alert.test')).toBeVisible()
})
test('Vietnamese language persists and the desktop preview can export a Unicode PDF', async ({ page }) => {
  await page.goto('/#/settings')
  await page.getByLabel('Tiếng Việt').check()
  await expect(page.locator('html')).toHaveAttribute('lang', 'vi')
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('lang', 'vi')
  await page.getByTitle('Mở demo', { exact: true }).click()
  await page.locator('nav a[href="#/reports"]').click()
  await expect(page.getByText('Tổng quan mạng', { exact: false }).first()).toBeAttached()
  const downloading = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Xuất PDF' }).click()
  const file = await downloading
  expect(await file.failure()).toBeNull()
  expect(file.suggestedFilename()).toMatch(/^IoTGuard-DEMO-.+\.pdf$/)
})
