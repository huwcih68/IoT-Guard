import { test, expect } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import { empty } from '../../src/types'
import { demo } from '../../src/services/demo'
test('desktop IPC error, retry, import request, navigation and optional real registry rendering', async ({
  page,
}) => {
  const registry = await readFile('ml/models/model_registry.json', 'utf8')
    .then((s) => JSON.parse(s))
    .catch(() => null)
  const fixture = demo()
  fixture.sessions[0].source = 'Imported'
  fixture.models = registry?.models ?? []
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  await page.addInitScript(
    ({ empty, fixture }) => {
      let attempts = 0
      Object.assign(window, {
        isTauri: true,
        __TAURI_INTERNALS__: {
          invoke: async (cmd: string, { request }: { request: { op: string } }) => {
            if (cmd !== 'workspace') throw Error('Unexpected IPC method')
            if (attempts++ === 0) throw 'Simulated workspace error'
            if (request.op === 'snapshot') return { ...empty, models: fixture.models }
            if (request.op === 'import') return fixture
            throw Error('Unexpected desktop operation')
          },
        },
      })
    },
    { empty, fixture },
  )
  await page.goto('/')
  await expect(page.getByText('Simulated workspace error', { exact: false })).toBeVisible()
  await page.getByText('Retry', { exact: true }).click()
  await page.getByRole('button', { name: 'Import capture' }).click()
  await expect(page.getByText('Observed devices')).toBeVisible()
  await expect(page.getByText('Imported', { exact: true })).toBeVisible()
  await page.locator('nav a[href="#/ai"]').click()
  if (fixture.models.length) {
    await expect(page.locator('tbody tr')).toHaveCount(fixture.models.length)
    await page.locator('tbody tr').first().click()
    await expect(page.getByText('Confusion matrix')).toBeVisible()
  } else await expect(page.getByText('Untrained', { exact: true })).toBeVisible()
  expect(errors).toEqual([])
})
