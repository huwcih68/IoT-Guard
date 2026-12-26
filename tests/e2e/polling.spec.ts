import { expect, test } from '@playwright/test'
import { empty, type Request } from '../../src/types'
test('idle desktop skips reads, lazy loads analytics, then refreshes the same session after demo', async ({
  page,
}) => {
  const paths: string[] = []
  page.on('request', (request) => paths.push(new URL(request.url()).pathname))
  await page.clock.install()
  await page.addInitScript((base) => {
    const calls: (string | undefined)[] = []
    Object.assign(window, {
      isTauri: true,
      readIds: calls,
      __TAURI_INTERNALS__: {
        invoke: async (_cmd: string, { request }: { request: Request }) => {
          if (request.op !== 'snapshot') throw Error('Unexpected command')
          calls.push(request.id)
          return {
            ...base,
            active: 'saved-session',
            sensor: {
              ...base.sensor,
              remote_configured: false,
              training: calls.length === 2 ? 'Running' : 'Idle',
            },
          }
        },
      },
    })
  }, empty)
  const readIds = () => page.evaluate(() => Reflect.get(window, 'readIds') as (string | undefined)[])
  await page.goto('/')
  await expect(page.getByText('Start a network analysis')).toBeVisible()
  await page.clock.fastForward(30_000)
  expect(await readIds()).toHaveLength(1)
  expect(paths.some((p) => p.includes('/features/dashboard/Dashboard.tsx'))).toBe(false)
  expect(paths.some((p) => p.includes('/components/charts/Chart.tsx'))).toBe(false)
  await page.getByText('Explore demo data').click()
  await expect(page.locator('.chart svg').first()).toBeVisible()
  await page.clock.fastForward(30_000)
  expect(await readIds()).toHaveLength(1)
  await page.getByTitle('Exit demo', { exact: true }).click()
  await expect(page.getByText('Start a network analysis')).toBeVisible()
  await expect.poll(readIds).toHaveLength(2)
  expect((await readIds())[1]).toBe('saved-session')
  await page.clock.fastForward(3000)
  await expect.poll(readIds).toHaveLength(3)
  await page.clock.fastForward(30_000)
  expect(await readIds()).toHaveLength(3)
})
