import { test, expect, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'
const demo = async (page: Page) => {
  await page.goto('/')
  await page.getByText('Explore demo data').click()
  await expect(page.getByText('DEMO', { exact: true })).toBeVisible()
  await expect(page.locator('.chart svg').first()).toBeVisible()
}
test('empty workspace, isolated demo, navigation and chart rendering', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  await page.goto('/')
  await expect(page.getByText('Start a network analysis')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Import capture' })).toBeDisabled()
  await page.screenshot({ path: 'docs/images/empty.png' })
  await page.getByText('Explore demo data').click()
  await expect(page.locator('.chart svg').first()).toBeVisible()
  await page.waitForTimeout(500)
  await page.screenshot({ path: 'docs/images/dashboard.png' })
  await page.getByLabel('Toggle theme').click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await page.waitForTimeout(350)
  await page.screenshot({ path: 'docs/images/light.png' })
  await page.getByLabel('Toggle sidebar').click()
  await expect(page.locator('.shell')).toHaveClass(/collapsed/)
  await page.getByLabel('Toggle sidebar').click()
  for (const path of [
    'map',
    'traffic',
    'flows',
    'dns',
    'behavior',
    'intelligence',
    'rules',
    'ai',
    'sensors',
    'settings',
    'about',
    'captures',
    'reports',
  ]) {
    await page.locator('nav a[href="#/' + path + '"]').click()
    await expect(page.locator('main h1')).toBeVisible()
    await expect(page).toHaveURL(new RegExp('#/' + path + '$'))
    if (path === 'ai') await expect(page.getByText('Untrained', { exact: true })).toBeVisible()
    if (path === 'sensors') await expect(page.getByText('Sensor Unavailable')).toBeVisible()
    if (path === 'traffic') await expect(page.locator('tbody tr').first()).toBeVisible()
  }
  await page.getByTitle('Exit demo', { exact: true }).click()
  await expect(page.getByText('Start a network analysis')).toBeVisible()
  expect(errors).toEqual([])
})
test('device inventory search, sort, pagination, selection and validated edits', async ({ page }) => {
  await demo(page)
  await page.locator('nav a[href="#/devices"]').click()
  await expect(page.locator('tbody tr')).toHaveCount(20)
  await page.getByLabel('Next page').click()
  await expect(page.locator('tbody tr')).toHaveCount(4)
  await page.getByLabel('Previous page').click()
  await page.getByRole('button', { name: 'Device', exact: true }).click()
  await expect(page.locator('th[aria-sort=ascending]')).toHaveCount(1)
  await page.getByLabel('Select page').check()
  await expect(page.getByText('20 selected')).toBeVisible()
  await page.getByLabel('Select page').uncheck()
  await page.getByPlaceholder('Search rows…').fill('garage')
  await expect(page.locator('tbody tr')).toHaveCount(1)
  await page.locator('tbody tr').first().click()
  await page.getByLabel('Device name').fill('  ')
  await page.getByText('Save device').click()
  await expect(page.getByRole('alert')).toBeVisible()
  await page.getByLabel('Device name').fill('Garage monitor')
  await page.getByText('Save device').click()
  await expect(page.getByText('Device saved')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.locator('tbody').getByText('Garage monitor')).toBeVisible()
})
test('evidence, incident resolution, flow, search and report files', async ({ page }) => {
  await demo(page)
  await page.getByText('Abnormal upload', { exact: true }).first().click()
  await expect(page.getByRole('heading', { name: 'Evidence' })).toBeVisible()
  await page.screenshot({ path: 'docs/images/evidence.png' })
  await page.getByLabel('Investigation note').fill('Confirmed device sync')
  await page.getByRole('dialog').getByRole('combobox').selectOption('Investigating')
  await page.getByText('Save changes').click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.locator('tbody tr').filter({ hasText: 'Abnormal upload' })).toContainText('Investigating')
  await page.getByText('Abnormal upload', { exact: true }).click()
  await expect(page.getByLabel('Investigation note')).toHaveValue('Confirmed device sync')
  await page.getByRole('dialog').getByRole('combobox').selectOption('Resolved')
  await page.getByText('Save changes').click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.locator('tbody').getByText('Resolved', { exact: true })).toBeVisible()
  await page.getByText('Abnormal upload', { exact: true }).click()
  await page.getByText('Related flow').click()
  await expect(page.getByText('Observation details')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await page.keyboard.press('Control+k')
  await page.getByRole('dialog').getByRole('searchbox').fill('Reports')
  await page.keyboard.press('Enter')
  for (const format of ['JSON', 'CSV', 'PDF']) {
    await page.getByRole('button', { name: format, exact: true }).click()
    const downloaded = page.waitForEvent('download', { timeout: 15000 })
    await page.getByRole('button', { name: 'Export ' + format }).click()
    const bytes = await readFile(await (await downloaded).path())
    if (format === 'PDF') expect(bytes.toString('ascii', 0, 4)).toBe('%PDF')
    else expect(bytes.toString()).toContain('Confirmed device sync')
  }
})
test('responsive layouts and device scale factors', async ({ browser }) => {
  for (const [width, height] of [
    [1280, 720],
    [1366, 768],
    [1440, 900],
    [1920, 1080],
    [2560, 1440],
  ]) {
    for (const deviceScaleFactor of [1, 1.25, 1.5]) {
      const page = await browser.newPage({
        viewport: {
          width: Math.round(width / deviceScaleFactor),
          height: Math.round(height / deviceScaleFactor),
        },
        deviceScaleFactor,
        baseURL: 'http://127.0.0.1:1431',
        reducedMotion: 'reduce',
      })
      await demo(page)
      expect(
        await page.locator('main').evaluate((el) => el.scrollWidth - el.clientWidth),
      ).toBeLessThanOrEqual(1)
      expect(
        await page.locator('.topbar').evaluate((el) => el.scrollWidth - el.clientWidth),
      ).toBeLessThanOrEqual(1)
      expect(
        await page
          .locator('.chart')
          .first()
          .evaluate((el) => el.clientWidth),
      ).toBeGreaterThan(200)
      await page.close()
    }
  }
})
test('history replay, delete confirmation and isolation on reload', async ({ page }) => {
  await demo(page)
  await page.locator('nav a[href="#/captures"]').click()
  await page.getByText('Connected home lab').click()
  await page.getByLabel('Toggle replay').click()
  await expect(page.getByLabel('Replay position')).not.toHaveValue('0')
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.getByText('Confirm deletion').click()
  await expect(page.locator('tbody tr')).toHaveCount(0)
  await page.reload()
  await expect(page.getByText('DEMO', { exact: true })).toHaveCount(0)
})
