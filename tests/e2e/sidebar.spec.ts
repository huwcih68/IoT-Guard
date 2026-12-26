import { expect, test, type Page } from '@playwright/test'

test.use({ reducedMotion: 'no-preference' })

const alignmentError = (page: Page) =>
  page.locator('nav [aria-current="page"]').evaluate((link) => {
    const center = (el: Element) => {
      const box = el.getBoundingClientRect()
      return box.y + box.height / 2
    }
    return Math.abs(center(link) - center(document.querySelector('.nav-indicator')!))
  })

test('sidebar selection and folding can reverse mid-transition', async ({ page }) => {
  await page.goto('/')
  const marker = await page.locator('.nav-indicator').elementHandle()
  const start = await marker.evaluate((el) => el.getBoundingClientRect().y)
  const toggle = page.locator('.sidebar-toggle')
  const width = () => page.locator('.workspace').evaluate((el) => el.getBoundingClientRect().width)
  const expandedWidth = await width()

  await page.locator('nav a[href="#/reports"]').click()
  await page.waitForFunction(
    ({ marker, start }) => {
      const y = marker.getBoundingClientRect().y
      const target = document.querySelector('nav a[href="#/reports"]')!.getBoundingClientRect().y
      const style = getComputedStyle(marker)
      return y > start + 1 && y < target - 1 && style.transform !== 'none' && style.opacity === '1'
    },
    { marker, start },
  )
  await page.locator('nav a[href="#/devices"]').dispatchEvent('click')
  await page.locator('nav a[href="#/alerts"]').dispatchEvent('click')
  await expect(page.locator('nav [aria-current="page"]')).toHaveAttribute('href', '#/alerts')

  // Dispatch the second click without waiting for the moving button to become stationary.
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await page.waitForFunction(
    (initial) => document.querySelector('.workspace')!.getBoundingClientRect().width > initial + 1,
    expandedWidth,
  )
  await toggle.dispatchEvent('click')
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  await expect.poll(width).toBeCloseTo(expandedWidth, 0)
  await expect.poll(() => alignmentError(page)).toBeLessThanOrEqual(1)
  await expect(page.locator('.nav-indicator')).toHaveCount(1)
  expect(await marker.evaluate((el) => el.isConnected)).toBe(true)
})

test('Vietnamese reduced motion updates selection and fold state immediately', async ({ page }) => {
  await page.goto('/#/settings')
  await page.getByLabel('Tiếng Việt').check()
  await page.getByLabel('Giảm chuyển động').check()
  const devices = page.getByRole('navigation').getByRole('link', { name: 'Thiết bị' })
  await devices.click()
  await expect(devices).toHaveAttribute('aria-current', 'page')
  expect(await alignmentError(page)).toBeLessThanOrEqual(1)
  await page.getByRole('button', { name: 'Thu gọn thanh bên' }).click()
  const expand = page.getByRole('button', { name: 'Mở rộng thanh bên' })
  await expect(expand).toHaveAttribute('aria-expanded', 'false')
  expect(await page.locator('.sidebar').evaluate((el) => el.getAnimations({ subtree: true }).length)).toBe(0)
  expect(await alignmentError(page)).toBeLessThanOrEqual(1)
})

test('a reversed fold leaves the dashboard chart sized to its panel', async ({ page }) => {
  await page.goto('/')
  await page.getByTitle('Open demo', { exact: true }).click()
  const graph = page.locator('.chart').first()
  await expect(graph.locator('svg')).toBeVisible()
  const before = await graph.evaluate((el) => el.clientWidth)
  const toggle = page.locator('.sidebar-toggle')
  await toggle.click()
  await expect.poll(() => graph.evaluate((el) => el.clientWidth)).toBeGreaterThan(before)
  await toggle.dispatchEvent('click')
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  await expect
    .poll(() =>
      graph.evaluate((el) => {
        const svg = el.querySelector('svg')!
        const padding =
          parseFloat(getComputedStyle(el).paddingLeft) + parseFloat(getComputedStyle(el).paddingRight)
        return el.style.getPropertyValue('--chart-transform')
          ? 0
          : Math.round(svg.getBoundingClientRect().width + padding)
      }),
    )
    .toBe(before)
})

test('narrow navigation overlays content and keeps the selected row visible', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await page.setViewportSize({ width: 800, height: 520 })
  await page.goto('/#/about')
  const toggle = page.locator('.sidebar-toggle')
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await expect(page.locator('nav .active')).toBeInViewport({ ratio: 1 })
  const width = await page.locator('main').evaluate((el) => el.clientWidth)
  await toggle.click()
  await expect(toggle).toHaveAttribute('aria-expanded', 'true')
  expect(await page.locator('main').evaluate((el) => el.clientWidth)).toBe(width)
  await page.keyboard.press('Escape')
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await toggle.click()
  await page.locator('nav a[href="#/map"]').click()
  await expect(toggle).toHaveAttribute('aria-expanded', 'false')
  await expect(page.locator('nav .active')).toHaveAttribute('href', '#/map')
  expect(await alignmentError(page)).toBeLessThanOrEqual(1)
})
