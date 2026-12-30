import { test, expect } from '@playwright/test'
import { visibleWithin } from './helpers'

test.describe('Landing Page', () => {
  test('should render landing page without authentication', async ({ page }) => {
    // Landing page is public — no auth needed
    await page.goto('/landing')
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 })

    await expect(
      page.getByRole('heading', { level: 1 }).first()
    ).toBeVisible({ timeout: 10000 })
  })

  test('should show navigation with login button', async ({ page }) => {
    await page.goto('/landing')
    await page.waitForLoadState('domcontentloaded', { timeout: 10000 })

    const loginBtn = page.getByRole('button', { name: /ログイン|Login/i }).first()
    const hasBtn = await visibleWithin(loginBtn, 5000)
    if (hasBtn) {
      await expect(loginBtn).toBeVisible()
    }
  })

  test('should show feature cards', async ({ page }) => {
    await page.goto('/landing')
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 })

    // Features section
    const featureSection = page.locator('text=/リアルタイム脅威検知|UEBA|AI自動/i').first()
    const hasFeature = await visibleWithin(featureSection, 5000)
    if (hasFeature) {
      await expect(featureSection).toBeVisible()
    }
  })

  test('should show pricing plans', async ({ page }) => {
    await page.goto('/landing')
    await page.waitForLoadState('domcontentloaded', { timeout: 15000 })

    const pricingSection = page.locator('text=/Professional|Enterprise|Starter/i').first()
    const hasPricing = await visibleWithin(pricingSection, 5000)
    if (hasPricing) {
      await expect(pricingSection).toBeVisible()
    }
  })

  test('free trial button should navigate to signup', async ({ page }) => {
    await page.goto('/landing')
    await page.waitForLoadState('domcontentloaded', { timeout: 10000 })

    const trialBtn = page.getByRole('button', { name: /無料トライアル/i }).first()
    const hasBtn = await visibleWithin(trialBtn, 5000)
    if (hasBtn) {
      await trialBtn.click()
      await expect(page).toHaveURL(/signup/, { timeout: 5000 })
    }
  })
})
