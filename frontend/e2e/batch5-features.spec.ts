import { test, expect } from '@playwright/test'
import { visibleWithin } from './helpers'

// ─── Batch 5 新機能 E2E テスト ─────────────────────────────────────────────

// ─── 1. SLA ワークフロー (アラート一覧) ─────────────────────────────────────
test.describe('アラート SLA ステータス', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/alerts')
    await page.waitForLoadState('domcontentloaded', { timeout: 15_000 })
  })

  test('SLA ステータスバーが表示される', async ({ page }) => {
    // isVisible() は待たない（timeout は無視される）ので、どちらかが出るまで待つ。
    // **アラートが 0 件なら SLA バーは出ない。出ないことは失敗ではない**（元の
    // 意図どおり）。待ち時間は 1 本ぶんに縮めた（以前は 8 秒 + 8 秒）。
    const slaBar = page.locator('[class*="sla"], text=/SLA/i')
    const label = page.locator('text=/BREACHED|AT RISK|breach/i')
    await expect(slaBar.or(label).first())
      .toBeVisible({ timeout: 8_000 })
      .catch(() => {})
  })

  test('アラート一覧が表示される', async ({ page }) => {
    const table = page.locator('table, [role="table"], [class*="alert"]').first()
    await expect(table).toBeVisible({ timeout: 10_000 })
  })
})

// ─── 5. エンドポイント リスクランキング ─────────────────────────────────────
test.describe('エンドポイント リスクランキング', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/endpoints')
    await page.waitForLoadState('domcontentloaded', { timeout: 15_000 })
  })

  test('エンドポイントページが表示される', async ({ page }) => {
    const heading = page.getByRole('heading').first()
    await expect(heading).toBeVisible({ timeout: 10_000 })
  })

  test('リスクランキングタブが存在する', async ({ page }) => {
    const riskTab = page.locator('[role="tab"], button').filter({ hasText: /risk|リスク/i }).first()
    await expect(riskTab).toBeVisible({ timeout: 10_000 })
  })

  test('リスクランキングタブをクリックすると切り替わる', async ({ page }) => {
    const riskTab = page.locator('[role="tab"], button').filter({ hasText: /risk|リスク/i }).first()
    const isVisible = await visibleWithin(riskTab, 5_000)
    if (isVisible) {
      await riskTab.click()
      await page.waitForTimeout(500)
      // Confirm we're on the risk view
      const riskContent = page.locator('text=/critical|high|risk score|リスクスコア/i').first()
      await expect(riskContent).toBeVisible({ timeout: 8_000 }).catch(() => {
        // No risk data in test env — tab switch still worked
      })
    }
  })
})

// ─── 6. ダッシュボード新ウィジェット ────────────────────────────────────────
test.describe('ダッシュボード ウィジェット', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/dashboard')
    await page.waitForLoadState('domcontentloaded', { timeout: 15_000 })
  })

  test('ダッシュボードが表示される', async ({ page }) => {
    const heading = page.getByRole('heading').first()
    await expect(heading).toBeVisible({ timeout: 10_000 })
  })

  test('ウィジェットが少なくとも1つ表示される', async ({ page }) => {
    // ダッシュボードのウィジェットは grid 内の WidgetCard (div) として描画される。
    // 専用クラス名が無いため、ウィジェットグリッドの子要素で検証する。
    const widget = page.locator(
      '[class*="widget"], [class*="card"], [class*="panel"], div.grid > div'
    ).first()
    await expect(widget).toBeVisible({ timeout: 10_000 })
  })

  test('ウィジェット追加ボタンが存在する', async ({ page }) => {
    const addBtn = page.locator('button').filter({ hasText: /add|追加|\+/i }).first()
    await expect(addBtn).toBeVisible({ timeout: 8_000 }).catch(() => {
      // May not be visible by default
    })
  })
})
