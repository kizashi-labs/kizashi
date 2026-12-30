import { test } from '@playwright/test'
import * as fs from 'fs'
import * as path from 'path'

/**
 * NEXT_PUBLIC_USE_MOCK=false で全 route を歩き、何が壊れるかを記録する。
 *
 * ── なぜ手で開かないか ──────────────────────────────────────────
 *
 * 棚卸し (docs/フロントエンド見本データ棚卸し.md) の手順 4。当初「84 route」と
 * 書いたが、**実際の page.tsx は 396 枚**あった（CLAUDE.md の「84 route areas」は
 * 領域の数）。1 枚ずつ目で見るのは現実的でなく、目で見ても
 * 「0 と表示されている」が実測値なのか欠測なのかは分からない。
 *
 * 探しているのは JSON 境界の契約不一致で、症状は決まっている:
 *
 *	・画面が読むキーがサーバに無い → undefined → 「0」「空欄」「NaN」
 *	・m() が返す {} にプロパティアクセス → TypeError で画面が落ちる
 *	・呼び先の経路がそもそも無い → 404 / 400
 *
 * どれも機械で拾える。**「見た」ではなく「何が出たか」を記録する。**
 *
 * ── 夜間のゲートでは走らせない ──────────────────────────────────
 *
 * これは調査道具で、合否を判定するゲートではない（結果は
 * nomock-walk-report.json に書き出す）。**396 route を直列に歩き、各 route で
 * 2.5 秒固定で待つので 16.3 分かかる。** workers=2 でも 1 本のテストは分割
 * されないため、夜間 E2E の臨界経路そのものになっていた:
 *
 *	2026-08-17   285 passed / 6.2 分            ← これが入る前。最後に緑だった晩
 *	2026-10-10   282 passed / 19.8 分          ← うち 16.3 分がこの 1 本
 *	段取り 5〜10 分 + 20 分 > timeout-minutes: 30
 *
 * 直近 6 晩のうち 4 晩が 30 分で打ち切られ、**打ち切られた晩は要約も
 * artifact も残らないので、他の失敗も見えなくなっていた。**
 *
 * なので既定では宣言ごと skip する。棚卸しを進めるときに明示して走らせる。
 *
 * 実行:
 *   NOMOCK_WALK=1 BASE_URL=http://localhost:3100 npx playwright test e2e/nomock-walk.spec.ts --project=chromium
 */

const ROUTES_FILE = path.join(__dirname, 'nomock-routes.txt')
const OUT_FILE = path.join(__dirname, '..', 'nomock-walk-report.json')

interface RouteResult {
  route: string
  status: 'ok' | 'crashed' | 'skipped'
  httpFailures: { url: string; status: number }[]
  consoleErrors: string[]
  pageErrors: string[]
  /** 本文に出た怪しい文字列（NaN / undefined / [object Object]） */
  suspectText: string[]
  /** 本文の文字数。極端に短いものは白紙の疑い */
  textLength: number
  ms: number
}

// 動的セグメントは実データの id で埋める。埋められないものは飛ばす
// （飛ばしたことは報告に残す。**黙って減らさない**）。
async function resolveDynamic(route: string, ids: Record<string, string | undefined>): Promise<string | null> {
  if (!route.includes('[')) return route
  const map: [RegExp, string | undefined][] = [
    [/\/alerts\/\[id\]/, ids.alert],
    [/\/agents\/\[id\]/, ids.agent],
    [/\/endpoints\/\[id\]/, ids.agent],
    [/\/incidents\/\[id\]/, ids.incident],
    [/\/reports\/\[id\]/, ids.report],
    [/\/playbooks\/\[id\]/, ids.playbook],
    [/\/cases\/\[id\]/, ids.incident],
  ]
  for (const [re, id] of map) {
    if (re.test(route)) {
      if (!id) return null
      return route.replace(/\[[^\]]+\]/, id)
    }
  }
  return null
}

// 既定では宣言ごと skip する（`test.skip(title, fn)`）。本体の中で skip すると
// ブラウザの fixture は毎回立ち上がるので、宣言側で分ける。
const WALK = process.env.NOMOCK_WALK === '1'

;(WALK ? test : test.skip)('mock 無効で全 route を歩く', async ({ page, request }) => {
  test.setTimeout(3 * 60 * 60 * 1000)

  const routes = fs.readFileSync(ROUTES_FILE, 'utf8').split('\n').map(s => s.trim()).filter(Boolean)

  // 動的 route に差し込む実 id を取っておく。
  const ids: Record<string, string | undefined> = {}
  const pick = async (url: string, key: string, field = 'id') => {
    try {
      const r = await request.get(url)
      if (!r.ok()) return
      const j = await r.json()
      const arr = Array.isArray(j) ? j : (j.data ?? j.items ?? [])
      if (Array.isArray(arr) && arr.length > 0) ids[key] = String(arr[0][field])
    } catch { /* 取れなければ飛ばす */ }
  }
  await pick('/api/v1/alerts?per_page=1', 'alert')
  await pick('/api/v1/agents?per_page=1', 'agent')
  await pick('/api/v1/incidents?per_page=1', 'incident')
  await pick('/api/v1/reports', 'report')
  await pick('/api/v1/playbooks', 'playbook')

  const results: RouteResult[] = []

  for (const route of routes) {
    const target = await resolveDynamic(route, ids)
    if (target === null) {
      results.push({ route, status: 'skipped', httpFailures: [], consoleErrors: [], pageErrors: [], suspectText: [], textLength: 0, ms: 0 })
      continue
    }

    const consoleErrors: string[] = []
    const pageErrors: string[] = []
    const httpFailures: { url: string; status: number }[] = []

    const onConsole = (msg: import('@playwright/test').ConsoleMessage) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text().slice(0, 300))
    }
    const onPageError = (err: Error) => pageErrors.push(String(err.message).slice(0, 300))
    const onResponse = (res: import('@playwright/test').Response) => {
      const u = res.url()
      // 見たいのは自分の API だけ。dev サーバの HMR や 404 な favicon は数えない。
      if (!u.includes('/api/v1/')) return
      if (res.status() >= 400) httpFailures.push({ url: u.replace(/^https?:\/\/[^/]+/, ''), status: res.status() })
    }

    page.on('console', onConsole)
    page.on('pageerror', onPageError)
    page.on('response', onResponse)

    const t0 = Date.now()
    let status: RouteResult['status'] = 'ok'
    let text = ''
    try {
      await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60_000 })
      // クライアント描画とデータ取得を待つ。networkidle は
      // refetchInterval のある画面で永久に落ち着かないので使わない。
      await page.waitForTimeout(2500)
      text = await page.locator('body').innerText().catch(() => '')
    } catch (e) {
      status = 'crashed'
      pageErrors.push(`goto: ${e instanceof Error ? e.message : String(e)}`)
    }
    const ms = Date.now() - t0

    page.off('console', onConsole)
    page.off('pageerror', onPageError)
    page.off('response', onResponse)

    const suspectText: string[] = []
    for (const [label, re] of [
      ['NaN', /NaN/],
      ['undefined', /\bundefined\b/],
      ['[object Object]', /\[object Object\]/],
      ['Infinity', /\bInfinity\b/],
      ['runtime-error', /Unhandled Runtime Error|Application error: a client-side exception/],
    ] as [string, RegExp][]) {
      if (re.test(text)) suspectText.push(label)
    }
    if (pageErrors.length > 0) status = 'crashed'

    results.push({ route, status, httpFailures, consoleErrors, pageErrors, suspectText, textLength: text.length, ms })
    // 進捗を都度書き出す。**途中で止まっても、そこまでの結果は残す。**
    fs.writeFileSync(OUT_FILE, JSON.stringify(results, null, 2), 'utf8')
  }

  const crashed = results.filter(r => r.status === 'crashed')
  const suspect = results.filter(r => r.suspectText.length > 0)
  const failing = results.filter(r => r.httpFailures.length > 0)
  const skipped = results.filter(r => r.status === 'skipped')
  console.log(`\n歩いた route: ${results.length - skipped.length} / 飛ばした: ${skipped.length}`)
  console.log(`落ちた: ${crashed.length} / 怪しい表示: ${suspect.length} / API 失敗を含む: ${failing.length}`)
  console.log(`報告: ${OUT_FILE}`)
})
