import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync } from 'fs'
import { join } from 'path'

// 夜間 E2E の予算を守る 2 つの約束。
//
// ── 何が起きていたか ────────────────────────────────────────────────
//
// `integration.yml` の E2E は **2026-08-17 を最後に一度も緑になっていません**。
// incidents の 2 件は #1483（Next 16 の params が Promise）で直りましたが、
// 直近 6 晩のうち 4 晩は「失敗」ではなく **30 分で打ち切り**でした。
// 打ち切りの正体は謎ではなく算数です:
//
//	段取り（容器・npm・playwright・migration・next build）  5〜10 分
//	テスト本体                                             19.8〜21.4 分
//	                                     合計 25〜31 分 ＞ timeout-minutes: 30
//
// 完走できた晩は段取りが短かった回で、落ちた晩は長かった回でした。
// **不安定ではなく予算不足です。**
//
// 20 分の中身は 10/10 の playwright-report（291 件・CPU 合計 25.8 分）から:
//
//	977.7 秒  nomock-walk.spec.ts :: mock 無効で全 route を歩く   ← 16.3 分
//	 38.8 秒  incidents.spec.ts :: should update incident status
//	  7.2 秒  live-response.spec.ts :: start/connect ボタン（flaky）
//
// `nomock-walk` は 396 route を直列に歩き、各 route で 2.5 秒固定で待ちます
// （396×2.5 秒 = 16.5 分）。**workers=2 でも 1 本のテストは分割されないので、
// これ自体が臨界経路**でした。残り 290 本は CPU 合計 9.5 分 ≒ 壁時計 5 分です。
//
// ── なぜ検査で留めるか ──────────────────────────────────────────────
//
// どちらの約束も、破れても**夜間が赤くなるだけで、理由は残りません**。
// 予算を越えた晩は要約も artifact も残らず、次の人は「また赤い」しか見えません
// （前のセッションが「取り消しの理由は未調査」で止まったのはこれが理由です）。
// 同じ形の長い調査道具が次に足されたときに、ここで気づけるようにします。

const E2E_DIR = join(__dirname, '..', '..', 'e2e')
const WORKFLOW = join(__dirname, '..', '..', '..', '.github', 'workflows', 'integration.yml')

// test.setTimeout(3 * 60 * 60 * 1000) のような積を読む。**変数で渡されていたら
// 読めない**ので、そのときは 0（＝判定しない）を返す。読めなかったことを
// 「短い」と答えないために、読めた場合だけを数える。
function declaredTimeoutMs(src: string): number {
  let max = 0
  for (const m of src.matchAll(/test\.setTimeout\(\s*([0-9_\s*]+?)\s*\)/g)) {
    const parts = m[1].split('*').map(s => Number(s.replace(/_/g, '').trim()))
    if (parts.some(n => !Number.isFinite(n))) continue
    max = Math.max(max, parts.reduce((a, b) => a * b, 1))
  }
  return max
}

describe('夜間 E2E の予算', () => {
  // 10 分を越える 1 本は、2 workers では分割されず臨界経路になる。
  const LONG_MS = 10 * 60 * 1000

  it('自前で 10 分超の制限を宣言する spec は、環境変数で明示しない限り走らない', () => {
    const specs = readdirSync(E2E_DIR).filter(f => f.endsWith('.spec.ts'))
    expect(specs.length).toBeGreaterThan(8) // 走査が空回りしていないこと

    const long = specs
      .map(f => ({ file: f, src: readFileSync(join(E2E_DIR, f), 'utf8') }))
      .filter(({ src }) => declaredTimeoutMs(src) > LONG_MS)

    // **床**。長い 1 本を見つけられないなら、この検査は何も守っていない
    // （`nomock-walk` がある限り 1 件以上ある）。
    expect(long.length).toBeGreaterThan(0)

    const ungated = long.filter(({ src }) => {
      // 宣言ごと分けている形だけを認める:
      //   const WALK = process.env.NOMOCK_WALK === '1'
      //   ;(WALK ? test : test.skip)('…', async () => { … })
      // 本体の中の test.skip(cond) は認めない —— ブラウザの fixture が
      // 毎回立ち上がるうえ、宣言は残るので「走る 1 本」に見える。
      const gated = /\?\s*test\s*:\s*test\.skip\s*\)/.test(src) || /\btest\.skip\(\s*['"`]/.test(src)
      return !(gated && src.includes('process.env.'))
    })

    expect(
      ungated.map(x => x.file),
      '10 分超の spec が無条件に宣言されています。夜間のゲートの臨界経路になり、' +
        'ジョブ上限で打ち切られます。環境変数で明示したときだけ走るようにしてください',
    ).toEqual([])
  })

  it('打ち切られた晩にも報告が残る（if: always() と進行の出る reporter）', () => {
    const yml = readFileSync(WORKFLOW, 'utf8')

    // 打ち切りは cancelled で、`failure()` は偽になる。
    expect(yml).not.toMatch(/name: Upload test results[\s\S]{0,400}?if: failure\(\)/)
    expect(yml).toMatch(/name: Upload test results[\s\S]{0,400}?if: always\(\)/)

    // html だけだと走行中のログに何も出ない。
    const run = yml.match(/npx playwright test[^\n]*/)
    expect(run, 'E2E の実行行が見つかりません。この検査は対象を見失っています').toBeTruthy()
    expect(run![0]).toMatch(/--reporter=(?=[^\s]*\bline\b)/)
  })
})
