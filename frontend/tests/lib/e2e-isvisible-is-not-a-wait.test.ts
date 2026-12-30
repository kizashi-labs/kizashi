import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync } from 'fs'
import { join } from 'path'

// **`locator.isVisible()` は待たない。** `{ timeout }` を渡しても無視される
// （Playwright の retrying な assertion ではなく、その瞬間の状態を返す）。
//
// ── 何が起きていたか ────────────────────────────────────────────────
//
// 夜間 E2E の flaky はほぼ全部この形だった:
//
//	const hasBtn = await btn.isVisible({ timeout: 5_000 }).catch(() => false)
//	if (!hasBtn) {
//	  await expect(page.locator('[class*="card"]')).toBeVisible({ timeout: 5_000 })
//	}
//
// データ取得が終わる前に `isVisible()` を呼ぶと false が返り、**在るボタンを
// 見ずに**別の locator を探しに行く。CI は 2 workers で混み合うので、その競走に
// 負ける回がある —— 負けたら fallback 側の 5 秒に賭けることになり、落ちる。
//
//	2026-10-14  live-response（start/connect）と settings（SIEM 追加）  #1498
//	2026-10-14  reports（generate/create）                            この PR の直前に flaky
//	2026-10-14  同じ形が他に 20 か所（B 21 / D 5 を数えた）             この PR
//
// 直し方は 1 文にすること。**どちらかが出るまで待つ**ので競走が無くなる:
//
//	await expect(btn.or(content).first()).toBeVisible({ timeout: 10_000 })
//
// 「無ければ skip / return」したい場所は、**待ってから決める**:
//
//	await btn.waitFor({ state: 'visible', timeout: 8_000 }).catch(() => {})
//	if (!(await btn.isVisible())) { … }
//
// 同じことを 1 行でする `visibleWithin(btn, 8_000)`（e2e/helpers.ts）もある。
// 最大 8 秒待ってから見えたかを返すので、**待ってから決める**形として数える。
//
// ── この検査が見ないもの ────────────────────────────────────────────
//
// `if (has…) { …click… }` のような**操作の分岐**は対象外。待たないので操作を
// 黙って飛ばす（＝何も試さずに緑になる）という別の問題はあるが、それを直すと
// 主張が増えて夜間の判定が変わるので、別の作業として分けている。

const E2E_DIR = join(__dirname, '..', '..', 'e2e')

// 待たない判定を根拠にしてよい場所。**理由を書くこと。**
const LEDGER: Record<string, string> = {
  'dashboard.spec.ts:24':
    'エラーオーバーレイが「出ていないこと」を見る。' +
    '出るのを待ってはいけない側なので、待たない isVisible が正しい。',
}

interface Probe {
  file: string
  line: number
  consumer: string
  waited: boolean
}

function probes(): Probe[] {
  const out: Probe[] = []
  for (const f of readdirSync(E2E_DIR).filter(n => n.endsWith('.spec.ts'))) {
    const lines = readFileSync(join(E2E_DIR, f), 'utf8').split('\n')
    lines.forEach((l, i) => {
      // visibleWithin は中で待つので、待ってから決める probe として数える。
      // **数えないと、待つ形に直すほど走査の件数が減って床に当たる。**
      if (/\bvisibleWithin\(\w+/.test(l)) {
        out.push({ file: f, line: i + 1, consumer: '', waited: true })
        return
      }
      const m = /const (\w+)\s*=\s*await (?:\()?(\w+)[.)]/.exec(l)
      if (!m || !/\.isVisible\(/.test(l)) return
      const v = m[1]
      const loc = m[2] // probe している locator の変数名
      // その変数が最初に使われる行（＝この判定を何の根拠にしているか）
      let consumer = ''
      for (let j = i + 1; j < Math.min(lines.length, i + 12); j++) {
        if (new RegExp(`\\b${v}\\b`).test(lines[j])) {
          consumer = lines[j]
          break
        }
      }
      // 直前に**その locator を**待っているか（待ってから決める形）。
      // **別の locator への assertion は数えない** —— 隣の要素が出たことは、
      // この probe の相手が描画された証拠にならない（dashboard がその形で、
      // 当初この検査を素通りしていた）。
      const waited = lines
        .slice(Math.max(0, i - 5), i)
        .some(
          x =>
            x.includes(`${loc}.waitFor(`) ||
            // その locator を含む待つ assertion。`a.or(b)` のように複数を
            // 並べて待ってから、どちらが出たかを probe で分けるのは正しい形
            // （incidents がこれ）。**locator 名が出てこない assertion は
            // 数えない** —— 隣の要素が出たことは、この probe の相手が
            // 描画された証拠にならない（dashboard がその形で素通りしていた）。
            (x.includes('expect(') && x.includes('toBeVisible(') && x.includes(loc)),
        )
      out.push({ file: f, line: i + 1, consumer, waited })
    })
  }
  return out
}

describe('isVisible() は待たない', () => {
  it('待たない probe を残していない（主張・早期 return・操作の分岐のどれでも）', () => {
    const all = probes()

    // 走査が空回りしていないこと。**0 件はどんな規則も満たす。**
    expect(all.length).toBeGreaterThan(10)

    // **消費先を問わない。** 以前は「主張か早期 return の根拠にしている」場合
    // だけを違反にしていたが、`if (has) { …click… }` のような**操作の分岐**も
    // 待たなければ黙って操作を飛ばす（＝何も試さずに緑）。#1510 で全箇所が
    // `visibleWithin` か「待ってから決める」形になったので、**待たない probe は
    // 一律に違反**にできる。残す必要がある場所は台帳に理由を書く。
    const offenders = all.filter(p => {
      if (p.waited) return false // 待ってから決めている
      if (LEDGER[`${p.file}:${p.line}`]) return false
      return true
    })

    expect(
      offenders.map(p => `${p.file}:${p.line}`),
      '`isVisible()` は `{ timeout }` を渡しても待ちません。描画前に呼ぶと false になり、' +
        '別の locator に賭けるか、在るものを見ずに return・操作を飛ばします（夜間 E2E の flaky の正体）。' +
        '`visibleWithin(locator, timeout)`（e2e/helpers.ts）か、' +
        '`await expect(a.or(b).first()).toBeVisible({ timeout })` にするか、' +
        '`waitFor()` で待ってから決めてください',
    ).toEqual([])
  })

  it('台帳の宛先が実在する', () => {
    const all = probes()
    const here = new Set(all.map(p => `${p.file}:${p.line}`))
    const stale = Object.keys(LEDGER).filter(k => !here.has(k))
    expect(
      stale,
      '台帳に、もう存在しない箇所の理由が残っています。' +
        '**次に同じ場所へ別の probe が来たときに黙って通ります**',
    ).toEqual([])
  })
})
