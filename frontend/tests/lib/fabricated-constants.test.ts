import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

/**
 * **画面が「mock」と自称している値が、そのまま本番に出ていないか。**
 *
 * 2026-09-07、検証EC2 のバックアップ画面がこう表示していました:
 *
 *     ストレージ使用状況  38.26 GB / 10.00 GB (100%)
 *     空き: -30348643914 B
 *
 * 実際の箱は 194GB です。原因は 1 行でした:
 *
 *     const DISK_LIMIT = 10 * 1_073_741_824 // mock 10 GB limit
 *
 * **著者自身が `mock` と書いています。** それでも約 4 か月、誰も気づきません
 * でした。CLAUDE.md には「production must never leak mock data」とあり、
 * `USE_MOCK` / `mockOr()` / `m()` というガードも用意されています ——
 * **この行はそのどれも通っていません。**
 *
 * ## 既存のゲートでは捕まりません
 *
 *     fabricated-verdict   catch / onError で「成功」と言う形を見る
 *     fabricated-data      Math.random() を数える
 *     このテスト           **固定値を mock と自称している形**
 *
 * 3 つは別の壊れ方です。前 2 つは「結果を作る」形で、これは
 * 「**最初から作り物の前提を置いている**」形です。
 *
 * ## 何を見るか
 *
 * `app/` 配下の実装で、`mock` を含むコメントが付いた定数宣言を数えます。
 * ガード（`USE_MOCK` / `mockOr` / `m(`）が同じファイルにあれば、
 * 意図された mock 経路として扱います。
 *
 * **上限は 0 です。** 増やす前に、その値が本番で何を表示するかを見てください。
 */

const APP_DIR = join(__dirname, '..', '..', 'app')

function walk(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry)
    if (statSync(p).isDirectory()) {
      out.push(...walk(p))
    } else if (p.endsWith('.tsx') || p.endsWith('.ts')) {
      out.push(p)
    }
  }
  return out
}

/** そのファイルが repo の mock 規約を通しているか。 */
function hasMockGuard(src: string): boolean {
  return /\bUSE_MOCK\b/.test(src) || /\bmockOr\s*\(/.test(src) || /\bm\s*\(\s*MOCK/.test(src)
}

/**
 * `const X = <数式> // ... mock ...` の形を拾う。
 *
 * **コメントに mock と書いてある定数だけを見ます。** 「固定値かどうか」を
 * 一般に判定するのは無理ですが、**著者が mock と書いたものは本人の申告**
 * なので、そこは確実に拾えます。
 */
function fabricatedConstants(src: string): string[] {
  const hits: string[] = []
  const lines = src.split('\n')
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (!/\b(const|let)\s+[A-Za-z_$][\w$]*\s*=/.test(line)) continue
    if (!/\/\/.*\bmock\b/i.test(line)) continue
    hits.push(`${i + 1}: ${line.trim()}`)
  }
  return hits
}

describe('画面に出る数字が実測か', () => {
  it('mock と自称する定数が、ガードなしで画面に残っていない', () => {
    const offenders: string[] = []
    for (const file of walk(APP_DIR)) {
      const src = readFileSync(file, 'utf8')
      if (hasMockGuard(src)) continue
      const hits = fabricatedConstants(src)
      if (hits.length === 0) continue
      // 区切りを揃える。**Windows とそれ以外で違う数字を出さないため。**
      const rel = relative(APP_DIR, file).split(sep).join('/')
      for (const h of hits) offenders.push(`app/${rel}:${h}`)
    }

    expect(
      offenders,
      offenders.length === 0
        ? ''
        : '**著者が `mock` と書いた定数が、ガードなしで残っています。**\n' +
            'その値が本番の画面に何を表示するか確かめてください。\n' +
            '実例: `const DISK_LIMIT = 10 * 1_073_741_824 // mock 10 GB limit` は\n' +
            '194GB の箱に対して「38.26 GB / 10.00 GB (100%)」「空き: -30348643914 B」を\n' +
            '出していました。\n\n' +
            offenders.join('\n'),
    ).toEqual([])
  })

  it('判定そのものが働く（合成入力）', () => {
    // **木がいま緑でも、判定が効いていることはここでしか確かめられません。**
    expect(fabricatedConstants('const A = 10 * 1024 // mock 10 GB limit')).toHaveLength(1)
    expect(fabricatedConstants('const A = 10 * 1024 // Mock limit')).toHaveLength(1)
    expect(fabricatedConstants('const A = realValue // 実測')).toHaveLength(0)
    expect(fabricatedConstants('// mock についての説明だけの行')).toHaveLength(0)
    expect(hasMockGuard('const x = mockOr(MOCK_A, real)')).toBe(true)
    expect(hasMockGuard('const x = real')).toBe(false)
  })
})
