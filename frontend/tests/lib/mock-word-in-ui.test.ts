import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'fs'
import { join } from 'path'
import { toPosix } from './route-scan'

/**
 * 「(モック)」と書いた文言を、門なしで画面に出さない。
 *
 * 2026-12-22 に見つかった形はどれも「何もしていないのに、したと言う」もので、
 * 末尾の「(モック)」だけがそれを認めていた:
 *
 *   /admin/taxii       接続テスト結果: … → ステータス 200 OK (モック)
 *   /admin/automation  テスト実行成功 (モック)
 *   /admin/honeynet    ノードを追加しました (モック)
 *
 * 見るのは「モック」のすぐ前が括弧、またはすぐ後ろがコロンの文言。見本を出していると
 * 告げる「モックデータ使用中」などは対象外（mock-leak などの門が見本そのものを見る）。
 */
const LABEL = /[(（]\s*モック|モック\s*[:：]/

/** 行頭の注記と、行の途中の // 以降・閉じたブロック注記を落とす。文字列は残す。 */
export function mockLabelLines(src: string): number[] {
  const noBlock = src.replace(/\/\*[\s\S]*?\*\//g, s => s.replace(/[^\n]/g, ' '))
  return noBlock.split('\n').flatMap((line, i) => {
    const code = line.replace(/(^|\s)\/\/.*$/, '')
    if (!LABEL.test(code)) return []
    return /\bUSE_MOCK\b|\bmockOr\(|\bmockValue\(|\bm\(/.test(code) ? [] : [i + 1]
  })
}

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) sourceFiles(p, out)
    else if (/\.tsx?$/.test(name)) out.push(p)
  }
  return out
}

// 残っている画面は無い（最後の 2 つ /admin/feature-flags・/executive を 2026-12-22 に直した）。足さない。
const KNOWN: Record<string, number> = {}

describe('「(モック)」の文言', () => {
  it('門なしで画面に出す所が、控えのとおりで増えていない', () => {
    const files = [...sourceFiles('app'), ...sourceFiles('components')]
    expect(files.length).toBeGreaterThan(20) // 走査先が空なら 0 件は意味が無い
    const found: Record<string, number> = {}
    for (const f of files) {
      const n = mockLabelLines(readFileSync(f, 'utf8')).length
      if (n > 0) found[toPosix(f)] = n
    }
    expect(found).toEqual(KNOWN)
  })

  it.each([
    { name: '文字列', src: `setResult('成功 (モック)')`, want: [1] },
    { name: 'テンプレート', src: 'a\nsetResult(`${u} → 200 OK (モック)`)', want: [2] },
    { name: 'JSX の文字', src: '<Search /> 実行（モック）', want: [1] },
    { name: 'コロン', src: `alert('生成中\\n(モック: 連携します)')`, want: [1] },
    { name: '門つき', src: `USE_MOCK ? '成功 (モック)' : ''`, want: [] },
    { name: '行の注記', src: `// 以前は「成功 (モック)」と出していた`, want: [] },
    { name: 'ブロックの注記', src: `{/* 以前は\n「成功 (モック)」 */}`, want: [] },
    { name: 'URL の後ろの文言', src: `alert('https://x → 200 (モック)')`, want: [1] },
  ])('判定: $name', ({ src, want }) => {
    expect(mockLabelLines(src)).toEqual(want)
  })
})
