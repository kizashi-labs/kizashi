import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'fs'
import { join } from 'path'
import { blankNoise } from './blank-noise'
import { toPosix } from './route-scan'

// `= []` を既定値にして、取得の失敗を見ない useQuery。
//
//   const { data: tickets = [] } = useQuery<SocTicket[]>({ ... })
//
// 取得に失敗すると data は undefined になり、既定値の `[]` がそのまま描かれる。
// ページ単位の帯（PageDataUnavailable）は出るが、**カードや一覧は「0 件」
// 「見つかりません」と言う**。帯は画面の上にあり、件数は目の前にある。
//
// 2026-12-21（見直し C の残り）に数えたら page.tsx に 114 か所・68 本あった。
// 全部を 1 本ずつ直す規模ではないので、SOC の判断に直接効く画面
// （/soc-queue・/soc/tickets・/admin/alerts/[id]・/admin/watchlist）だけ直し、
// **ここで数を止める。** 同じ日に、失敗が「攻撃は無い」と読める検知・対応の
// 15 画面（ビーコニング・NTA・ITDR・おとり・ハニーネット・ハニーポット・
// ダークウェブ・DLP・UEBA・イベントタイムライン・API セキュリティ・ZTNA・
// アラート詳細のアクティビティ・メモリフォレンジック・プロセスツリー）を直して
// 110 → 81 に下げた。2026-12-22 に、資産・クラウド・特権アクセス・相関グループ・
// 担当者候補など 20 画面を直して 80 → 51 に、2026-12-23 に、パッチ・更新・証跡・テナント・
// 鍵・Webhook・MDM など 21 画面を直して 51 → 18 に下げた。続けて残りの 12 画面（脅威ハンティング・
// 模擬攻撃・サポート・レポートなど）を直し、18 → 0 になった。**いまは 1 か所でも増えると落ちる。**新しく書く useQuery は、同じ分割代入で isError（か
// error）を受け取って、失敗を「取得できませんでした（0 件ではありません）」と
// 出すこと。成功して 0 件のときの文言とは分ける。
//
// 数えるのは「同じ分割代入の中に isError / error が無い」ものだけ。別の場所で
// `q.isError` を見ていれば失敗は扱えているが、その形は分割代入に `data:` が
// 無いので、そもそもここには当たらない。

const APP = join(process.cwd(), 'app')

function pageFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) {
      pageFiles(p, out)
    } else if (name === 'page.tsx') {
      out.push(p)
    }
  }
  return out
}

const rel = (p: string) => toPosix(p).replace(toPosix(APP) + '/', '')

/**
 * `const { data: x = [] ... } = useQuery(` のうち、同じ分割代入で失敗を
 * 受け取っていないものの行番号（1-based）。
 *
 * コメントと文字列は blankNoise で落としてから見る（説明のコメントに同じ形を
 * 書いても数えない）。
 */
export function unguardedEmptyDefaults(src: string): number[] {
  const clean = blankNoise(src)
  const found: number[] = []
  const RE = /const\s*\{([^{}]*)\}\s*=\s*useQuery\b/g
  for (const hit of clean.matchAll(RE)) {
    const body = hit[1]
    if (!/\bdata\s*:\s*\w+\s*=\s*\[\s*\]/.test(body)) continue
    if (/\b(isError|error)\b/.test(body)) continue
    found.push(clean.slice(0, hit.index ?? 0).split('\n').length)
  }
  return found
}

/**
 * page.tsx 全体での数の上限。**下がったら下げること**（下げ忘れると、直した
 * 分だけ黙って戻せる）。上げないこと —— 上げると「増えていない」を言わなくなる。
 */
const UNGUARDED_EMPTY_DEFAULT_CEILING = 0

/**
 * 直した画面。ここは 0 のまま保つ（SOC が「対応待ちは無い」「該当なし」と
 * 読んで判断する画面）。
 */
const MUST_STAY_GUARDED = [
  'alerts/[id]/page.tsx',
  'profile/page.tsx',
]

export function ceilingProblem(actual: number, ceiling: number): string | null {
  if (actual > ceiling) {
    return (
      `失敗を見ない \`data: x = []\` が ${ceiling} から ${actual} に増えています。` +
      '同じ分割代入で isError を受け取り、失敗を「取得できませんでした（0 件ではありません）」と出してください'
    )
  }
  if (actual < ceiling) {
    return (
      `失敗を見ない \`data: x = []\` が ${actual} まで減りました。` +
      `UNGUARDED_EMPTY_DEFAULT_CEILING を ${actual} に下げてください`
    )
  }
  return null
}

describe('失敗を見ない `data: x = []`', () => {
  const pages = pageFiles(APP)

  it('走査がページを見つけている', () => {
    expect(pages.length).toBeGreaterThan(5)
  })

  // 検知器そのもの。木の数が合っていても、当たっているかは別に確かめる
  // ——「直したから減った」と「見ていないから 0」は同じ顔をする。
  it.each([
    { name: '失敗を見ない', src: 'const { data: rows = [] } = useQuery({})', want: 1 },
    { name: '型引数付き', src: 'const { data: rows = [], isLoading } = useQuery<Row[]>({})', want: 1 },
    { name: 'isError を受け取る', src: 'const { data: rows = [], isError } = useQuery({})', want: 0 },
    { name: 'error を別名で受け取る', src: 'const { data: rows = [], error: listError } = useQuery({})', want: 0 },
    { name: '既定値なし', src: 'const { data: rows } = useQuery({})', want: 0 },
    { name: 'コメントの中は数えない', src: '// const { data: rows = [] } = useQuery({})', want: 0 },
    { name: 'useMutation は別の話', src: 'const { data: rows = [] } = useMutation({})', want: 0 },
  ])('検出: $name', ({ src, want }) => {
    expect(unguardedEmptyDefaults(src)).toHaveLength(want)
  })

  it.each(MUST_STAY_GUARDED)('%s は失敗を見ない `= []` を持たない', page => {
    const lines = unguardedEmptyDefaults(readFileSync(join(APP, page), 'utf8'))
    expect(lines, `${page} の ${lines.join(', ')} 行目`).toEqual([])
  })

  it('page.tsx 全体で増えていない', () => {
    let total = 0
    const where: string[] = []
    for (const p of pages) {
      const lines = unguardedEmptyDefaults(readFileSync(p, 'utf8'))
      total += lines.length
      if (lines.length) where.push(`${rel(p)}:${lines.join(',')}`)
    }
    const problem = ceilingProblem(total, UNGUARDED_EMPTY_DEFAULT_CEILING)
    expect(problem, problem ? `${problem}\n${where.join('\n')}` : '').toBeNull()
  })

  it.each([
    { actual: 110, ceiling: 110, expected: null },
    { actual: 111, ceiling: 110, expected: /増えています/ },
    { actual: 109, ceiling: 110, expected: /下げてください/ },
  ])('上限の判定: $actual / $ceiling', ({ actual, ceiling, expected }) => {
    const got = ceilingProblem(actual, ceiling)
    if (expected === null) expect(got).toBeNull()
    else expect(got).toMatch(expected)
  })
})
