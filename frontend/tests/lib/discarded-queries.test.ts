import { describe, it, expect } from 'vitest'
import { readFileSync } from 'fs'
import { join } from 'path'
import { ROOTS, sourceFiles } from './catch-scan'
import { blankNoise } from './blank-noise'
import { toPosix } from './route-scan'

// 取得しておいて、結果をどこでも読まない `useQuery`。
//
//   const { data: _metricsSummary } = useQuery({
//     queryKey: ['metrics-summary'],
//     queryFn: () => apiFetch('/api/v1/metrics/summary'),
//     refetchInterval: 10_000,
//   })
//
// `_` を付けると lint は黙りますが、**黙らせただけで呼び出しは残ります。**
// `/admin/server-health` はこれを2本持っていて、開いているタブ1つあたり
// 毎分 12 リクエストを投げては捨てていました。稼働時間は同じ画面の別の
// クエリから既に出しているので、**重複です。**
//
// 数が問題なのではありません。**画面を読んだ人が「この値はサーバから
// 来ている」と思う**ことが問題です。`/admin/pag` は特権アカウントと
// 申請を取得して捨て、表示は `useState([])` のままでした —— 読み出しは
// 配線されているのに、表示につながっていない
// （issue_notification_history_never_written と同じ形が、逆向きに）。
//
// 直し方は2つあります。**使うか、消すか。** `_` を付けて黙らせるのは
// どちらでもありません。

const rel = (p: string) => toPosix(p).replace(toPosix(process.cwd()) + '/', '')

/**
 * `const { data: _name } = useQuery(` の行番号 (1-based)。
 *
 * `data:` の別名が `_` で始まるものだけを見ます。`_` は「使わない」と
 * 書いた名前なので、**作者自身が「読まない」と宣言している**箇所です。
 * 名前を付け替えただけで使っていない場合は見つけられませんが、
 * その形は lint が拾います。
 */
export function discardedQueries(src: string): number[] {
  const clean = blankNoise(src)
  const found: number[] = []
  const RE = /\{\s*data\s*:\s*_\w+[^}]*\}\s*=\s*useQuery\b/g
  for (const hit of clean.matchAll(RE)) {
    found.push(clean.slice(0, hit.index ?? 0).split('\n').length)
  }
  return found
}

/**
 * 捨ててよい取得。**「lint が煩い」は理由になりません。**
 *
 * 空のまま保ちます。取得した値を読まないなら、その取得は要りません。
 */
const DELIBERATE_DISCARDED_QUERIES: Record<string, string> = {}

describe('取得して捨てる useQuery', () => {
  const files = ROOTS.flatMap(r => sourceFiles(join(process.cwd(), r)))

  it('走査がファイルを見つけている', () => {
    expect(files.length).toBeGreaterThan(80)
  })

  // 検知器そのもの。木が 0 件でも、当たっているかは別に確かめます
  // ——「直したから 0」と「見ていないから 0」は同じ顔をします。
  it.each([
    { name: '捨てている', src: 'const { data: _x } = useQuery({ queryKey: [1] })', want: 1 },
    { name: '型引数付き', src: 'const { data: _x } = useQuery<Foo[]>({ queryKey: [1] })', want: 1 },
    { name: '他の値も取る', src: 'const { data: _x, isLoading } = useQuery({})', want: 1 },
    { name: '使う名前なら拾わない', src: 'const { data: rows } = useQuery({})', want: 0 },
    { name: 'useMutation は別の話', src: 'const { data: _x } = useMutation({})', want: 0 },
  ])('検出: $name', ({ src, want }) => {
    expect(discardedQueries(src)).toHaveLength(want)
  })

  it('取得して捨てている箇所が残っていない', () => {
    const problems: string[] = []
    const hit: Record<string, number[]> = {}
    for (const f of files) {
      const lines = discardedQueries(readFileSync(f, 'utf8'))
      if (lines.length === 0) continue
      const file = rel(f)
      hit[file] = lines
      if (file in DELIBERATE_DISCARDED_QUERIES) continue
      problems.push(
        `${file}:${lines.join(',')}: 取得した結果をどこでも読んでいません。` +
          '**使うか、消すか**のどちらかにしてください（`_` を付けても呼び出しは残ります）'
      )
    }
    for (const [file, why] of Object.entries(DELIBERATE_DISCARDED_QUERIES)) {
      if (!hit[file]) {
        problems.push(`${file} はもう取得を捨てていません (${why})。リストから消してください`)
      }
    }
    expect(problems.sort(), problems.join('\n  ')).toEqual([])
  })
})
