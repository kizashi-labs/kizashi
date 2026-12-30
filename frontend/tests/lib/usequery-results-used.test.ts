import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

// useQuery で取ってきた結果を捨てない。
//
// TanStack Query v5 は useQuery の onSuccess / onError / onSettled を**呼ばない**
// （v4 で廃止予告、v5 で削除）。型が合わないので `as any` で黙らせると、ビルドも型検査も
// 通ったまま、取得した結果が画面に入らなくなる。以前は Sigma ルール管理の一覧が本番で
// 常に空、プロフィールの通知設定が常に既定値（保存すると本当の設定を既定値で上書き）、
// 脆弱性の修復・自律対応・成熟度・BAS などの一覧も空かモックのままだった。
//
// 検査するもの:
//   1. useQuery のオプションに onSuccess / onError / onSettled を書かない
//   2. useQuery を文として呼んで結果を受け取らない形（`useQuery({...})` だけの行）にしない
//   3. `const { data: x } = useQuery(...)` の x を、その後どこでも使わない形にしない
const root = join(__dirname, '..', '..')

function files(dir: string): string[] {
  const out: string[] = []
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue
    const full = join(dir, name)
    if (statSync(full).isDirectory()) out.push(...files(full))
    else if (/\.tsx?$/.test(name)) out.push(full)
  }
  return out
}

// コメントを消し、文字列の中身を空白にする（テンプレートの `${…}` の中はコードとして残す）。
// 行と位置は保つ。正規表現の素朴な除去だと、文字列の中の `*/*` や `//`、JSX の
// `{/* … */}` を取り違えた。
function code(src: string): string {
  const out = src.split('')
  const blank = (a: number, b: number) => { for (let k = a; k < b; k++) if (out[k] !== '\n') out[k] = ' ' }
  const stack: number[] = [] // テンプレートの ${ の深さ
  let i = 0
  let tmpl = false
  while (i < src.length) {
    const c = src[i], n = src[i + 1]
    if (tmpl) {
      if (c === '\\') { blank(i, i + 2); i += 2; continue }
      if (c === '`') { tmpl = false; i++; continue }
      if (c === '$' && n === '{') { stack.push(0); tmpl = false; i += 2; continue }
      blank(i, i + 1); i++; continue
    }
    if (c === '/' && n === '/') { const e = src.indexOf('\n', i); blank(i, e < 0 ? src.length : e); i = e < 0 ? src.length : e; continue }
    if (c === '/' && n === '*') { const e = src.indexOf('*/', i + 2); const end = e < 0 ? src.length : e + 2; blank(i, end); i = end; continue }
    // 正規表現リテラル（`/"/g` など）。中の引用符を文字列の始まりと読まないよう読み飛ばす。
    // 直前の意味のある文字が演算子・区切りなら割り算ではなく正規表現。`<`・`>` は JSX の
    // 閉じタグ（`</div>`）と区別できないので含めない。
    if (c === '/' && /[(,=:[!&|?{};+\-*%~^]$|^$|\breturn$/.test(src.slice(Math.max(0, i - 8), i).replace(/\s+$/, '').slice(-6))) {
      let k = i + 1
      let cls = false
      while (k < src.length && src[k] !== '\n') {
        if (src[k] === '\\') { k += 2; continue }
        if (src[k] === '[') cls = true
        else if (src[k] === ']') cls = false
        else if (src[k] === '/' && !cls) break
        k++
      }
      if (src[k] === '/') { blank(i + 1, k); i = k + 1; continue }
    }
    if (c === "'" || c === '"') {
      let k = i + 1
      while (k < src.length && src[k] !== c && src[k] !== '\n') k += src[k] === '\\' ? 2 : 1
      blank(i + 1, k); i = k + 1; continue
    }
    if (c === '`') { tmpl = true; i++; continue }
    if (stack.length) {
      if (c === '{') stack[stack.length - 1]++
      else if (c === '}') { if (stack[stack.length - 1] === 0) { stack.pop(); tmpl = true; i++; continue } stack[stack.length - 1]-- }
    }
    i++
  }
  return out.join('')
}

const sources = [...files(join(root, 'app')), ...files(join(root, 'components')), ...files(join(root, 'lib'))]
  .map(p => ({ path: relative(root, p), src: code(readFileSync(p, 'utf-8')) }))

// `open` の括弧に対応する閉じ括弧の位置を返す（文字列とコメントは code() で消してある）。
function closeOf(src: string, open: number): number {
  const pairs: Record<string, string> = { '{': '}', '(': ')', '[': ']' }
  const want = pairs[src[open]]
  let depth = 0
  for (let i = open; i < src.length; i++) {
    if (src[i] === src[open]) depth++
    else if (src[i] === want && --depth === 0) return i
  }
  return src.length - 1
}

function optionsOf(src: string, open: number): string {
  return src.slice(open, closeOf(src, open) + 1)
}

const lineOf = (src: string, index: number) => src.slice(0, index).split('\n').length

describe('useQuery の結果を捨てない', () => {
  it('走査の対象を読めている', () => {
    expect(sources.filter(s => s.src.includes('useQuery')).length).toBeGreaterThan(20)
  })

  it('useQuery に onSuccess / onError / onSettled を書かない（v5 では呼ばれない）', () => {
    const bad: string[] = []
    for (const { path, src } of sources) {
      for (const m of src.matchAll(/\buseQuery\s*(?:<[^()]*?>)?\s*\(\s*\{/g)) {
        const opts = optionsOf(src, m.index! + m[0].length - 1)
        // ネストした関数の中の onSuccess（mutate のコールバックなど）は拾わないよう、
        // オプションの直下（深さ 1）のキーだけを見る。
        let depth = 0
        for (let i = 0; i < opts.length; i++) {
          const c = opts[i]
          if (c === '{' || c === '(' || c === '[') depth++
          else if (c === '}' || c === ')' || c === ']') depth--
          else if (depth === 1) {
            const k = /^(onSuccess|onError|onSettled)\s*:/.exec(opts.slice(i))
            if (k && /[\s,{]/.test(opts[i - 1] ?? ' ')) bad.push(`${path}:${lineOf(src, m.index!)} ${k[1]}`)
          }
        }
      }
    }
    expect(bad, '取得した data から状態を作る（編集用のフォームは届いたときに初期値として入れる）').toEqual([])
  })

  it('useQuery を呼んで結果を受け取らない形にしない', () => {
    const bad: string[] = []
    for (const { path, src } of sources) {
      for (const m of src.matchAll(/^[ \t]*useQuery\s*(?:<[^()]*?>)?\s*\(/gm)) {
        // 直前の行が `const { … } =` で終わっていれば受け取っている
        const before = src.slice(Math.max(0, m.index! - 300), m.index!)
        if (/=\s*$/.test(before)) continue
        bad.push(`${path}:${lineOf(src, m.index!)}`)
      }
    }
    expect(bad).toEqual([])
  })

  it('受け取った data を使わない形にしない', () => {
    const bad: string[] = []
    for (const { path, src } of sources) {
      // `const { … } = useQuery(…)` と `const q = useQuery(…)`。分割代入の既定値に
      // `{}` があっても読めるよう、対応する括弧で区切る。
      for (const m of src.matchAll(/\bconst\s*(\{|\w+)/g)) {
        let names: string[]
        let after: number
        if (m[1] === '{') {
          const open = m.index! + m[0].length - 1
          const close = closeOf(src, open)
          const tail = /^\s*=\s*useQuery\b[^(]*\(/.exec(src.slice(close + 1))
          if (!tail) continue
          const pattern = src.slice(open + 1, close)
          const alias = /(?:^|[,{\s])data\s*:\s*(\w+)/.exec(pattern)?.[1] ?? (/(?:^|[,{\s])data\b(?!\s*:)/.test(pattern) ? 'data' : null)
          if (!alias) continue
          names = [alias]
          after = closeOf(src, close + 1 + tail[0].length - 1) + 1
        } else {
          const tail = /^\s*(?::[^=]+)?=\s*useQuery\b[^(]*\(/.exec(src.slice(m.index! + m[0].length))
          if (!tail) continue
          names = [m[1]]
          after = closeOf(src, m.index! + m[0].length + tail[0].length - 1) + 1
        }
        const rest = src.slice(after)
        for (const name of names) {
          // `x.name`（別物のプロパティ）は数えないが、`...name` は使っている
          if (!new RegExp(`(?<![\\w$])(?<![^.]\\.)${name}\\b`).test(rest)) bad.push(`${path}:${lineOf(src, m.index!)} ${name}`)
        }
      }
    }
    expect(bad).toEqual([])
  })
})
