import { describe, it, expect } from 'vitest'
import fs from 'fs'
import path from 'path'

// Next.js 15 以降、ページに渡る `params` は Promise です（16 では同期的な読み取りの
// 互換も無くなりました）。`function Page({ params }: { params: { id: string } })` と
// 書いて `params.id` を読むと **undefined** になります。
//
// 8/19 に Next.js を 14 → 16 へ上げた（#810）とき、この形のページが 3 つ残りました。
// インシデント詳細は、一覧からクリックすると必ず「インシデントが見つかりません」に
// なり、型検査もビルドも通るので、夜間の E2E が毎晩落ちるまで誰も気づきませんでした。
//
// クライアントのページは `useParams()` で読んでください（他の詳細ページと同じ形）。
// サーバのページで `params` を受けるなら、型を `Promise<{ ... }>` にして await します。

const APP = path.resolve(__dirname, '../../app')

function pages(dir: string): string[] {
  const out: string[] = []
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) out.push(...pages(p))
    else if (e.name === 'page.tsx' || e.name === 'layout.tsx') out.push(p)
  }
  return out
}

// ページの引数の型付けで、`params` が Promise でない形を拾う:
//   function Page({ params }: { params: { id: string } })
// 本文中の普通のオブジェクト（`actions: [{ params: {} }]` など）は拾わない。
const SYNC_PARAMS = /\}\s*:\s*\{[^{}]*\bparams\s*\??\s*:\s*\{/

describe('動的ルートのページが params を同期的に読んでいない', () => {
  it('app/**/page.tsx・layout.tsx に `params: { ... }` の型付けが無い', () => {
    const offenders = pages(APP)
      .filter(f => SYNC_PARAMS.test(fs.readFileSync(f, 'utf8')))
      .map(f => path.relative(APP, f).split(path.sep).join('/'))
    expect(offenders).toEqual([])
  })

  it('検査が動的ルートのページを実際に読んでいる', () => {
    // 走査の範囲が空になって「違反 0 件」で緑になるのを防ぐ。
    const dynamic = pages(APP).filter(f => f.includes(`${path.sep}[`))
    expect(dynamic.length).toBeGreaterThan(3)
  })
})
