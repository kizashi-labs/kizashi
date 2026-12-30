import { describe, it, expect } from 'vitest'
import { scanSource } from '../../scripts/check-mock-guards.mjs'

// scripts/check-mock-guards.mjs（scripts/verify.sh と CI の "Mock guard" が回す）。
//
// 2026-09-14 から main で 5 件の赤を出していた (#1201)。5 件ともコメント行で、
// モックを消した理由を書いた註だった。コメントを落とす処理は元からあったが、
// 行を '\n' で割っていたので CRLF のファイルでは各行に '\r' が残り、
// `//.*$` が一度も一致しなかった。

const scan = (src: string) => scanSource(src, 'x.tsx') as string[]

describe('check-mock-guards', () => {
  it('CRLF のファイルでも行コメント内の MOCK_* は数えない', () => {
    const src = "'use client'\r\n\r\n// 以前ここには MOCK_SOURCES / MOCK_STATS があった\r\nexport default function P() { return null }\r\n"
    expect(scan(src)).toEqual([])
  })

  it('LF のファイルでも同じ', () => {
    expect(scan('// MOCK_SOURCES を消した\nconst a = 1\n')).toEqual([])
  })

  it('ブロックコメント内（複数行を含む）も数えない', () => {
    const src = [
      '/* MOCK_A は消した */',
      'const a = 1 /* MOCK_B */',
      '/**',
      ' * MOCK_C の代わりに API を読む',
      ' */',
      'const b = 2',
    ].join('\r\n')
    expect(scan(src)).toEqual([])
  })

  it('実コードの裸の MOCK_* は CRLF でも落とす', () => {
    const src = "const rows = data ?? MOCK_ROWS\r\n"
    const got = scan(src)
    expect(got).toHaveLength(1)
    expect(got[0]).toContain('x.tsx:1: MOCK_ROWS')
  })

  it('ブロックコメントの後ろに続く実コードは見る', () => {
    const got = scan('/* 註 */ const rows = data ?? MOCK_ROWS\n')
    expect(got).toHaveLength(1)
  })

  it('m() / mockOr() / USE_MOCK を通したものは通す', () => {
    const src = [
      'const a = m(MOCK_A)',
      'const b = mockOr(MOCK_B, [])',
      'const c = USE_MOCK ? MOCK_C : []',
    ].join('\r\n')
    expect(scan(src)).toEqual([])
  })
})
