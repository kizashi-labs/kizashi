import { describe, it, expect } from 'vitest'
import { formatAge } from '@/lib/age'

// ★**「分からない」と「たったいま」を混ぜないこと。**
//
// /ueba の集計はサーバで窓ごとに 1〜15 分覚えられる（30 日窓の集計は実測
// 3 分 3 秒〜3 分 20 秒）。古さを出すのは、読む側が「いまの値」だと思って
// 判断するのを防ぐため。だから、**時刻が読めないときに推測で「いま」と
// 出してはいけない** —— 画面側は null を見て何も出さない。
describe('formatAge', () => {
  const now = new Date('2026-11-19T03:00:00Z')

  it('時刻が無ければ null（画面は何も出さない）', () => {
    expect(formatAge(undefined, now)).toBeNull()
    expect(formatAge(null, now)).toBeNull()
    expect(formatAge('', now)).toBeNull()
  })

  it('読めない文字列も null（「いま」と推測しない）', () => {
    expect(formatAge('きのう', now)).toBeNull()
    expect(formatAge('not-a-date', now)).toBeNull()
  })

  it('60 秒未満は「たったいま」', () => {
    expect(formatAge('2026-11-19T02:59:30Z', now)).toBe('たったいま')
  })

  it('分・時間・日で丸める', () => {
    expect(formatAge('2026-11-19T02:45:00Z', now)).toBe('15 分前')
    expect(formatAge('2026-11-19T00:00:00Z', now)).toBe('3 時間前')
    expect(formatAge('2026-11-17T03:00:00Z', now)).toBe('2 日前')
  })

  it('未来の時刻を「-15 分前」と出さない（時計のずれ）', () => {
    expect(formatAge('2026-11-19T03:15:00Z', now)).toBe('たったいま')
  })
})
