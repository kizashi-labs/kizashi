import { describe, it, expect, vi, afterEach } from 'vitest'

// mockValue は出どころの無い固定の表示値を、モックのときだけ出す。本番（USE_MOCK
// でない）では「—」（または指定した代わりの値）になる。
describe('mockValue', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
    vi.resetModules()
  })

  it('本番では固定値を出さない', async () => {
    vi.stubEnv('NEXT_PUBLIC_USE_MOCK', '')
    const { mockValue } = await import('@/lib/mock')
    expect(mockValue('515%')).toBe('—')
    expect(mockValue('6,801', '未計測')).toBe('未計測')
  })

  it('モックのときは元の値を出す', async () => {
    vi.stubEnv('NEXT_PUBLIC_USE_MOCK', 'true')
    const { mockValue } = await import('@/lib/mock')
    expect(mockValue('515%')).toBe('515%')
  })
})
