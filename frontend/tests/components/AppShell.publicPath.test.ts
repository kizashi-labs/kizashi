import { describe, it, expect } from 'vitest'
import { isPublicPath } from '@/components/layout/AppShell'

describe('ログインしていない人が開ける画面', () => {
  it.each(['/login', '/change-password', '/landing', '/privacy', '/terms', '/auth/callback'])('%s は開ける', (p) => {
    expect(isPublicPath(p)).toBe(true)
  })

  it.each(['/', '/alerts', '/admin/billing', '/signups', '/signup-admin', '/loginx'])('%s はログインを求める', (p) => {
    expect(isPublicPath(p)).toBe(false)
  })
})
