import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import SettingsPage from '@/app/settings/page'

// next/link をモック
vi.mock('next/link', () => ({
  default: ({ children, href }: { children: React.ReactNode; href: string }) => (
    <a href={href}>{children}</a>
  ),
}))

// @/lib/auth をモック
const mockUseAuth = vi.fn()
vi.mock('@/lib/auth', () => ({
  useAuth: () => mockUseAuth(),
}))

vi.mock('@/lib/api', () => ({
  apiFetch: vi.fn(() => Promise.resolve({})),
}))

vi.mock('qrcode.react', () => ({
  QRCodeSVG: () => <svg data-testid="qr" />,
}))

vi.mock('@/components/PageDataUnavailable', () => ({ PageDataUnavailable: () => null }))
vi.mock('@/components/PageSaveFailed', () => ({ PageSaveFailed: () => null }))

vi.mock('@tanstack/react-query', () => ({
  useQuery: () => ({ data: undefined, isLoading: false }),
  useMutation: () => ({ mutate: vi.fn(), isPending: false }),
  useQueryClient: () => ({ invalidateQueries: vi.fn() }),
}))

const ADMIN_USER = { id: 'u1', email: 'admin@example.com', full_name: 'Admin', role: 'admin' }
const ANALYST_USER = { id: 'u2', email: 'analyst@example.com', full_name: 'Analyst', role: 'analyst' }

// /settings は「管理者向けのシステム設定」と「利用者ごとの二要素認証」が
// 同居しているページ。/api/v1/settings は router.go で group ごと
// adminMiddleware() 付きなので前者は admin だけに見せる必要があるが、
// /api/v1/auth/mfa/* にはゲートが無く、非 admin が自分で使う。
// **ページごと admin 限定にすると viewer/analyst が TOTP を設定できなくなる。**
// 両方向を固定するため、出る/出ないを 1 本ずつ持つ。
const ADMIN_ONLY_SECTIONS = [
  'AI分析設定',
  '自動対応設定',
  'エージェント登録',
  'データ保持',
  'Wazuh インテグレーション',
  '監査ログ',
  'SIEM連携',
  '通知チャンネル',
  'ユーザー管理',
]

describe('SettingsPage のロール別表示', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockUseAuth.mockReturnValue({ user: ANALYST_USER })
  })

  it('管理者には管理者向けセクションと二要素認証の両方が表示されること', () => {
    mockUseAuth.mockReturnValue({ user: ADMIN_USER })
    render(<SettingsPage />)
    for (const title of ADMIN_ONLY_SECTIONS) {
      expect(screen.getByText(title)).toBeInTheDocument()
    }
    expect(screen.getByText('二要素認証 (TOTP)')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /変更を保存/ })).toBeInTheDocument()
  })

  it('非管理者には管理者向けセクションが表示されないこと', () => {
    render(<SettingsPage />)
    for (const title of ADMIN_ONLY_SECTIONS) {
      expect(screen.queryByText(title)).toBeNull()
    }
    // /api/v1/settings への PUT なので保存ボタンも出さない
    expect(screen.queryByRole('button', { name: /変更を保存/ })).toBeNull()
  })

  it('非管理者でも二要素認証は使えること（admin ゲートに巻き込まない）', () => {
    render(<SettingsPage />)
    expect(screen.getByText('二要素認証 (TOTP)')).toBeInTheDocument()
  })
})
