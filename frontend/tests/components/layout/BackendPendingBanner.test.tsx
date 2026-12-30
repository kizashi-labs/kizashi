import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import BackendPendingBanner from '@/components/layout/BackendPendingBanner'
// matchesRoute と一覧は lib/backend-pending.ts に移しました。サイドバーが
// 同じ一覧を読む必要があり、バナーの中に置いたままにできなかったためです。
import { matchesRoute } from '@/lib/backend-pending'

// next/navigation をモック
const mockUsePathname = vi.fn()
vi.mock('next/navigation', () => ({
  usePathname: () => mockUsePathname(),
}))

// lucide-react をモック
vi.mock('lucide-react', () => ({
  Construction: () => <span data-testid="icon-construction" />,
}))

describe('BackendPendingBanner', () => {
  it('pathname が null の場合は何も描画されないこと', () => {
    mockUsePathname.mockReturnValue(null)
    const { container } = render(<BackendPendingBanner />)
    expect(container.firstChild).toBeNull()
  })

  it('未対応ルート一覧にないパスでは何も描画されないこと', () => {
    // 公開版生成は /dashboard を「一部準備中」に登録するので、どの版でも
    // 登録されない静的ページを代表にする
    mockUsePathname.mockReturnValue('/status')
    const { container } = render(<BackendPendingBanner />)
    expect(container.firstChild).toBeNull()
  })

  it('完全未対応ルート (BACKEND_PENDING_ROUTES) で完全版メッセージが表示されること', () => {
    // /admin/agent-performance を使っていたが、畳まれて一覧から外れた（P3-1、/agent-health へ）。
    mockUsePathname.mockReturnValue('/threat-hunting/notebook')
    render(<BackendPendingBanner />)
    expect(
      screen.getByText(/この画面のバックエンドは準備中です/)
    ).toBeInTheDocument()
    expect(screen.getByTestId('icon-construction')).toBeInTheDocument()
  })

  it('部分未対応ルート (PARTIAL_PENDING_ROUTES) で部分版メッセージが表示されること', () => {
    // 見本は PARTIAL_PENDING_ROUTES に載っている経路なら何でもよい。
    // **`/profile/notifications` を使っていたが、全部届くようになって
    // 一覧から外れたため差し替えた。** 見本に使う経路はいつか直って消えるので、
    // そのときここが落ちるのは正しい動き —— 別の見本に替える。
    mockUsePathname.mockReturnValue('/incidents/[id]')
    render(<BackendPendingBanner />)
    expect(
      screen.getByText(/この画面の一部機能はバックエンド準備中のため/)
    ).toBeInTheDocument()
  })

  it('完全未対応ルートが優先され、完全版メッセージのみ表示されること', () => {
    // /admin/quarantine を使っていたが、quarantine-actions に繋いで一覧から外れた。
    // /admin/geo-blocking も、サーバを作って一覧から外れた（P3-1）。
    // /admin/custom-fields も、サーバを作って一覧から外れた（P3-1）。
    // /admin/migrations も、サーバを作って一覧から外れた（P3-1）。
    // 見本は unavailable-features で隠されない画面にすること（隠される画面は告知自体を出さない）。
    // /container-monitoring も使っていたが、P3-1（2026-12-10）で畳んだ。
    mockUsePathname.mockReturnValue('/admin/nta')
    render(<BackendPendingBanner />)
    expect(screen.getByText(/この画面のバックエンドは準備中です/)).toBeInTheDocument()
    expect(screen.queryByText(/一部機能はバックエンド準備中/)).toBeNull()
  })

  // /admin/dark-web を使っていたが、P3-1 の棚卸し（2026-12-05）で経路が全部
  // 在ると分かり、告知から外れた。
  // /admin/observability も使っていたが、P3-1（2026-12-09）で畳んだ。
  it('別の完全未対応ルート (/admin/deception-technology) でも表示されること', () => {
    mockUsePathname.mockReturnValue('/admin/deception-technology')
    render(<BackendPendingBanner />)
    expect(screen.getByText(/この画面のバックエンドは準備中です/)).toBeInTheDocument()
  })

  // **ここは元は「完全未対応ルート (/yara)」でした (2026-08-17)。**
  // 8/10 が届く画面に「全部準備中」と出していたので、「一部準備中」へ
  // 移しました —— **告知が強すぎると、動く機能を利用者が避けます。**
  // **2026-12-07（P3-1）に /yara は 10/10 届くようになり、告知から外した。** 例を、経路は全部あるが
  // データが入らないので一部準備中に残した /dark-web に替えた。
  it('経路はあるがデータが入らない画面 (/dark-web) は一部準備中と出ること', () => {
    mockUsePathname.mockReturnValue('/dark-web')
    render(<BackendPendingBanner />)
    expect(
      screen.getByText(/この画面の一部機能はバックエンド準備中のため/)
    ).toBeInTheDocument()
    expect(screen.queryByText(/この画面のバックエンドは準備中です/)).toBeNull()
  })
})

// 動的セグメントの照合。usePathname() が返すのは /admin/users/abc/activity の
// ような実際のパスなので、[id] を含む経路は完全一致では一生当たりません。
// リストが長らく静的な経路だけだったので、当たらないことに気づく機会が
// ありませんでした。
describe('動的セグメントの照合', () => {
  it.each([
    { pattern: '/a/b', path: '/a/b', want: true },
    { pattern: '/a/b', path: '/a/c', want: false },
    { pattern: '/admin/users/[id]/activity', path: '/admin/users/abc/activity', want: true },
    { pattern: '/admin/users/[id]/activity', path: '/admin/users/activity', want: false },
    { pattern: '/admin/users/[id]/activity', path: '/admin/users/abc/roles', want: false },
    // パターンの方が短い場合。区間数を数えていないと、[id] で終わる経路が
    // その下の階層すべてに当たってしまいます。
    { pattern: '/a/[id]', path: '/a/b/c', want: false },
    { pattern: '/a/[id]', path: '/a/b', want: true },
    { pattern: '/a/[...rest]', path: '/a/b/c/d', want: true },
    { pattern: '/a/[...rest]', path: '/x/b', want: false },
  ])('$pattern vs $path', ({ pattern, path, want }) => {
    expect(matchesRoute(pattern, path)).toBe(want)
  })
})
