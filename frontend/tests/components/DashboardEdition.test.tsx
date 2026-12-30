import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import DashboardPage from '@/app/dashboard/page'

/**
 * **一部の機能を落とした版（公開版）で、ダッシュボードが失敗表示にならないか**
 *
 * 公開版は incidents・compliance などの API を落とす。画面だけが残ると必ず 404 に
 * なり、未対応アラートの件数カードまで「取得できませんでした」に替わっていた
 * （2026-12-28、公開版の夜間 E2E）。無い機能は問い合わせも描画もしないこと。
 */

vi.mock('@/lib/edition', () => ({ inEdition: () => false }))

const calls: string[] = []
function respond(path: string) {
  calls.push(path)
  // 落とした版にも在る API だけが答える。他は本物と同じく失敗する。
  if (path.startsWith('/api/v1/alerts/stats')) return Promise.resolve({ today_count: 3, open: 41, investigating: 1, by_severity: { 9: 6 } })
  // サーバと同じく status は完全一致。未解決は 41 + 1 = 42 件・うち Critical 6 件。
  if (path === '/api/v1/alerts/aggregate?status=open') return Promise.resolve({ total: 41, cells: [{ status: 'open', severity: 9, count: 6 }, { status: 'open', severity: 5, count: 35 }] })
  if (path === '/api/v1/alerts/aggregate?status=investigating') return Promise.resolve({ total: 1, cells: [{ status: 'investigating', severity: 5, count: 1 }] })
  if (path.startsWith('/api/v1/agents?')) return Promise.resolve({ data: [], total: 0 })
  if (path.startsWith('/api/v1/alerts?')) return Promise.resolve([])
  if (path.startsWith('/api/v1/dashboard/preferences')) return Promise.reject(new Error('HTTP 404'))
  if (path.startsWith('/api/v1/dashboard/')) return Promise.resolve({ data: [] })
  return Promise.reject(new Error('HTTP 404'))
}
vi.mock('@/lib/api', () => ({
  apiFetch: vi.fn((path: string) => respond(path)),
  apiFetchList: vi.fn((path: string) => respond(path)),
}))
vi.mock('@/lib/auth', () => ({
  useCanWrite: () => true,
  useAuth: () => ({ user: { role: 'admin' } }),
}))
vi.mock('next/link', () => ({
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

beforeEach(() => {
  localStorage.clear()
  calls.length = 0
})

describe('一部の機能を落とした版のダッシュボード', () => {
  it('件数カードを出し、無い API を呼ばず、失敗表示を出さない', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <DashboardPage />
      </QueryClientProvider>,
    )
    expect(await screen.findByText('未対応アラート')).toBeTruthy()
    // 件数は先頭 5 件の長さではなく、集計から取る。
    expect(await screen.findByText('42')).toBeTruthy()
    expect(await screen.findByText('うち Critical 6件')).toBeTruthy()
    await waitFor(() => expect(qc.isFetching()).toBe(0))

    expect(screen.queryByText('オープンインシデント')).toBeNull()
    expect(screen.queryAllByText(/取得できませんでした/)).toHaveLength(0)
    const absent = calls.filter(
      c => !/^\/api\/v1\/(alerts[?/]|agents\?|dashboard\/(alert-trend|top-endpoints|detection-rate))/.test(c),
    )
    expect(absent).toEqual([])
  })
})
