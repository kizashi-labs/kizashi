import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import DashboardPage from '@/app/dashboard/page'
import { killChainCounts } from '@/lib/killChainStats'

/**
 * **ダッシュボードの Kill Chain と IOC マッチが、失敗を本物の値に見せないか**
 * （2026-12-18 の見直し B3）。
 *
 * 以前は取得に失敗すると、Kill Chain は「攻撃 41・配送 23…」、IOC マッチは
 * `evil.ru`・`185.220.101.x` などを **catch の中で作って本物として表示**していた。
 * さらに Kill Chain は、サーバが `{data: [{stage, count}]}` を返すのに連想配列として
 * 読んでいたので、**取得に成功しても全段階が 0** だった。
 *
 * ソースの走査では「成功時に正しい数が出るか」は見えないので、画面を描画して
 * 確かめる。apiFetch だけを差し替え、2 つのウィジェットだけを表示させる。
 */

type Route = { fail: true } | { ok: unknown }
let routes: Record<string, Route> = {}

function respond(path: string) {
  const key = Object.keys(routes).find(k => path.startsWith(k))
  const r = key ? routes[key] : { fail: true as const }
  if ('fail' in r) return Promise.reject(new Error('HTTP 500'))
  return Promise.resolve(r.ok)
}

// 公開版ではこのうち幾つかの部品を出さない（lib/edition.ts）。ここで見るのは
// 部品そのものの振る舞いなので、全部入りとして描く。
vi.mock('@/lib/edition', () => ({ inEdition: () => true }))

vi.mock('@/lib/api', () => ({
  apiFetch: vi.fn((path: string) => respond(path)),
  apiFetchList: vi.fn(() => Promise.resolve([])),
}))

vi.mock('@/lib/auth', () => ({
  useCanWrite: () => false,
  useAuth: () => ({ user: { role: 'analyst' } }),
}))

vi.mock('next/link', () => ({
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

function renderDashboard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <DashboardPage />
    </QueryClientProvider>,
  )
}

// 架空の値として出ていたもの。どれか 1 つでも画面にあれば作り物が戻っている。
const FABRICATED_IOC = ['evil.ru', '185.220.101.x', 'cdn.bad.com', 'a3f2b1c...', '10.0.0.x']

beforeEach(() => {
  localStorage.clear()
  localStorage.setItem('dashboard_widgets', JSON.stringify(['kill_chain', 'ioc_hits']))
  // 端末とインシデントの件数はページ側が常に取る。ここで答えないと、見たい 2 つの
  // 部品が成功していても、ページ上部の失敗の帯が（正しく）出る。
  routes = {
    '/api/v1/dashboard/preferences': { ok: { widgets: [] } },
    '/api/v1/agents': { ok: { data: [], total: 0 } },
    '/api/v1/incidents': { ok: { data: [], total: 0 } },
  }
})

describe('ダッシュボード: Kill Chain と IOC マッチ', () => {
  it('取得に失敗したら「取得できませんでした」と出し、架空の値を出さない', async () => {
    routes['/api/v1/alerts/kill-chain-stats'] = { fail: true }
    routes['/api/v1/ioc/top-hits'] = { fail: true }
    renderDashboard()

    expect(await screen.findByText('Kill Chain ステージ別の検知数を取得できませんでした')).toBeTruthy()
    expect(await screen.findByText('IOC マッチを取得できませんでした')).toBeTruthy()

    const text = document.body.textContent ?? ''
    for (const v of FABRICATED_IOC) expect(text).not.toContain(v)
    // 「該当なし」とも読ませない
    expect(text).not.toContain('IOC マッチなし')
    // 以前の架空の Kill Chain の件数（攻撃 41）
    expect(text).not.toContain('41')
  })

  it('成功したらサーバの形（段階と件数の組の配列）どおりの件数を出す', async () => {
    routes['/api/v1/alerts/kill-chain-stats'] = {
      ok: { data: [{ stage: 'delivery', count: 7 }, { stage: 'exploit', count: 53 }, { stage: 'actions', count: 2 }] },
    }
    routes['/api/v1/ioc/top-hits'] = {
      ok: { hits: [{ value: 'bad.example', type: 'domain', hit_count: 4, last_seen: '2026-12-20T00:00:00Z' }] },
    }
    renderDashboard()

    expect(await screen.findByText('Kill Chain ステージ別検知数 (直近 30 日)')).toBeTruthy()
    expect(await screen.findByText('53')).toBeTruthy()
    expect(screen.getByText('7')).toBeTruthy()
    expect(screen.getByText('2')).toBeTruthy()

    expect(await screen.findByText('bad.example')).toBeTruthy()
    expect(screen.getByText('4')).toBeTruthy()
    expect(screen.queryByText(/取得できませんでした/)).toBeNull()
  })

  it('成功して 0 件なら「マッチなし」を出す（失敗表示にはしない）', async () => {
    routes['/api/v1/alerts/kill-chain-stats'] = { ok: { data: [] } }
    routes['/api/v1/ioc/top-hits'] = { ok: { hits: [] } }
    renderDashboard()

    expect(await screen.findByText('直近 30 日の IOC マッチなし')).toBeTruthy()
    await waitFor(() => expect(screen.getByText('Kill Chain ステージ別検知数 (直近 30 日)')).toBeTruthy())
    expect(screen.queryByText(/取得できませんでした/)).toBeNull()
  })
})

describe('killChainCounts', () => {
  it('段階と件数の組の配列を段階ごとの件数に直す', () => {
    expect(killChainCounts([{ stage: 'recon', count: 3 }, { stage: 'c2', count: 9 }])).toEqual({ recon: 3, c2: 9 })
  })

  // 以前の読み方（連想配列）を渡されても、作り物の数にはならない
  it.each([undefined, null, {}, { exploit: 41 }, 'x'])('配列でなければ空: %s', v => {
    expect(killChainCounts(v)).toEqual({})
  })

  it('形の違う行は数えない', () => {
    expect(killChainCounts([{ stage: 'recon' }, { count: 1 }, null, { stage: 'install', count: 5 }])).toEqual({ install: 5 })
  })
})
