import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import DashboardPage from '@/app/dashboard/page'

/**
 * **ダッシュボードのウィジェットが、取得の失敗を「0 件」「データなし」に見せないか**
 * （2026-12-18 の見直し C。#2563 で Kill Chain・IOC マッチを直した形に揃える）。
 *
 * 以前は:
 *   - アラート推移・上位エンドポイント・解決率は、失敗しても「データなし」
 *   - 脅威フィードは失敗しても「フィードなし」。しかもサーバの `{data: [...]}` を
 *     `feeds` として読んでいたので、**成功しても常に「フィードなし」**
 *   - Watchlist は失敗で 0 を緑表示。`hits_today` が無ければ登録件数をヒット数に
 *   - 画面本体の alerts / agents / incidents の失敗は既定値 `[]` になり、
 *     「オープンインシデントなし」などと出ていた
 *
 * 失敗・成功・成功して 0 件の 3 通りを描画で確かめる。
 */

type Route = { fail: true } | { ok: unknown }
let routes: Record<string, Route> = {}
let role = 'admin'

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
  apiFetchList: vi.fn((path: string) => respond(path)),
}))

vi.mock('@/lib/auth', () => ({
  useCanWrite: () => false,
  useAuth: () => ({ user: { role } }),
}))

vi.mock('next/link', () => ({
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}))

function renderDashboard(widgets: string[]) {
  localStorage.setItem('dashboard_widgets', JSON.stringify(widgets))
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <DashboardPage />
    </QueryClientProvider>,
  )
}

const SELF_FETCHING = ['alert_trend', 'top_endpoints', 'detection_rate', 'threat_feeds', 'watchlist_hits']

beforeEach(() => {
  localStorage.clear()
  role = 'admin'
  routes = {
    '/api/v1/dashboard/preferences': { ok: { widgets: [] } },
    '/api/v1/alerts?': { ok: [] },
    // 件数は応答の total から読む（agents_handler.go・incidents_handler.go の List の形）
    '/api/v1/agents?': { ok: { data: [], total: 0 } },
    '/api/v1/incidents?': { ok: { data: [], total: 0 } },
    '/api/v1/compliance/scores': { ok: [] },
  }
})

describe('自分で取得するウィジェット', () => {
  it('取得に失敗したら「取得できませんでした / 0 件ではありません」と出し、空の文言を出さない', async () => {
    routes['/api/v1/dashboard/alert-trend'] = { fail: true }
    routes['/api/v1/dashboard/top-endpoints'] = { fail: true }
    routes['/api/v1/dashboard/detection-rate'] = { fail: true }
    routes['/api/v1/threat-intel/feeds'] = { fail: true }
    routes['/api/v1/admin/watchlist/stats'] = { fail: true }
    renderDashboard(SELF_FETCHING)

    expect(await screen.findByText('アラート推移を取得できませんでした')).toBeTruthy()
    expect(await screen.findByText('アラートの多いエンドポイントを取得できませんでした')).toBeTruthy()
    expect(await screen.findByText('解決率を取得できませんでした')).toBeTruthy()
    expect(await screen.findByText('脅威フィードの一覧を取得できませんでした')).toBeTruthy()
    expect(await screen.findByText('Watchlist の今日のヒット数を取得できませんでした')).toBeTruthy()
    expect(screen.getAllByText(/0 件ではありません/).length).toBeGreaterThanOrEqual(5)

    const text = document.body.textContent ?? ''
    for (const empty of ['データなし', 'フィードなし', 'アラートなし', 'エンドポイントなし', 'Watchlist Hits Today']) {
      expect(text).not.toContain(empty)
    }
  })

  it('成功したらサーバの形どおりの値を出す', async () => {
    routes['/api/v1/dashboard/alert-trend'] = {
      ok: { trend: [{ date: '2026-12-20', count: 17, critical_count: 3 }] },
    }
    routes['/api/v1/dashboard/top-endpoints'] = {
      ok: { endpoints: [{ agent_id: 'a1', hostname: 'host-alpha', alert_count: 29, last_alert: '2026-12-20T00:00:00Z' }] },
    }
    routes['/api/v1/dashboard/detection-rate'] = { ok: { resolution_rate: 64 } }
    routes['/api/v1/alerts/aggregate?'] = { ok: { total: 0, cells: [] } }
    // threat_feeds_handler.go の List は `{data: [...], total}`、行は is_active・last_sync_at
    routes['/api/v1/threat-intel/feeds'] = {
      ok: { data: [{ id: 'f1', name: 'abuse.ch URLhaus', is_active: true, last_sync_at: '2026-12-20T00:00:00Z' }], total: 1 },
    }
    routes['/api/v1/admin/watchlist/stats'] = { ok: { total: 120, by_type: {}, hits_today: 8 } }
    renderDashboard(SELF_FETCHING)

    expect(await screen.findByText('17')).toBeTruthy()
    expect(await screen.findByText('host-alpha')).toBeTruthy()
    expect(await screen.findByText('64')).toBeTruthy()
    expect(await screen.findByText('abuse.ch URLhaus')).toBeTruthy()
    // ヒット数は hits_today。登録件数（total=120）ではない
    expect(await screen.findByText('8')).toBeTruthy()
    expect(screen.queryByText('120')).toBeNull()
    expect(screen.queryByText(/取得できませんでした/)).toBeNull()
  })

  it('成功して 0 件なら空の文言を出し、失敗表示にはしない', async () => {
    routes['/api/v1/dashboard/alert-trend'] = { ok: { trend: [] } }
    routes['/api/v1/dashboard/top-endpoints'] = { ok: { endpoints: [] } }
    routes['/api/v1/threat-intel/feeds'] = { ok: { data: [], total: 0 } }
    routes['/api/v1/admin/watchlist/stats'] = { ok: { total: 0, by_type: {}, hits_today: 0 } }
    renderDashboard(['alert_trend', 'top_endpoints', 'threat_feeds', 'watchlist_hits'])

    expect(await screen.findByText('直近 7 日のアラートなし')).toBeTruthy()
    expect(await screen.findByText('直近 7 日にアラートのあったエンドポイントなし')).toBeTruthy()
    expect(await screen.findByText('登録されたフィードなし')).toBeTruthy()
    expect(await screen.findByText('Watchlist Hits Today')).toBeTruthy()
    expect(screen.getByText('0')).toBeTruthy()
    expect(screen.queryByText(/取得できませんでした/)).toBeNull()
  })

  it('Watchlist は管理者以外に 0 を出さない（取得自体をしない）', async () => {
    role = 'analyst'
    renderDashboard(['watchlist_hits'])
    expect(await screen.findByText('Watchlist のヒット数は管理者だけが見られます')).toBeTruthy()
    expect(screen.queryByText('Watchlist Hits Today')).toBeNull()
  })
})

describe('画面本体の取得を使うウィジェット', () => {
  it('incidents の取得に失敗したら「オープンインシデントなし」と出さない', async () => {
    routes['/api/v1/incidents?'] = { fail: true }
    renderDashboard(['incident_list', 'alert_summary'])

    expect(await screen.findByText('インシデントを取得できませんでした')).toBeTruthy()
    expect(screen.queryByText('オープンインシデントなし')).toBeNull()
    // alerts は取れているので、そちらは失敗表示にしない
    expect(screen.queryByText('アラートを取得できませんでした')).toBeNull()
  })

  it('端末とインシデントが失敗したら、まとめた KPI のカードも取れなかったものを名指しする', async () => {
    routes['/api/v1/agents?'] = { fail: true }
    routes['/api/v1/incidents?'] = { fail: true }
    renderDashboard(['quick_stats'])

    expect(await screen.findByText('エージェント・インシデントを取得できませんでした')).toBeTruthy()
  })

  it('成功して 0 件なら従来どおり「オープンインシデントなし」', async () => {
    renderDashboard(['incident_list'])
    expect(await screen.findByText('オープンインシデントなし')).toBeTruthy()
    await waitFor(() => expect(screen.queryByText(/取得できませんでした/)).toBeNull())
  })
})
