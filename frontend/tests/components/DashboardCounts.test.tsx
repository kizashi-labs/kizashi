import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import DashboardPage from '@/app/dashboard/page'

/**
 * **ダッシュボードの件数が、一覧の 1 ページの長さで頭打ちにならないか**
 *
 * 以前は:
 *   - 端末数を `/agents?limit=5&status=online` の配列の長さから出していたので、
 *     何台あっても最大「5/5・オンライン率 100%」、オフラインは常に 0
 *   - 未対応インシデントを `per_page=5` の配列の長さから出していたので最大 5 件
 *   - 重大度別分布は最新 5 件のアラートだけを数えていた
 *
 * 下の偽サーバは status と per_page（と limit）を本物のハンドラと同じように効かせる。
 * 画面がどの引数で取りに行っても、答えは母集団から決まる。
 */

vi.mock('@/lib/edition', () => ({ inEdition: () => true }))

interface Row { id: string; status: string; severity?: number; title?: string }
let agents: Row[] = []
let incidents: Row[] = []
let failing: string[] = []
let complianceScores: { framework: string; score: number }[] = []

const rows = (n: number, status: string, extra: Partial<Row> = {}): Row[] =>
  Array.from({ length: n }, (_, i) => ({ id: `${status}-${extra.severity ?? ''}-${i}`, title: `${status} ${i}`, status, ...extra }))

function page(all: Row[], params: URLSearchParams, match: (r: Row, status: string) => boolean, max: number) {
  const status = params.get('status') ?? ''
  const perPage = Math.min(Number(params.get('per_page') ?? params.get('limit') ?? 20), max)
  const hit = all.filter(r => match(r, status))
  return { data: hit.slice(0, perPage), total: hit.length, page: 1, per_page: perPage }
}

const ALERTS_BY_SEVERITY = { 9: 40, 7: 30, 5: 20, 2: 10 }

// 未解決は 60 + 5 = 65 件・Critical 13 件。うち直近 7 日の発生は 40 件・Critical 0 件。
const ALERT_CELLS = [
  { status: 'open', severity: 9, count: 11, old: true },
  { status: 'investigating', severity: 10, count: 2, old: true },
  { status: 'open', severity: 7, count: 9, old: true },
  { status: 'open', severity: 5, count: 40, old: false },
  { status: 'investigating', severity: 2, count: 3, old: true },
  { status: 'resolved', severity: 9, count: 9, old: false },
]

// alerts_aggregate_handler.go と同じく、status は完全一致、from は発生時刻で絞る。
function aggregate(params: URLSearchParams) {
  const status = params.get('status')
  const cells = ALERT_CELLS
    .filter(c => (!status || c.status === status) && !(params.get('from') && c.old))
    .map(({ status, severity, count }) => ({ status, severity, count }))
  return { total: cells.reduce((n, c) => n + c.count, 0), by_severity: {}, by_status: {}, cells }
}

function serve(path: string): unknown {
  const url = new URL(path, 'http://x')
  if (failing.some(f => path.startsWith(f))) throw new Error('HTTP 500')
  switch (url.pathname) {
    case '/api/v1/agents':
      return page(agents, url.searchParams, (r, s) => (s ? r.status === s : r.status !== 'deleted'), 1000)
    case '/api/v1/incidents':
    case '/api/v1/admin/incidents':
      return page(incidents, url.searchParams, (r, s) =>
        s === 'active' ? !['resolved', 'closed'].includes(r.status) : !s || r.status === s, 200)
    case '/api/v1/alerts':
      return page(rows(100, 'open', { severity: 9 }), url.searchParams, () => true, 100)
    case '/api/v1/alerts/stats':
      return { total: 100, open: 60, investigating: 5, today_count: 3, by_severity: ALERTS_BY_SEVERITY }
    case '/api/v1/alerts/aggregate':
      return aggregate(url.searchParams)
    case '/api/v1/soc-metrics/summary':
      return { mttd_hours: 1, mttr_hours: 2, total_alerts: 49, open_alerts: 40, false_positive_rate: 0 }
    // 期間は直近 7 日（dashboard_stats_handler.go の DetectionRate）
    case '/api/v1/dashboard/detection-rate':
      return { resolution_rate: 64, avg_resolution_hours: 1, open_critical: 0 }
    case '/api/v1/dashboard/preferences':
      return { widgets: [] }
    case '/api/v1/compliance/scores':
      return { data: complianceScores }
    // 一覧は 200 件で切れ、件数は counts が言う（soc_queue_handler.go の WorkQueue）。
    case '/api/v1/soc/work-queue':
      return { urgent: Array(200).fill({}), today: [], week: [], counts: { urgent: 230, today: 126, week: 49 }, total: 405 }
  }
  throw new Error('HTTP 404')
}

vi.mock('@/lib/api', () => ({
  apiFetch: vi.fn(async (path: string) => serve(path)),
  apiFetchList: vi.fn(async (path: string) => {
    const res = serve(path) as { data?: unknown[] }
    return res.data ?? []
  }),
}))
vi.mock('@/lib/auth', () => ({
  useCanWrite: () => false,
  useAuth: () => ({ user: { role: 'admin' } }),
}))
vi.mock('next/link', () => ({
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }) }))
// jsdom では大きさが 0 で棒も扇も描かれない。渡されたデータを文字で出す。
vi.mock('recharts', () => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <div>{children}</div>
  const Null = () => null
  return {
    ResponsiveContainer: Pass, PieChart: Pass,
    BarChart: ({ data }: { data: { name: string; count: number }[] }) => (
      <div data-testid="bars">{data.map(d => `${d.name}=${d.count}`).join(' ')}</div>
    ),
    Pie: ({ data }: { data: { name: string; value: number }[] }) => (
      <div data-testid="pie">{data.map(d => `${d.name}=${d.value}`).join(' ')}</div>
    ),
    Bar: Null, Cell: Null, XAxis: Null, YAxis: Null, CartesianGrid: Null, Tooltip: Null, Legend: Null,
  }
})

function renderDashboard(widgets: string[]) {
  localStorage.setItem('dashboard_widgets', JSON.stringify(widgets))
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(<QueryClientProvider client={qc}><DashboardPage /></QueryClientProvider>)
  return qc
}

/** KPI カード（リンク 1 枚）を見出しで引く。 */
async function tile(label: string) {
  const el = (await screen.findByText(label)).closest('a')
  if (!el) throw new Error(`${label} のカードがありません`)
  return within(el)
}

beforeEach(() => {
  localStorage.clear()
  failing = []
  complianceScores = []
  // 生きている端末は 7 + 3 + 1 + 1 = 12 台。30 日以上未確認と削除済みは母数に入れない。
  agents = [
    ...rows(7, 'online'), ...rows(3, 'offline'), ...rows(1, 'isolated'), ...rows(1, 'error'),
    ...rows(4, 'inactive'), ...rows(2, 'deleted'),
  ]
  // Critical は先頭 5 件の外にもある。
  incidents = [
    ...rows(6, 'open', { severity: 5 }), ...rows(2, 'open', { severity: 9 }),
    ...rows(3, 'investigating', { severity: 7 }), ...rows(5, 'closed', { severity: 9 }),
  ]
})

describe('ダッシュボードの件数', () => {
  it('クイック統計は、端末 6 台以上・オフライン混在・未対応 6 件以上でも総数を出す', async () => {
    renderDashboard(['quick_stats'])

    const agent = await tile('エージェント')
    expect(await agent.findByText('7/12')).toBeTruthy()
    expect(agent.getByText('オンライン率 58%')).toBeTruthy()

    const inc = await tile('オープンインシデント')
    expect(inc.getByText('8')).toBeTruthy()
    expect(inc.getByText('うち Critical 2件')).toBeTruthy()

    // 未対応アラートは直近 7 日で切らない（切ると 40 件・Critical 0 件になる）。解決済みは入れない
    const alert = await tile('未対応アラート')
    expect(await alert.findByText('65')).toBeTruthy()
    expect(await alert.findByText('うち Critical 13件')).toBeTruthy()
  })

  it('未解決クリティカルは、直近 7 日より古いものも数える', async () => {
    renderDashboard(['detection_rate'])
    const label = await screen.findByText('未解決クリティカル（全期間）')
    await waitFor(() => expect(label.previousElementSibling?.textContent).toBe('13'))
  })

  it('エージェント状態は、オフラインとその他を数える', async () => {
    renderDashboard(['agent_status', 'agent_stats'])
    expect((await screen.findByTestId('pie')).textContent).toBe('オンライン=7 オフライン=3 その他=2')
    expect(screen.getByText('/ 12 オンライン')).toBeTruthy()
    const row = (label: string) => screen.getByText(label).parentElement?.textContent
    expect(row('オンライン')).toBe('オンライン7')
    expect(row('オフライン')).toBe('オフライン3')
    expect(row('その他')).toBe('その他2')
  })

  it('インシデントの部品は総数を出し、一覧は 5 件のまま', async () => {
    renderDashboard(['active_incidents_count'])
    expect((await screen.findByText('open incidents')).previousElementSibling?.textContent).toBe('8')
  })

  it('オープンインシデントの一覧は 5 件まで', async () => {
    renderDashboard(['incident_list'])
    expect(await screen.findAllByText(/^open \d$/)).toHaveLength(5)
  })

  it('アクティブインシデントは調査中も数える', async () => {
    renderDashboard(['active_incidents'])
    expect((await screen.findByText('件アクティブ')).previousElementSibling?.textContent).toBe('11')
  })

  it('重大度別分布は、最新 5 件ではなく全件を数える', async () => {
    renderDashboard(['severity_chart'])
    expect((await screen.findByTestId('bars')).textContent)
      .toBe('低 (1-4)=10 中 (5-6)=20 高 (7-8)=30 クリティカル (9-10)=40')
  })

  it('未対応が 1 回で取れる上限を超えたら、Critical は「以上」と書く', async () => {
    incidents = [...rows(3, 'open', { severity: 9 }), ...rows(250, 'open', { severity: 5 })]
    renderDashboard(['quick_stats'])
    const inc = await tile('オープンインシデント')
    expect(inc.getByText('253')).toBeTruthy()
    expect(inc.getByText('うち Critical 3件以上')).toBeTruthy()
  })
})

describe('SOC ワークキューとセキュリティスコア', () => {
  it('ワークキューは、一覧に載る 200 件ではなく総数を出す', async () => {
    renderDashboard(['soc_queue_summary'])
    expect((await screen.findByText('緊急')).previousElementSibling?.textContent).toBe('230')
    expect(screen.getByText('今日中').previousElementSibling?.textContent).toBe('126')
    expect(screen.getByText('今週中').previousElementSibling?.textContent).toBe('49')
  })

  const score = () => screen.getAllByText('セキュリティスコア').find(e => e.tagName === 'P' && e.previousElementSibling)?.previousElementSibling?.textContent
  it('スコアが 1 件も無いときは「0・危険」ではなく「未計測」', async () => {
    renderDashboard(['security_score'])
    expect(await screen.findByText('未計測')).toBeTruthy()
    expect(score()).toBe('—')
    expect(screen.queryByText('危険')).toBeNull()
  })

  it('本当に 0 点なら「0・危険」のまま', async () => {
    complianceScores = [{ framework: 'nist', score: 0 }]
    renderDashboard(['security_score'])
    expect(await screen.findByText('危険')).toBeTruthy()
    expect(score()).toBe('0')
  })
})

describe('件数が取れなかったとき', () => {
  it('状態別の台数が 1 つでも取れなければ、100% や 0 台を出さない', async () => {
    failing = ['/api/v1/agents?per_page=1&status=offline']
    renderDashboard(['quick_stats', 'agent_status', 'agent_stats'])
    expect(await screen.findAllByText('エージェントを取得できませんでした')).toHaveLength(3)
    expect(screen.queryByText(/オンライン率/)).toBeNull()
  })

  it('片方の状態の集計だけ取れなくても、少ない件数や 0 を出さない', async () => {
    failing = ['/api/v1/alerts/aggregate?status=investigating']
    renderDashboard(['quick_stats', 'detection_rate'])
    const alert = await tile('未対応アラート')
    expect(await alert.findByText('件数を取得できませんでした')).toBeTruthy()
    expect(alert.getByText('—')).toBeTruthy()
    const label = await screen.findByText('未解決クリティカルを取得できませんでした')
    expect(label.previousElementSibling?.textContent).toBe('—')
  })

  it('アラートの集計が取れなければ「—」と失敗の文言を出し、5 件と書かない', async () => {
    failing = ['/api/v1/alerts/aggregate', '/api/v1/alerts/stats']
    renderDashboard(['quick_stats', 'severity_chart'])
    const alert = await tile('未対応アラート')
    expect(await alert.findByText('件数を取得できませんでした')).toBeTruthy()
    expect(alert.getByText('—')).toBeTruthy()
    expect(await screen.findByText('重大度別の件数を取得できませんでした')).toBeTruthy()
  })

  it('アクティブインシデントが取れなければ「なし」と書かない', async () => {
    failing = ['/api/v1/incidents?status=active']
    renderDashboard(['active_incidents'])
    expect(await screen.findByText('アクティブインシデントを取得できませんでした')).toBeTruthy()
    expect(screen.queryByText('アクティブインシデントなし')).toBeNull()
  })

  it('端末が 1 台も無いときは、オンライン率 0% ではなく「登録された端末なし」', async () => {
    agents = []
    const qc = renderDashboard(['quick_stats'])
    const agent = await tile('エージェント')
    expect(await agent.findByText('登録された端末なし')).toBeTruthy()
    await waitFor(() => expect(qc.isFetching()).toBe(0))
    expect(screen.queryByText('オンライン率 0%')).toBeNull()
  })
})
