import { describe, it, expect, afterEach, vi, beforeEach } from 'vitest'
import { render, screen, cleanup, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { NotificationCenter } from '@/components/notifications/NotificationCenter'

// ヘッダーの通知ベルは全画面に出ます。
//
// 以前ここは USE_MOCK を見ておらず、APIが落ちたときも、正常に0件を返した
// ときも作り物に切り替わっていました。出ていたのは
//
//   Critical: Mimikatz Detected — WORKSTATION-04 で認証情報の窃取をブロック
//   Agent Offline — agent-linux-02 が12分前からオフライン
//   New Incident Created — Lateral Movement Campaign, HIGH, 3端末
//
// の5件です。存在しない端末の、起きていない検知が、どのテナントのどの画面
// でも同じ内容で出ます。そして未読0件は「取得できなかった」でも
// 「デモを見せるべき」でもありません。
//
// テストでは NEXT_PUBLIC_USE_MOCK が未設定なので USE_MOCK は false です。
// つまりここで確かめているのは本番と同じ経路です。

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))

const MOCK_TEXT = 'Mimikatz'

afterEach(cleanup)
beforeEach(() => {
  vi.restoreAllMocks()
  localStorage.clear()
})

function wrap(fetchImpl: typeof fetch) {
  vi.stubGlobal('fetch', fetchImpl)
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <NotificationCenter />
    </QueryClientProvider>
  )
}

const ok = (body: unknown) =>
  Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) } as Response)

const unread = (items: unknown[], count = items.length) =>
  ok({ count, urgent_alerts: count, new_incidents: 0, items })

const realAlert = {
  id: 'alert:a1',
  kind: 'alert',
  type: 'alert_critical',
  title: '本物のアラート',
  message: 'サーバから来ました',
  severity: 10,
  created_at: new Date().toISOString(),
  link: '/alerts/a1',
}

describe('ヘッダーの通知ベル', () => {
  it('取得できなかったときに作り物を出さない', async () => {
    wrap((() => Promise.reject(new Error('down'))) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))

    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    expect(screen.getByRole('alert').textContent).toContain('通知を取得できませんでした')
    expect(screen.queryByText(new RegExp(MOCK_TEXT))).toBeNull()
  })

  it('取得できなかったことと、0件であることを言い分ける', async () => {
    wrap((() => Promise.reject(new Error('down'))) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))

    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('未読が0件なのではありません')
    expect(screen.queryByText('通知はありません')).toBeNull()
  })

  it('本当に0件のときは0件と言う', async () => {
    wrap((() => unread([])) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))

    await waitFor(() => expect(screen.getByText('通知はありません')).toBeTruthy())
    expect(screen.queryByText(new RegExp(MOCK_TEXT))).toBeNull()
    expect(screen.queryByText('通知を取得できませんでした')).toBeNull()
  })

  it('サーバが返した通知はそのまま出す', async () => {
    wrap((() => unread([realAlert])) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))

    await waitFor(() => expect(screen.getByText('本物のアラート')).toBeTruthy())
    expect(screen.queryByText(new RegExp(MOCK_TEXT))).toBeNull()
  })

  // 以前のサーバは件数だけを返しており、`apiFetchList` がそれを黙って [] に
  // していた（重大な警報があってもベルは「通知はありません」）。項目の無い
  // 応答を 0 件と言わないこと。
  it('件数だけの応答を「通知はありません」と言わない', async () => {
    wrap((() => ok({ count: 3, urgent_alerts: 3, new_incidents: 0 })) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))

    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    expect(screen.queryByText('通知はありません')).toBeNull()
  })

  // 既読の経路はサーバに無い（以前は 404 を黙って捨てていた）。既読はブラウザに
  // だけ覚え、サーバには何も送らないこと。そしてそう書いてあること。
  it('既読はブラウザにだけ保存し、サーバへは送らない', async () => {
    const calls: Array<{ url: string; method: string }> = []
    wrap(((url: string, init?: RequestInit) => {
      calls.push({ url: String(url), method: init?.method ?? 'GET' })
      return unread([realAlert])
    }) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))
    await waitFor(() => expect(screen.getByText('1 件未読')).toBeTruthy())

    await userEvent.click(screen.getByText('すべて既読'))

    expect(screen.queryByText('1 件未読')).toBeNull()
    expect(calls.filter(c => c.method !== 'GET')).toEqual([])
    const stored = Object.keys(localStorage)
      .filter(k => k.startsWith('edr_notifications_read:'))
      .map(k => localStorage.getItem(k))
    expect(stored.join()).toContain('alert:a1')
    expect(screen.getByText(/既読はこのブラウザにだけ保存されます/)).toBeTruthy()
  })

  // 別のタブが後から保存した既読を、このタブの保存が上書きで消さないこと。
  it('別のタブで保存された既読を消さない', async () => {
    wrap((() => unread([realAlert])) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))
    await waitFor(() => expect(screen.getByText('1 件未読')).toBeTruthy())

    // このタブが開いた後に、別のタブが incident:i9 を既読にした
    localStorage.setItem('edr_notifications_read:anon', JSON.stringify(['incident:i9']))

    await userEvent.click(screen.getByText('すべて既読'))
    const saved = JSON.parse(localStorage.getItem('edr_notifications_read:anon') || '[]')
    expect(saved).toContain('incident:i9')
    expect(saved).toContain('alert:a1')
  })

  it('表示しきれない件数を「ほか N 件」と言う', async () => {
    wrap((() => unread([realAlert], 30)) as unknown as typeof fetch)
    await userEvent.click(screen.getByRole('button', { name: /通知|notification/i }))

    await waitFor(() => expect(screen.getByText(/ほか 29 件/)).toBeTruthy())
  })
})
