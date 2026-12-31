import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import EndpointsPage from '@/app/endpoints/page'

/**
 * **端末一覧の状態別の台数が、取得した行の数（最大 200）にならないか**
 *
 * 以前は一覧の行を数えていたので、201 台目から内訳が総数に足りず、検索や状態で絞ると
 * 内訳だけが減った。偽サーバは os・status・per_page を本物（agents_handler.go の List）と
 * 同じように効かせ、画面がどう取りに行っても答えが母集団から決まるようにしている。
 */

interface Row { id: string; hostname: string; status: string; os_type: string; ip_addresses: string[] }
const rows = (n: number, status: string, os_type = 'linux'): Row[] =>
  Array.from({ length: n }, (_, i) => ({ id: `${status}-${os_type}-${i}`, hostname: `${status}-${os_type}-${i}`, status, os_type, ip_addresses: [] }))
let agents: Row[] = []
let failing = (_: URLSearchParams) => false

vi.mock('@/lib/api', () => ({
  apiFetch: vi.fn(async (path: string) => {
    const url = new URL(path, 'http://x')
    if (url.pathname !== '/api/v1/agents') return { data: [], agents: [], total: 0 }
    const p = url.searchParams
    if (failing(p)) throw new Error('HTTP 500')
    const hit = agents.filter(a =>
      (p.get('status') ? a.status === p.get('status') : a.status !== 'deleted') && (!p.get('os') || a.os_type === p.get('os')))
    const perPage = Math.min(Number(p.get('per_page') ?? 20), 1000)
    return { data: hit.slice(0, perPage), total: hit.length, page: 1, per_page: perPage }
  }),
}))
vi.mock('@/lib/auth', () => ({ useCanWrite: () => false, useAuth: () => ({ user: { role: 'admin' } }) }))
vi.mock('@/lib/usePlan', () => ({ usePlan: () => ({ plan: 'professional' }) }))
vi.mock('next/link', () => ({
  default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a>,
}))
vi.mock('next/navigation', () => ({ useSearchParams: () => new URLSearchParams() }))

const card = (label: string) =>
  screen.getAllByText(label).find(e => e.tagName === 'P')?.nextElementSibling?.textContent
const cards = () => ['総数', 'オンライン', 'オフライン', '隔離中', '非アクティブ'].map(card).join(' ')

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(<QueryClientProvider client={qc}><EndpointsPage /></QueryClientProvider>)
  return qc
}

beforeEach(() => {
  failing = () => false
  agents = [
    ...rows(210, 'online'), ...rows(30, 'offline'), ...rows(5, 'offline', 'windows'),
    ...rows(3, 'isolated'), ...rows(2, 'inactive'), ...rows(9, 'deleted'),
  ]
})

describe('端末一覧の台数', () => {
  it('200 台を超えても、状態別の総数を出す。一覧が一部だけなことも言う', async () => {
    renderPage()
    await waitFor(() => expect(cards()).toBe('250 210 35 3 2'))
    expect(screen.getByText(/250台 · オンライン 210台 · 隔離中 3台/)).toBeTruthy()
    expect(await screen.findByText(/250台のうち200台を一覧に出しています/)).toBeTruthy()
  })

  it('検索と状態の絞り込みでは内訳が変わらず、OS の絞り込みでは変わる', async () => {
    const qc = renderPage()
    await waitFor(() => expect(cards()).toBe('250 210 35 3 2'))
    fireEvent.input(screen.getByPlaceholderText('ホスト名・IPアドレスで検索...'), { target: { value: 'online-linux-7' } })
    fireEvent.change(screen.getByDisplayValue('ステータス: すべて'), { target: { value: 'online' } })
    await waitFor(() => expect(qc.isFetching()).toBe(0))
    expect(cards()).toBe('250 210 35 3 2')
    fireEvent.change(screen.getByDisplayValue('OS: すべて'), { target: { value: 'windows' } })
    await waitFor(() => expect(cards()).toBe('5 0 5 0 0'))
  })

  it('台数が 1 つでも取れなければ「—」にし、0 台と言わない', async () => {
    failing = p => p.get('status') === 'offline'
    renderPage()
    expect(await screen.findByText(/エンドポイントの台数/)).toBeTruthy()
    expect(cards()).toBe('— — — — —')
  })
})
