import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { EnrollmentTokenList, type EnrollmentTokenRow } from '@/components/EnrollmentTokens'

/**
 * **失効させた行が、押した瞬間に消えて「失効したのか分からない」ことが無いか。**
 *
 * 既定の一覧は有効なトークンだけなので、失効させるとサーバの一覧から外れる。
 * 2026-10-13 の実機確認で「押したら状態が変わったか分からないまま行が消えた」と
 * 指摘された。この画面で失効させた行は「失効」のまま残り、知らせが出ること。
 */

const ACTIVE: EnrollmentTokenRow = {
  id: 'tok-1', label: 'lab-pc', created_by: 'op', created_at: '2026-10-13T07:04:12Z',
  expires_at: '2026-10-13T08:04:12Z', max_uses: 1, use_count: 0, status: 'active',
}

let listed: EnrollmentTokenRow[] = []
let listedAll: EnrollmentTokenRow[] = []
const calls: string[] = []

vi.mock('@/lib/api', () => ({
  apiFetch: vi.fn((path: string, init?: { method?: string }) => {
    calls.push(`${init?.method ?? 'GET'} ${path}`)
    if (init?.method === 'POST') {
      // サーバでは失効し、既定の一覧から外れる。
      listed = listed.filter(r => !path.includes(r.id))
      listedAll = listedAll.map(r => (path.includes(r.id) ? { ...r, status: 'revoked' as const } : r))
      return Promise.resolve({ message: '登録トークンを失効しました' })
    }
    return Promise.resolve({ data: path.includes('all=true') ? listedAll : listed })
  }),
}))

function renderList() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <EnrollmentTokenList />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  listed = [ACTIVE]
  listedAll = [ACTIVE]
  calls.length = 0
  vi.spyOn(window, 'confirm').mockReturnValue(true)
})

describe('EnrollmentTokenList の失効', () => {
  it('失効させた行は消えずに「失効」と表示され、知らせが出る', async () => {
    renderList()
    fireEvent.click(await screen.findByRole('button', { name: /失効/ }))

    await waitFor(() => expect(calls).toContain('POST /api/v1/settings/enrollment-tokens/tok-1/revoke'))
    // サーバの一覧を読み直した後でも、行は残っている。
    await waitFor(() => expect(calls.filter(c => c.startsWith('GET')).length).toBeGreaterThanOrEqual(2))
    expect(screen.getByText('lab-pc')).toBeTruthy()
    const row = screen.getByText('lab-pc').closest('tr')!
    expect(row.textContent).toContain('失効')
    // 失効済みの行には、もう失効ボタンを出さない。
    expect(screen.queryByRole('button', { name: /失効/ })).toBeNull()
    expect(screen.getByRole('status').textContent).toContain('「lab-pc」を失効しました')
  })

  it('「失効も表示」にしても同じ行を二重に出さない', async () => {
    renderList()
    fireEvent.click(await screen.findByRole('button', { name: /失効/ }))
    await screen.findByRole('status')
    fireEvent.click(screen.getByRole('checkbox'))
    await waitFor(() => expect(calls).toContain('GET /api/v1/settings/enrollment-tokens?all=true'))
    await waitFor(() => expect(screen.getAllByText('lab-pc')).toHaveLength(1))
  })

  it('取り消したら（確認で「キャンセル」）失効させない', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderList()
    fireEvent.click(await screen.findByRole('button', { name: /失効/ }))
    expect(calls.some(c => c.startsWith('POST'))).toBe(false)
    expect(screen.queryByRole('status')).toBeNull()
  })
})
