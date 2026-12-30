import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import HelpPage from '@/app/help/page'

const contact = { support_email: '', sales_email: '' }
let contactFails = false

// 公開版にはチケットの画面が無い（overlay で null）。両方の形を見る。
const tickets = vi.hoisted(() => ({ path: '/support' as string | null }))
vi.mock('@/lib/supportTickets', () => ({
  get SUPPORT_TICKETS_PATH() {
    return tickets.path
  },
}))

vi.mock('@/lib/api', async (orig) => ({
  ...(await orig<typeof import('@/lib/api')>()),
  apiFetch: vi.fn(async (path: string) => {
    if (path !== '/api/v1/contact') return {}
    if (contactFails) throw new Error('boom')
    return contact
  }),
}))

const mails = () =>
  Array.from(document.querySelectorAll('a[href^="mailto:"]')).map((a) => a.getAttribute('href'))

const renderHelp = () =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <HelpPage />
    </QueryClientProvider>,
  )

describe('ヘルプの問い合わせ先', () => {
  beforeEach(() => {
    contact.support_email = ''
    contact.sales_email = ''
    contactFails = false
    tickets.path = '/support'
  })

  it('設定した宛先を出す', async () => {
    contact.support_email = 'help@kizashi.example'
    contact.sales_email = 'sales@kizashi.example'
    renderHelp()
    await waitFor(() => expect(mails()).toEqual(['mailto:help@kizashi.example']))
  })

  it('未設定なら宛先を出さず、代わりの案内を出す', async () => {
    renderHelp()
    expect(await screen.findByRole('link', { name: 'サポートチケット' })).toHaveAttribute('href', '/support')
    expect(mails()).toEqual([])
  })

  it('チケットの画面が無い版では、そこへ案内しない', async () => {
    tickets.path = null
    renderHelp()
    expect(await screen.findByText(/この環境の管理者へご連絡ください/)).toBeInTheDocument()
    expect(document.querySelector('a[href="/support"]')).toBeNull()
    expect(screen.queryByText(/サポートチケット/)).toBeNull()
  })

  it('取れなかったときも、仮の宛先を出さない', async () => {
    contactFails = true
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    renderHelp()
    await waitFor(() => expect(warn).toHaveBeenCalled())
    expect(mails()).toEqual([])
    warn.mockRestore()
  })
})
