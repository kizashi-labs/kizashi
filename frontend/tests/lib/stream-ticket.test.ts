import { describe, it, expect, vi, beforeEach } from 'vitest'
import { openTicketedEventSource } from '@/lib/api'

// 台帳 P1-28: ヘッダを付けられない接続は、ログインのトークン（JWT）を URL に載せず、
// 使い捨てのチケットを取ってから開く。チケットが取れなければ開かない。
type MES = { instance: { url: string } | null }
const mes = () => (global as unknown as { MockEventSource: MES }).MockEventSource
const flush = () => new Promise((r) => setTimeout(r, 0))

describe('openTicketedEventSource', () => {
  beforeEach(() => {
    mes().instance = null
    localStorage.setItem('edr_token', 'header.jwt.value')
  })

  it('チケットを取ってから、チケット付きの URL で開く（JWT は URL に載せない）', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ticket: 'abc123', expires_in: 30 }), { status: 200 }),
    )
    global.fetch = fetchMock as unknown as typeof fetch
    const setup = vi.fn()

    openTicketedEventSource('/ws/alerts', setup)
    expect(mes().instance).toBeNull() // チケットが届く前は開かない
    await flush()
    await flush()

    expect(fetchMock).toHaveBeenCalledWith('/api/v1/auth/ws-ticket', expect.objectContaining({ method: 'POST' }))
    expect(mes().instance?.url).toBe('/ws/alerts?ticket=abc123')
    expect(mes().instance?.url).not.toContain('header.jwt.value')
    expect(setup).toHaveBeenCalledTimes(1)
  })

  it('チケットが取れなければ開かない（以前の ?token= には戻らない）', async () => {
    global.fetch = vi.fn().mockResolvedValue(new Response('{}', { status: 503 })) as unknown as typeof fetch
    openTicketedEventSource('/ws/alerts', vi.fn())
    await flush()
    await flush()
    expect(mes().instance).toBeNull()
  })

  it('チケットが届く前に閉じたら開かない', async () => {
    global.fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ticket: 'late' }), { status: 200 }),
    ) as unknown as typeof fetch
    const stop = openTicketedEventSource('/ws/alerts', vi.fn())
    stop()
    await flush()
    await flush()
    expect(mes().instance).toBeNull()
  })
})
