import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { apiFetch } from '@/lib/api'

// window.location のモック（401 時のリダイレクト用）
const mockLocationAssign = vi.fn()
Object.defineProperty(window, 'location', {
  value: {
    href: '',
    assign: mockLocationAssign,
  },
  writable: true,
})

describe('apiFetch', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    // fetch をリセット
    vi.mocked(global.fetch).mockReset()
  })

  afterEach(() => {
    localStorage.clear()
  })

  it('正常な JSON レスポンスを返すこと', async () => {
    const mockData = { id: 1, name: 'test' }
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify(mockData), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    const result = await apiFetch<typeof mockData>('/api/v1/test')
    expect(result).toEqual(mockData)
  })

  // 削除は 204 を返す口が多い。ここで落ちると、消えているのに画面が「反映されていません」と言う。
  it('本文の無い 204 を成功として扱うこと', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(new Response(null, { status: 204 }))
    await expect(apiFetch('/api/v1/test/1', { method: 'DELETE' })).resolves.toBeUndefined()
  })

  it('200 で本文が壊れているときは、これまでどおり失敗にすること', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(new Response('', { status: 200 }))
    await expect(apiFetch('/api/v1/test')).rejects.toThrow()
  })

  it('401 で throw すること (Unauthorized)', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'Unauthorized' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await expect(apiFetch('/api/v1/protected')).rejects.toThrow('認証が必要です')
  })

  it('401 時に localStorage の edr_token と edr_user が削除されること', async () => {
    localStorage.setItem('edr_token', 'test-token')
    localStorage.setItem('edr_user', JSON.stringify({ id: '1', email: 'test@test.com' }))

    // 元の要求も refresh も 401（refresh が断られたらログアウト）
    vi.mocked(global.fetch).mockImplementation(async () =>
      new Response(JSON.stringify({ error: 'Unauthorized' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await expect(apiFetch('/api/v1/protected')).rejects.toThrow('認証が必要です')

    expect(localStorage.getItem('edr_token')).toBeNull()
    expect(localStorage.getItem('edr_user')).toBeNull()
  })

  it('Authorization ヘッダーが付与されること', async () => {
    const token = 'my-bearer-token'
    localStorage.setItem('edr_token', token)

    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await apiFetch('/api/v1/test')

    expect(vi.mocked(global.fetch)).toHaveBeenCalledOnce()
    const [, options] = vi.mocked(global.fetch).mock.calls[0]
    expect((options as RequestInit).headers).toMatchObject({
      Authorization: `Bearer ${token}`,
    })
  })

  it('トークンがない場合に Authorization ヘッダーが付与されないこと', async () => {
    // localStorage にトークンなし
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await apiFetch('/api/v1/test')

    const [, options] = vi.mocked(global.fetch).mock.calls[0]
    expect((options as RequestInit & { headers: Record<string, string> }).headers).not.toHaveProperty('Authorization')
  })

  it('エラーレスポンスの error フィールドをメッセージとして使用すること', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'Resource not found' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await expect(apiFetch('/api/v1/missing')).rejects.toThrow('Resource not found')
  })

  it('error フィールドがない場合は HTTP ステータスコードをメッセージとして使用すること', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify({}), {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await expect(apiFetch('/api/v1/error')).rejects.toThrow('HTTP 500')
  })

  it('Content-Type: application/json ヘッダーが常に付与されること', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await apiFetch('/api/v1/test')

    const [, options] = vi.mocked(global.fetch).mock.calls[0]
    expect((options as RequestInit).headers).toMatchObject({
      'Content-Type': 'application/json',
    })
  })

  it('呼び出し元から渡した options が fetch に引き渡されること', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    )

    await apiFetch('/api/v1/test', {
      method: 'POST',
      body: JSON.stringify({ key: 'value' }),
    })

    const [url, options] = vi.mocked(global.fetch).mock.calls[0]
    expect(url).toBe('/api/v1/test')
    expect((options as RequestInit).method).toBe('POST')
    expect((options as RequestInit).body).toBe(JSON.stringify({ key: 'value' }))
  })

  it('エラーレスポンスのボディが JSON でない場合に HTTP ステータスコードをメッセージとして使用すること', async () => {
    vi.mocked(global.fetch).mockResolvedValueOnce(
      new Response('Internal Server Error', {
        status: 503,
        headers: { 'Content-Type': 'text/plain' },
      })
    )

    await expect(apiFetch('/api/v1/error')).rejects.toThrow('HTTP 503')
  })
})

// ── 401 とセッションの更新 ───────────────────────────────────────
//
// 以前は 401 を受けると何であってもログアウトしていた。MFA のコードや
// パスワードの打ち間違い（これも 401）でログイン画面へ飛ばされ、
// /auth/refresh は呼ぶ所が無かった。サーバの契約は lib/api.ts の注記のとおり
// （期限切れは更新できない・1 本のトークンで 1 回だけ・古いトークンは失効）。

let jti = 0
/** 署名は見ないので、本文だけ正しい JWT を作る。exp は「今から何秒後」。 */
function makeJwt(expInSec: number, extra: Record<string, unknown> = {}): string {
  const b64 = (o: unknown) =>
    btoa(JSON.stringify(o)).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')
  const payload = { exp: Math.floor(Date.now() / 1000) + expInSec, jti: `t${++jti}`, role: 'admin', ...extra }
  return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.sig`
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })

function authOf(init: unknown): string | undefined {
  return ((init as RequestInit)?.headers as Record<string, string> | undefined)?.Authorization
}

const REFRESH = '/api/v1/auth/refresh'
const refreshCalls = () => vi.mocked(global.fetch).mock.calls.filter(([u]) => u === REFRESH)

describe('apiFetch の 401 とセッションの更新', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    localStorage.clear()
    vi.mocked(global.fetch).mockReset()
    window.location.href = ''
  })

  it('期限内のトークンの 401 は、1 度だけ refresh して元の要求をやり直す', async () => {
    const old = makeJwt(3 * 3600)
    const fresh = makeJwt(24 * 3600)
    localStorage.setItem('edr_token', old)
    localStorage.setItem('edr_user', '{}')
    const reissued = vi.fn()
    window.addEventListener('edr-token-reissued', reissued)

    vi.mocked(global.fetch).mockImplementation(async (url, init) => {
      if (url === REFRESH) {
        expect(authOf(init)).toBe(`Bearer ${old}`)
        return json(200, { token: fresh, expires_in: 86400 })
      }
      return authOf(init) === `Bearer ${fresh}` ? json(200, { ok: true }) : json(401, { error: 'expired' })
    })

    await expect(apiFetch('/api/v1/alerts')).resolves.toEqual({ ok: true })
    expect(localStorage.getItem('edr_token')).toBe(fresh)
    expect(localStorage.getItem('edr_user')).toBe('{}')
    expect(window.location.href).toBe('')
    expect(reissued).toHaveBeenCalledOnce()
    expect(refreshCalls()).toHaveLength(1)
    window.removeEventListener('edr-token-reissued', reissued)
  })

  it('refresh も断られたらログアウトする', async () => {
    localStorage.setItem('edr_token', makeJwt(3 * 3600))
    localStorage.setItem('edr_user', '{}')
    vi.mocked(global.fetch).mockImplementation(async (url) =>
      url === REFRESH
        ? json(401, { error: 'トークンは無効化されています。再ログインしてください' })
        : json(401, { error: 'revoked' }),
    )

    await expect(apiFetch('/api/v1/alerts')).rejects.toThrow('認証が必要です')
    expect(localStorage.getItem('edr_token')).toBeNull()
    expect(localStorage.getItem('edr_user')).toBeNull()
    expect(window.location.href).toBe('/login')
    expect(refreshCalls()).toHaveLength(1)
  })

  it('期限切れのトークンは refresh を呼ばずにログアウトする（サーバが必ず断るため）', async () => {
    localStorage.setItem('edr_token', makeJwt(-60))
    vi.mocked(global.fetch).mockResolvedValue(json(401, { error: 'expired' }))

    await expect(apiFetch('/api/v1/alerts')).rejects.toThrow('認証が必要です')
    expect(refreshCalls()).toHaveLength(0)
    expect(window.location.href).toBe('/login')
  })

  it('同時に何本 401 を受けても refresh は 1 本にまとめ、全部やり直す', async () => {
    const old = makeJwt(3 * 3600)
    const fresh = makeJwt(24 * 3600)
    localStorage.setItem('edr_token', old)
    let release: () => void = () => {}
    const gate = new Promise<void>((r) => { release = r })

    vi.mocked(global.fetch).mockImplementation(async (url, init) => {
      if (url === REFRESH) {
        await gate // 全部の 401 が出揃ってから返す
        return json(200, { token: fresh })
      }
      return authOf(init) === `Bearer ${fresh}` ? json(200, { url }) : json(401, { error: 'expired' })
    })

    const all = Promise.all(['/a', '/b', '/c'].map((p) => apiFetch(`/api/v1${p}`)))
    await new Promise((r) => setTimeout(r, 0))
    release()
    await expect(all).resolves.toEqual([{ url: '/api/v1/a' }, { url: '/api/v1/b' }, { url: '/api/v1/c' }])
    expect(refreshCalls()).toHaveLength(1)
    expect(window.location.href).toBe('')
  })

  it('期限が近いトークンは、要求の前に替えてから送る（同時に来ても 1 本）', async () => {
    const old = makeJwt(10 * 60) // 残り 10 分
    const fresh = makeJwt(24 * 3600)
    localStorage.setItem('edr_token', old)
    const sentWith: Array<string | undefined> = []
    vi.mocked(global.fetch).mockImplementation(async (url, init) => {
      if (url === REFRESH) return json(200, { token: fresh })
      sentWith.push(authOf(init))
      return json(200, { ok: true })
    })

    await Promise.all([apiFetch('/api/v1/x'), apiFetch('/api/v1/y')])
    expect(refreshCalls()).toHaveLength(1)
    expect(sentWith).toEqual([`Bearer ${fresh}`, `Bearer ${fresh}`])
    expect(localStorage.getItem('edr_token')).toBe(fresh)
  })

  it('期限に余裕があれば refresh しない', async () => {
    localStorage.setItem('edr_token', makeJwt(5 * 3600))
    vi.mocked(global.fetch).mockResolvedValue(json(200, { ok: true }))
    await apiFetch('/api/v1/x')
    expect(refreshCalls()).toHaveLength(0)
  })

  it('ログイン中の MFA コードの誤り（401）はログアウトせず、サーバの文言でエラーにする', async () => {
    vi.mocked(global.fetch).mockResolvedValue(json(401, { error: '認証コードが期限切れまたは無効です' }))
    const p = apiFetch('/api/v1/auth/mfa/email/verify', {
      method: 'POST',
      body: JSON.stringify({ pre_auth_token: 'x', code: '000000' }),
    })
    await expect(p).rejects.toThrow('認証コードが期限切れまたは無効です')
    await expect(p).rejects.toMatchObject({ status: 401 })
    expect(window.location.href).toBe('')
    expect(refreshCalls()).toHaveLength(0)
  })

  it('ログイン済みでの打ち間違い（MFA の解除でパスワード違い）もログアウトしない', async () => {
    const tok = makeJwt(5 * 3600)
    localStorage.setItem('edr_token', tok)
    vi.mocked(global.fetch).mockResolvedValue(json(401, { error: 'パスワードが正しくありません' }))

    await expect(
      apiFetch('/api/v1/auth/mfa/disable', { method: 'POST', body: '{"password":"x"}' }),
    ).rejects.toThrow('パスワードが正しくありません')
    expect(localStorage.getItem('edr_token')).toBe(tok)
    expect(window.location.href).toBe('')
    expect(refreshCalls()).toHaveLength(0)
  })

  it('替えたばかりのトークンでも 401 なら、要求への答えとして返す（ログアウトしない）', async () => {
    const old = makeJwt(3 * 3600)
    const fresh = makeJwt(24 * 3600)
    localStorage.setItem('edr_token', old)
    vi.mocked(global.fetch).mockImplementation(async (url) =>
      url === REFRESH ? json(200, { token: fresh }) : json(401, { error: 'approver identity required' }),
    )

    await expect(apiFetch('/api/v1/autonomous/approve', { method: 'POST' })).rejects.toThrow(
      'approver identity required',
    )
    expect(localStorage.getItem('edr_token')).toBe(fresh)
    expect(window.location.href).toBe('')
  })

  it('別のタブが既に替えていたら、refresh せずにそのトークンでやり直す', async () => {
    const old = makeJwt(3 * 3600)
    const other = makeJwt(24 * 3600)
    localStorage.setItem('edr_token', old)
    vi.mocked(global.fetch).mockImplementation(async (url, init) => {
      if (url === REFRESH) throw new Error('呼ばれないはず')
      if (authOf(init) === `Bearer ${old}`) {
        // この要求の途中で、別のタブが更新して localStorage を書き換えた
        localStorage.setItem('edr_token', other)
        return json(401, { error: 'revoked' })
      }
      return json(200, { ok: true })
    })

    await expect(apiFetch('/api/v1/x')).resolves.toEqual({ ok: true })
    expect(refreshCalls()).toHaveLength(0)
  })

  it('refresh が一時的に失敗（429）しただけならログアウトせず、次の要求でもう一度更新を試す', async () => {
    const old = makeJwt(10 * 60) // 残り 10 分（先回りの更新が走る）
    const fresh = makeJwt(24 * 3600)
    localStorage.setItem('edr_token', old)
    let refreshes = 0
    vi.mocked(global.fetch).mockImplementation(async (url) => {
      if (url === REFRESH) {
        refreshes++
        return refreshes === 1 ? json(429, { error: 'rate limited' }) : json(200, { token: fresh })
      }
      return json(200, { ok: true })
    })

    await apiFetch('/api/v1/x') // 1 回目の更新は 429。いまのトークンで送って通る
    expect(localStorage.getItem('edr_token')).toBe(old)
    await apiFetch('/api/v1/y') // 2 回目は聞き直して替わる
    expect(refreshes).toBe(2)
    expect(localStorage.getItem('edr_token')).toBe(fresh)
    expect(window.location.href).toBe('')
  })

  it('401 の後の refresh が 503 なら、ログアウトせずエラーにする', async () => {
    const tok = makeJwt(3 * 3600)
    localStorage.setItem('edr_token', tok)
    vi.mocked(global.fetch).mockImplementation(async (url) =>
      url === REFRESH ? json(503, { error: 'unavailable' }) : json(401, { error: 'x' }),
    )
    await expect(apiFetch('/api/v1/x')).rejects.toThrow('セッションを更新できませんでした')
    expect(localStorage.getItem('edr_token')).toBe(tok)
    expect(window.location.href).toBe('')
  })

  it('refresh を待つ間にログアウトしたら、新しいトークンを採らずに失効させる', async () => {
    const old = makeJwt(10 * 60)
    const fresh = makeJwt(24 * 3600)
    localStorage.setItem('edr_token', old)
    const reissued = vi.fn()
    window.addEventListener('edr-token-reissued', reissued)
    vi.mocked(global.fetch).mockImplementation(async (url) => {
      if (url === REFRESH) {
        localStorage.removeItem('edr_token') // 応答が返る前に AuthProvider.logout が走った
        return json(200, { token: fresh })
      }
      return json(200, { ok: true })
    })

    await apiFetch('/api/v1/x').catch(() => {})
    expect(localStorage.getItem('edr_token')).toBeNull()
    expect(reissued).not.toHaveBeenCalled()
    const logout = vi.mocked(global.fetch).mock.calls.find(([u]) => u === '/api/v1/auth/logout')
    expect(authOf(logout?.[1])).toBe(`Bearer ${fresh}`)
    window.removeEventListener('edr-token-reissued', reissued)
  })
})
