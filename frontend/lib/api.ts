import { planRequiredMessage } from './planMessage'

const getToken = (): string | null =>
  typeof window !== 'undefined' ? localStorage.getItem('edr_token') : null

/**
 * パスワードを変えた後のトークンに差し替える。
 *
 * サーバは、パスワードを変えた時刻より前に発行されたトークンを断る
 * （乗っ取られたセッションを切るため。台帳 P1-26）。自分で変えた人の
 * いまのトークンもそこに入るので、サーバは応答に新しいトークンを入れて返す。
 * それを保存しないと、変えた直後の要求から 401 になってログイン画面へ戻される。
 *
 * 新しいトークンが無く relogin_required が立っているときは false を返す
 * （呼び出し側はログインし直させる）。
 */
/**
 * 接続用の使い捨てチケットを取る（WebSocket・EventSource はヘッダを付けられない）。
 *
 * 以前はログインのトークン（JWT）を `?token=` で URL に載せていた。URL は逆プロキシの
 * ログに残り（検証 EC2 の Caddy に 1,216 行）、ログを読めた人が他人のセッションを
 * 使えた（台帳 P1-28）。チケットは 30 秒・1 回きりなので、ログに残っても使えない。
 * **接続するたびに取り直すこと**（使ったチケットは 2 回目に断られる）。
 */
export async function fetchStreamTicket(): Promise<string | null> {
  try {
    const r = await apiFetch<{ ticket?: string }>('/api/v1/auth/ws-ticket', { method: 'POST' })
    return typeof r?.ticket === 'string' && r.ticket !== '' ? r.ticket : null
  } catch (err) {
    // 黙って捨てない（呼び出し側は null を見て繋ぎ直す）
    console.warn('接続用のチケットを取れませんでした', err)
    return null
  }
}

/**
 * チケットを取って EventSource を開く。setup で onmessage などを付ける。
 * 返り値は閉じる関数（チケットを待っている間に呼ばれても開かない）。
 */
export function openTicketedEventSource(path: string, setup: (es: EventSource) => void): () => void {
  let es: EventSource | null = null
  let cancelled = false
  void fetchStreamTicket().then((ticket) => {
    if (cancelled || !ticket) return
    es = new EventSource(`${path}?ticket=${encodeURIComponent(ticket)}`)
    setup(es)
  })
  return () => {
    cancelled = true
    es?.close()
  }
}

export const TOKEN_REISSUED_EVENT = 'edr-token-reissued'

export function adoptReissuedToken(res: unknown): boolean {
  const r = (res ?? {}) as { token?: unknown; relogin_required?: unknown }
  if (typeof r.token === 'string' && r.token !== '' && typeof window !== 'undefined') {
    localStorage.setItem('edr_token', r.token)
    // AuthProvider が持つトークン（リアルタイム通知の接続が使う）も替える。
    // localStorage だけ替えると apiFetch は通るが、/ws/alerts は古いトークンで
    // 繋ぎ直して断られ、再読み込みするまで通知が止まる。
    window.dispatchEvent(new CustomEvent(TOKEN_REISSUED_EVENT, { detail: r.token }))
    return true
  }
  return r.relogin_required !== true
}

/**
 * 認証ヘッダだけを取り出したもの。
 *
 * apiFetch は本文を JSON として読むので、Blob を受け取る画面
 * （エクスポートのダウンロードなど）はこれを通せません。だからと
 * いって素の fetch にすると、**Authorization が付かず必ず 401**
 * になります。このプラットフォームの JWT は localStorage にあり
 * Cookie ではないので、`credentials: 'include'` では何も送られません。
 *
 * トークンの置き場所を知っているのはこのファイルだけ、という状態を
 * 保つためのものです。呼ぶ側で localStorage を直接読まないこと。
 */
export function authHeaders(): Record<string, string> {
  const token = getToken()
  return token ? { Authorization: `Bearer ${token}` } : {}
}

// ── Rate-limit toast (singleton) ────────────────────────────────
let _rateLimitToast: ((msg: string, retryAfter?: number) => void) | null = null

export function registerRateLimitHandler(fn: (msg: string, retryAfter?: number) => void) {
  _rateLimitToast = fn
}

function notifyRateLimit(retryAfter?: number) {
  const secs = retryAfter ?? 60
  const msg = `リクエストが制限されました。${secs}秒後に再試行してください。`
  if (_rateLimitToast) {
    _rateLimitToast(msg, secs)
  } else if (typeof window !== 'undefined') {
    console.warn('[API] Rate limited:', msg)
  }
}

// ── Server-failure toast ────────────────────────────────────────
//
// サーバ側は、読み取りに失敗したときに 200 と空のリストを返すのをやめ、
// 500 を返すようになりました。ただし画面の大半は useQuery のエラー状態を
// 見ておらず、data が undefined になると `?? []` / `?? 0` で 0件・0 を
// そのまま描画します。つまりサーバが正直になっても、運用担当の目には
// 以前と同じ「該当なし」が映ります。
//
// ここで一度だけ通知することで、どの画面でも「この数字は取得できていない」
// ことが分かります。ページ側のエラー表示に置き換わるまでの下支えです。
let _serverErrorToast: ((msg: string) => void) | null = null

export function registerServerErrorHandler(fn: (msg: string) => void) {
  _serverErrorToast = fn
}

// 同じ画面から10本のクエリが同時に失敗しても通知は1つ。
let _lastServerErrorAt = 0
const SERVER_ERROR_QUIET_MS = 5000

function notifyServerError(path: string) {
  const now = Date.now()
  if (now - _lastServerErrorAt < SERVER_ERROR_QUIET_MS) return
  _lastServerErrorAt = now
  const msg = `サーバからデータを取得できませんでした (${path})。表示されている件数は実際の値ではありません。`
  if (_serverErrorToast) {
    _serverErrorToast(msg)
  } else if (typeof window !== 'undefined') {
    console.warn('[API]', msg)
  }
}

// ── セッションの更新（/auth/refresh） ──────────────────────────
//
// 以前は 401 を受けると**何であっても**ログアウトしていた。MFA のコードを
// 打ち間違えた（/auth/mfa/email/verify・/auth/mfa/confirm）、MFA を外すときに
// パスワードを打ち間違えた（/auth/mfa/disable）も 401 なので、入力を 1 文字
// 間違えただけでログイン画面へ飛ばされていた。/auth/refresh も呼ぶ所が無く、
// 24 時間たつと作業中でも必ず切れていた。
//
// サーバの契約（server/internal/api/handlers/auth_handler.go の Refresh）:
//
//   入力   Authorization: Bearer <いまのトークン>（本文なし）
//   出力   200 {"token": "<新しいトークン>", "expires_in": 86400}
//   回す   **古いトークンは失効させる。1 本のトークンで更新できるのは 1 回だけ**
//          （2 回目は 401「既に更新に使われています」。台帳 P1-29）
//   断る   **期限切れのトークンは更新できない**（署名と期限を検める。
//          リフレッシュトークンは別に無い）。pre_auth・失効済み・パスワード変更
//          前のトークンも 401。失効を保存できなければ 503
//
// ここから決まること:
//
//   1. **期限が切れてからでは遅い。** 期限切れの 401 を受けてから refresh しても
//      必ず断られる。だから**期限が近づいたら、要求の前に**更新する（REFRESH_AHEAD_MS）。
//   2. **同時に何本も refresh してはいけない。** 1 本目が古いトークンを失効させる
//      ので、2 本目は 401 になり、それをログアウトと読むと**更新に成功したのに
//      切れる**。タブの中は 1 つの Promise に、タブの間は Web Locks にまとめ、
//      ロックを取ったら localStorage を読み直す（他のタブが既に替えていれば、それを使う）。
//   3. 401 を受けたら、1 度だけ refresh してやり直す。**refresh が断られたら
//      ログアウト**、通ったのにやり直しも 401 なら、それはセッションではなく
//      要求そのものへの答え（入力の誤りなど）なので、ログアウトせずエラーを返す。

const REFRESH_PATH = '/api/v1/auth/refresh'

// 期限の何分前から更新するか。トークンは 24 時間なので、最後の 1 時間に
// 何か操作（定期の再取得を含む）があれば続けて使える。
export const REFRESH_AHEAD_MS = 60 * 60 * 1000

// 401 が「打った資格情報が違う」を意味する宛先（セッションの失効ではない）。
// ここで 401 を受けても、トークンが期限内ならログアウトも refresh もしない。
// ログインの途中の宛先はそもそもセッションのトークンを使わない。
const CREDENTIAL_401_PATHS = [
  '/api/v1/auth/login',
  '/api/v1/auth/mfa/verify',
  '/api/v1/auth/mfa/email/send',
  '/api/v1/auth/mfa/email/verify',
  '/api/v1/auth/mfa/confirm',
  '/api/v1/auth/mfa/disable',
  '/api/v1/auth/logout',
  REFRESH_PATH,
]

function isCredentialPath(path: string): boolean {
  const p = path.split('?')[0]
  return CREDENTIAL_401_PATHS.includes(p)
}

type JwtPayload = { exp?: unknown; role?: unknown }

function decodeJwtPayload(token: string): JwtPayload | null {
  const part = token.split('.')[1]
  if (!part) return null
  try {
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/')
    const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4)
    const json = decodeURIComponent(
      Array.from(atob(padded), (c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join(''),
    )
    const v = JSON.parse(json)
    return v && typeof v === 'object' ? (v as JwtPayload) : null
  } catch {
    return null
  }
}

/** トークンの期限（ミリ秒）。読めなければ null（そのときは期限で判断しない）。 */
export function tokenExpiresAt(token: string): number | null {
  const exp = decodeJwtPayload(token)?.exp
  return typeof exp === 'number' && Number.isFinite(exp) ? exp * 1000 : null
}

function isExpired(token: string, now = Date.now()): boolean {
  const at = tokenExpiresAt(token)
  return at !== null && at <= now
}

function shouldRefreshAhead(token: string, now = Date.now()): boolean {
  const at = tokenExpiresAt(token)
  if (at === null || at <= now) return false // 読めない・既に切れている（サーバが断る）
  if (decodeJwtPayload(token)?.role === 'pre_auth') return false
  return at - now < REFRESH_AHEAD_MS
}

let refreshInFlight: Promise<string | null> | null = null
// サーバが**はっきり断った**（401）トークン。同じトークンで何度も聞き直さない
// （答えは変わらない）。429・5xx・通信の失敗は一時的なので、ここには入れない ——
// /auth/refresh は認証の口のレート制限の後ろにあり、429 で印を付けると、
// 期限が来るまで二度と更新せず、操作を続けていても期限で切れる。
let refreshRejectedFor: string | null = null

/**
 * 取り損ねたトークンを捨てる。refresh の応答を待つ間にログアウト（または別の
 * 更新）されていたら、新しいトークンは使わない。サーバでは有効なままなので、
 * そのトークンでログアウトを送って失効させる（共有端末でログアウトしたのに
 * セッションが戻る、を防ぐ）。
 */
function discardIssuedToken(token: string): void {
  fetch('/api/v1/auth/logout', { method: 'POST', headers: { Authorization: `Bearer ${token}` } })
    .then((r) => {
      if (!r.ok) console.warn('[API] 使わなかったトークンを失効できませんでした', r.status)
    })
    .catch((err) => console.warn('[API] 使わなかったトークンを失効できませんでした', err))
}

type LockManagerLike = { request: <R>(name: string, cb: () => Promise<R>) => Promise<R> }

async function refreshOnce(staleToken: string): Promise<string | null> {
  const run = async (): Promise<string | null> => {
    const current = getToken()
    if (!current) return null
    // 待っている間に他のタブ（または先の更新）が替えていれば、それを使う
    if (current !== staleToken) return current
    if (current === refreshRejectedFor || isExpired(current)) return null
    if (decodeJwtPayload(current)?.role === 'pre_auth') {
      refreshRejectedFor = current
      return null
    }
    try {
      const res = await fetch(REFRESH_PATH, {
        method: 'POST',
        headers: { Authorization: `Bearer ${current}` },
      })
      if (!res.ok) {
        // 断られた間に別のタブが替えていたら、そちらを使う
        const after = getToken()
        if (after && after !== current) return after
        if (res.status === 401) refreshRejectedFor = current
        return null
      }
      const data = (await res.json().catch(() => null)) as { token?: unknown } | null
      if (typeof data?.token !== 'string' || data.token === '') {
        refreshRejectedFor = current
        return null
      }
      // 待っている間にログアウト・別の更新があったら、この応答は採らない
      if (getToken() !== current) {
        discardIssuedToken(data.token)
        return getToken()
      }
      localStorage.setItem('edr_token', data.token)
      // AuthProvider が持つトークンも替える（adoptReissuedToken と同じ道）
      window.dispatchEvent(new CustomEvent(TOKEN_REISSUED_EVENT, { detail: data.token }))
      return data.token
    } catch (err) {
      console.warn('[API] セッションを更新できませんでした', err)
      return null
    }
  }
  const locks =
    typeof navigator !== 'undefined'
      ? (navigator as unknown as { locks?: LockManagerLike }).locks
      : undefined
  if (locks && typeof locks.request === 'function') {
    return locks.request('edr-token-refresh', run)
  }
  return run()
}

/**
 * いまのトークンを新しいものに替える。同時に呼ばれても refresh は 1 本だけ。
 * 返り値は使うべきトークン（替えられなければ null）。
 */
export function refreshSession(staleToken: string): Promise<string | null> {
  if (typeof window === 'undefined') return Promise.resolve(null)
  if (!refreshInFlight) {
    refreshInFlight = refreshOnce(staleToken).finally(() => {
      refreshInFlight = null
    })
  }
  return refreshInFlight
}

function endSession(): void {
  if (typeof window === 'undefined') return
  localStorage.removeItem('edr_token')
  localStorage.removeItem('edr_user')
  window.location.href = '/login'
}

async function unauthorizedError(res: Response, fallback: string): Promise<Error & { status: number }> {
  const err = await res.json().catch(() => ({}))
  const e = new Error((err as { error?: string }).error || fallback) as Error & { status: number }
  e.status = 401
  return e
}

function requestInit(options: RequestInit | undefined, token: string | null): RequestInit {
  return {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options?.headers,
    },
  }
}

// ── Core fetch with 401/429/5xx handling ────────────────────────
export async function apiFetch<T>(path: string, options?: RequestInit): Promise<T> {
  let token = getToken()

  // 期限が近ければ先に替える（期限が切れてからでは refresh できない）。
  // 失敗してもここでは止めない —— いまのトークンで送り、401 なら下で扱う。
  if (token && !isCredentialPath(path) && shouldRefreshAhead(token)) {
    token = (await refreshSession(token)) ?? getToken()
  }

  let res = await fetch(path, requestInit(options, token))

  if (res.status === 401) {
    // 打った資格情報の誤り。セッションは生きているので、画面にエラーを出させる。
    if (isCredentialPath(path) && !(token && isExpired(token))) {
      throw await unauthorizedError(res, '認証に失敗しました')
    }
    const fresh = token ? await refreshSession(token) : null
    if (!fresh) {
      // 更新が一時的に失敗した（429・5xx・通信）だけなら、セッションは切らない。
      // 断られた（401）・期限切れ・トークンが無い、ならログアウト。
      if (token && getToken() === token && refreshRejectedFor !== token && !isExpired(token)) {
        const e = new Error('セッションを更新できませんでした。しばらくしてから再試行してください') as Error & { status: number }
        e.status = 401
        throw e
      }
      endSession()
      throw new Error('認証が必要です')
    }
    const retried = await fetch(path, requestInit(options, fresh))
    if (retried.status === 401) {
      // 替えたばかりのトークンでも 401 —— セッションではなく要求への答え
      throw await unauthorizedError(retried, '認証が必要です')
    }
    res = retried
  }

  if (res.status === 429) {
    const retryAfter = parseInt(res.headers.get('Retry-After') ?? '60', 10)
    notifyRateLimit(retryAfter)
    const err = await res.json().catch(() => ({}))
    const apiError = new Error((err as { error?: string }).error || 'レート制限超過') as Error & { status: number; retryAfter: number }
    apiError.status = 429
    apiError.retryAfter = retryAfter
    throw apiError
  }

  if (res.status === 403) {
    const err = await res.json().catch(() => ({}))
    const apiError = new Error((err as { error?: string }).error || 'アクセス権限がありません') as Error & { status: number }
    apiError.status = 403
    throw apiError
  }

  if (!res.ok) {
    // 501 は「この機能はまだ実装されていません」で、障害ではありません。
    // 再試行を促す通知を出すと、決して直らないものを何度も試させます。
    if (res.status >= 500 && res.status !== 501) {
      notifyServerError(path)
    }
    const err = await res.json().catch(() => ({}))
    const apiError = new Error((err as { error?: string }).error || `HTTP ${res.status}`) as Error & {
      status: number; requiredPlan?: string; upgradeMessage?: string; feature?: string
    }
    apiError.status = res.status
    // 402 plan_required（middleware/plan_gate.go の RequireFeature）は、契約の
    // プランに無い機能を呼んだときの答えで、障害ではない。画面が「必要なプラン」を
    // 言えるように、サーバが返した内容を載せておく（DataUnavailable が読む）。
    if (res.status === 402) {
      const e = err as { required_plan?: string; upgrade_message?: string; feature?: string }
      apiError.requiredPlan = e.required_plan
      apiError.upgradeMessage = e.upgrade_message
      apiError.feature = e.feature
      // サーバの error は機械向けの符号 `plan_required` で、利用者には意味が通じない。
      // `err.message` をそのまま出す画面（起票の失敗の alert、SOAR の設定の作成・
      // 接続テストなど）が「チケットを作成できませんでした: plan_required」と
      // 出していたので、ここで人が読める文に置き換える。status は 402 のままなので、
      // 分岐は従来どおり status で行える。
      apiError.message = planRequiredMessage(e.required_plan)
    }
    throw apiError
  }

  // 204 は「成功したが返す中身は無い」。**ここで res.json() を呼ぶと必ず例外になる**ので、
  // 削除できているのに画面が「保存できませんでした。この操作は反映されていません」と
  // 出していた（2026-12-28、カスタムルールの削除）。中身を読む呼び手は居ないはずなので、
  // 型は T のまま undefined を返す。
  if (res.status === 204) return undefined as T

  return res.json() as Promise<T>
}

// Common keys used by backend responses that wrap arrays
/**
 * apiFetchList が開ける包みの名前。
 *
 * ★**ここに無い名前の包みは、黙って `[]` になります。** 例外も警告も
 * 出ないので、画面には「0 件」として出て、**「まだ無い」と見分けが
 * つきません。**
 *
 * 2026-10-20、サーバの宛先と突き合わせたら **29 か所**が開けない名前を
 * 読んでいました（`server/internal/api/list_wrapper_key_gate_test.go` が
 * 数えます）。どれも画面に永久に「0 件」と出ていたもの:
 *
 *     requests / sessions   特権アクセス（申請も稼働中セッションも空）
 *     webhooks              Webhook 設定（1 件も出ない）
 *     keys / api_keys       API キー（一覧が常に空）
 *     interactions / nodes  ハニーネット
 *     iocs / feeds          脅威インテリジェンス
 *     anomalies             UEBA
 *     tickets               SOC チケット
 *
 * **末尾に足しています。** 先に一致したキーが勝つので、既にある名前で
 * 開けていた応答の挙動は変わりません。
 *
 * 新しい宛先を足すときは、**このリストに包みの名前があるか確かめて
 * ください。** 無ければ、ここに足すか `apiFetch<{ <キー>: T[] }>` で
 * 形を明示します（上のゲートがどちらでも通します）。
 */
const ARRAY_KEYS = [
  // 以前からあるもの
  'items', 'data', 'results', 'list', 'records', 'rows', 'unread', 'entries', 'events', 'policies', 'agents', 'groups', 'rules', 'alerts', 'assignments', 'profiles', 'commands', 'apps', 'integrations', 'devices', 'tokens', 'kpis', 'jobs', 'patches', 'backups',
  // 2026-10-20 に足したもの（29 か所が黙って 0 件になっていた）
  'anomalies', 'api_keys', 'assets', 'clients', 'configs', 'evidence', 'executions', 'feeds', 'honeypots', 'images', 'interactions', 'iocs', 'nodes', 'keys', 'queries', 'requests', 'runs', 'scans', 'scenarios', 'scores', 'service_accounts', 'sessions', 'sources', 'summaries', 'tasks', 'tickets', 'traps', 'webhooks', 'workflows',
]

/**
 * Like apiFetch but always returns an array.
 * If the API response is already an array, returns it as-is.
 * If it's an object, tries common wrapper keys (items, data, results, …).
 */
export async function apiFetchList<T>(path: string, options?: RequestInit): Promise<T[]> {
  const res = await apiFetch<unknown>(path, options)
  if (Array.isArray(res)) return res as T[]
  if (res && typeof res === 'object') {
    for (const key of ARRAY_KEYS) {
      const val = (res as Record<string, unknown>)[key]
      if (Array.isArray(val)) return val as T[]
    }
  }
  return []
}
