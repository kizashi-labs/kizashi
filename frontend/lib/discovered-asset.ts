// /api/v1/discovery/assets の open_ports・services を配列に揃える。
//
// サーバはこの 2 つ（jsonb 列）を []byte で受けていたので、JSON では base64 の
// 文字列で返っていた（"WzIyLDgwXQ==" = "[22,80]"）。画面は配列とみなして
// `open_ports.slice(0, 3).map(...)` を呼び、1 件でも資産があると描画が落ちる。
// サーバは json.RawMessage に直したが、直る前のサーバ（検証 EC2 ほか）の
// base64 も読めるようにしておく。

function decodeBase64Json(s: string): unknown {
  try {
    const text = typeof atob === 'function'
      ? atob(s)
      : Buffer.from(s, 'base64').toString('utf8')
    return JSON.parse(text)
  } catch {
    return null
  }
}

export function jsonArrayField<T>(v: unknown, keep: (x: unknown) => x is T): T[] {
  let arr: unknown = v
  if (typeof v === 'string') {
    // そのままの JSON 文字列か、base64 で包まれた JSON
    try { arr = JSON.parse(v) } catch { arr = decodeBase64Json(v) }
  }
  return Array.isArray(arr) ? arr.filter(keep) : []
}

const isNum = (x: unknown): x is number => typeof x === 'number' && Number.isFinite(x)
const isStr = (x: unknown): x is string => typeof x === 'string'

// risk_factors はサーバが返さない。詳細パネルが .length を読むので空配列に揃える
// （以前は undefined のまま渡り、資産を開くと描画が落ちた。Codex の指摘）。
export function normalizeDiscoveredAsset<T extends { open_ports?: unknown; services?: unknown; risk_factors?: unknown }>(
  a: T,
): Omit<T, 'open_ports' | 'services' | 'risk_factors'> & { open_ports: number[]; services: string[]; risk_factors: string[] } {
  return {
    ...a,
    risk_factors: jsonArrayField(a.risk_factors, isStr),
    open_ports: jsonArrayField(a.open_ports, isNum),
    // services は文字列の配列か、{ port, name } の配列のどちらか
    services: jsonArrayField(a.services, (x): x is object | string | number => x !== null && x !== undefined)
      .map(x => (isStr(x) ? x : typeof x === 'object' && x && 'name' in x ? String((x as { name: unknown }).name) : String(x))),
  }
}

// スキャンの所要時間（秒）。ListScans は duration_seconds を返さないので、
// started_at・completed_at から出す。終わっていない・時刻が壊れていれば null
// （以前は undefined のまま割り算に入り「NaN分NaN秒」になった。Codex の指摘）。
export function scanDurationSeconds(startedAt: string | null | undefined, completedAt: string | null | undefined): number | null {
  if (!startedAt || !completedAt) return null
  const a = Date.parse(startedAt)
  const b = Date.parse(completedAt)
  if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) return null
  return Math.round((b - a) / 1000)
}
