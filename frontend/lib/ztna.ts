/**
 * ZTNA 画面 (`app/admin/ztna`) が扱う形と、サーバが返す形の変換。
 *
 * 画面は `/api/v1/admin/ztna/policies` と `/logs` を呼んでいた。**どちらも
 * サーバには無い綴り**で、実物は `/api/v1/admin/ztna`（一覧）と
 * `/api/v1/admin/ztna/access-logs` にある。表 (`ztna_policies` /
 * `ztna_access_logs`) は migration 141 からある。
 *
 * 項目名もずれている。サーバは表の列名をそのまま返す:
 *
 *   policy_type → type      enforcement_mode → mode
 *   hit_count   → hits      last_triggered_at → last_triggered
 *
 * ここを lib に置くのは、App Router の page.tsx がコンポーネント以外を
 * export できないため。
 */

export type PolicyType = 'access' | 'network' | 'device' | 'user'
export type EnforceMode = 'enforce' | 'monitor'
export type Decision = 'allow' | 'deny' | 'challenge'

export interface ZTNAPolicy {
  id: string
  name: string
  type: PolicyType
  mode: EnforceMode
  priority: number
  hits: number
  last_triggered: string
  enabled: boolean
}

export interface AccessLog {
  id: string
  time: string
  user: string
  device: string
  source_ip: string
  resource: string
  decision: Decision
  risk_score: number
}

const POLICY_TYPES: PolicyType[] = ['access', 'network', 'device', 'user']

export function normalizePolicy(raw: unknown): ZTNAPolicy {
  const o = (raw ?? {}) as Record<string, unknown>
  const type = POLICY_TYPES.includes(o.policy_type as PolicyType)
    ? (o.policy_type as PolicyType)
    : 'access'
  // 表の CHECK は enforce / monitor / disabled の 3 値だが、画面は 2 値。
  // **`disabled` を `enforce` に丸めない** —— 強制していないものを
  // 強制中として並べることになる。監視扱いにする。
  const mode: EnforceMode = o.enforcement_mode === 'enforce' ? 'enforce' : 'monitor'
  return {
    id: String(o.id ?? ''),
    name: String(o.name ?? '(名前なし)'),
    type,
    mode,
    priority: typeof o.priority === 'number' ? o.priority : 0,
    hits: typeof o.hit_count === 'number' ? o.hit_count : 0,
    last_triggered: typeof o.last_triggered_at === 'string' ? o.last_triggered_at : '',
    enabled: o.enabled === true,
  }
}

export function normalizeAccessLog(raw: unknown): AccessLog {
  const o = (raw ?? {}) as Record<string, unknown>
  const decision: Decision =
    o.decision === 'allow' || o.decision === 'deny' || o.decision === 'challenge'
      ? o.decision
      : 'challenge'
  return {
    id: String(o.id ?? ''),
    time: typeof o.timestamp === 'string' ? o.timestamp : '',
    // 表が持つのは `user_id` / `device_id`。**表示名は持っていない**ので、
    // id をそのまま出す（名前らしきものを作らない）。
    user: String(o.user_id ?? ''),
    device: String(o.device_id ?? ''),
    source_ip: String(o.source_ip ?? ''),
    resource: String(o.resource ?? ''),
    decision,
    risk_score: typeof o.risk_score === 'number' ? o.risk_score : 0,
  }
}

/** 応答は `{policies, total}` / `{logs, total}`。配列ではない。 */
export function policiesFromResponse(res: unknown): ZTNAPolicy[] {
  return unwrap(res, 'policies').map(normalizePolicy)
}

export function accessLogsFromResponse(res: unknown): AccessLog[] {
  return unwrap(res, 'logs').map(normalizeAccessLog)
}

function unwrap(res: unknown, key: string): unknown[] {
  if (Array.isArray(res)) return res
  if (res && typeof res === 'object') {
    const v = (res as Record<string, unknown>)[key]
    if (Array.isArray(v)) return v
  }
  return []
}
