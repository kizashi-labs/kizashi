// アラートの件数・割合・グラフは GET /api/v1/alerts/aggregate で取る。
//
// 一覧（/api/v1/alerts）の 1 ページを画面で数えると、母集団は per_page
// （既定 20・上限 100）で切れる。見直し B2（2026-12-18）: リスクスコア・SOC
// メトリクス・端末の健全性は `limit=500` / `limit=1000` / `since=` を送って
// いたが、一覧はどれも読まないので、**どの数字も先頭 20 件を母集団にしていた。**
//
// 重大度（1〜10）を語へ畳む境目は lib/detection-rules.ts の levelFromSeverity
// （サーバの metrics.SeverityWord と同じ）。

import { levelFromSeverity } from '@/lib/detection-rules'

export interface AlertAggregateCell {
  status: string
  severity: number
  count: number
}

export interface AlertAggregateDay {
  day: string // YYYY-MM-DD（UTC）
  total: number
  by_severity: Record<string, number>
}

export interface AlertAggregate {
  total: number
  by_severity: Record<string, number>
  by_status: Record<string, number>
  cells: AlertAggregateCell[]
  by_day?: AlertAggregateDay[]
  by_agent?: { agent_id: string; count: number }[]
}

export interface AlertAggregateQuery {
  status?: string
  agentId?: string
  /** RFC3339。期間はサーバが 366 日までに制限する。 */
  from?: string
  to?: string
  /** 日別（UTC）の内訳。from が要る。 */
  byDay?: boolean
  /** 件数の多い端末を何台返すか（0〜1000）。 */
  topAgents?: number
}

/** サーバが受ける名前だけで組む（送っても効かない引数を作らない）。 */
export function alertAggregatePath(q: AlertAggregateQuery): string {
  const p = new URLSearchParams()
  if (q.status) p.set('status', q.status)
  if (q.agentId) p.set('agent_id', q.agentId)
  if (q.from) p.set('from', q.from)
  if (q.to) p.set('to', q.to)
  if (q.byDay) p.set('interval', 'day')
  if (q.topAgents && q.topAgents > 0) p.set('top_agents', String(Math.min(q.topAgents, 1000)))
  const s = p.toString()
  return s ? `/api/v1/alerts/aggregate?${s}` : '/api/v1/alerts/aggregate'
}

export interface SeverityCounts {
  critical: number
  high: number
  medium: number
  low: number
  informational: number
}

/** 重大度（1〜10）ごとの件数を、画面の 5 段へ畳む。 */
export function foldSeverity(bySeverity: Record<string, number> | undefined): SeverityCounts {
  const out: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 }
  for (const [k, n] of Object.entries(bySeverity ?? {})) {
    const sev = Number(k)
    if (!Number.isFinite(sev)) continue
    out[levelFromSeverity(sev)] += n
  }
  return out
}

/** 状態の集合に入る件数（例: 解決済み = resolved のみ）。 */
export function countStatuses(byStatus: Record<string, number> | undefined, statuses: string[]): number {
  let n = 0
  for (const s of statuses) n += byStatus?.[s] ?? 0
  return n
}

/** 4 段（informational は low に寄せる）。グラフや表の段数を保つための畳み方。 */
export type FourLevel = 'critical' | 'high' | 'medium' | 'low'

/** 未解決に数える状態（人がまだ閉じていないもの）。 */
export const UNRESOLVED_STATUSES = ['open', 'investigating']

/** 集計のうち未解決のものを 4 段で数える。 */
export function unresolvedByLevel(a: AlertAggregate | undefined): Record<FourLevel, number> {
  const out: Record<FourLevel, number> = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const c of a?.cells ?? []) {
    if (!UNRESOLVED_STATUSES.includes(c.status)) continue
    const f = foldSeverity({ [c.severity]: c.count })
    out.critical += f.critical
    out.high += f.high
    out.medium += f.medium
    out.low += f.low + f.informational
  }
  return out
}
