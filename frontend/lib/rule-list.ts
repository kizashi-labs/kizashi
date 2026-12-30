// 検知ルールの一覧（GET /api/v1/rules）の聞き方。
//
// ★**ルールは数千件ある**（検証 EC2 で 2,461 件、2026-12-28）。1 回で返るのは
// 上限 100 件までで、**上限を超える per_page は既定の 20 件に戻される**
// （server/internal/api/handlers/pagination.go）。以前の画面は per_page=1000 と
// 頼み、返った 20 件を「総ルール数 20」と出していた。
//
//   - 一覧はページで読む。絞り込みと検索もサーバに頼む（手元の 1 ページを絞ると、
//     ほかのページにあるルールが「見つかりません」になる）
//   - 件数は応答の `total` を読む。返ってきた行を数えない

import { apiFetch } from '@/lib/api'
import type { RuleLevel } from '@/lib/detection-rules'

export const RULES_PAGE_SIZE = 50

export interface RuleQuery {
  type?: string
  enabled?: boolean
  search?: string
  level?: RuleLevel
  platform?: string
}

/** 段階名に当たる重大度の範囲。levelFromSeverity の逆。 */
export function severityRange(level: RuleLevel): [min: number, max: number] {
  const ranges: Record<RuleLevel, [number, number]> = {
    critical: [9, 10], high: [7, 8], medium: [5, 6], low: [3, 4], informational: [1, 2],
  }
  return ranges[level]
}

export function ruleParams(q: RuleQuery, page: number, perPage: number): string {
  const p = new URLSearchParams()
  if (q.type) p.set('type', q.type)
  if (q.enabled !== undefined) p.set('enabled', String(q.enabled))
  if (q.search) p.set('search', q.search)
  if (q.level) {
    const [min, max] = severityRange(q.level)
    p.set('severity_min', String(min))
    p.set('severity_max', String(max))
  }
  if (q.platform) p.set('platform', q.platform)
  p.set('page', String(page))
  p.set('per_page', String(perPage))
  return p.toString()
}

export function fetchRulePage<T>(q: RuleQuery, page: number): Promise<{ rules: T[] | null; total: number }> {
  return apiFetch(`/api/v1/rules?${ruleParams(q, page, RULES_PAGE_SIZE)}`)
}

/** 条件に合うルールの総数。 */
export async function countRules(q: RuleQuery): Promise<number> {
  const { total } = await apiFetch<{ total: number }>(`/api/v1/rules?${ruleParams(q, 1, 1)}`)
  return total
}
