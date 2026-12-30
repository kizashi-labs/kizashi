/** kill-chain-stats（GET /api/v1/alerts/kill-chain-stats）の 1 行。 */
export interface KillChainStageRow { stage: string; count: number }

/**
 * kill-chain-stats の応答を段階ごとの件数に直す。
 *
 * サーバ（alerts_handler.go の KillChainStats）は
 * `{"data": [{"stage": "exploit", "count": 41}, …]}` —— **段階と件数の組の配列**を
 * 返す。以前はここで `Record<string, number>`（`{exploit: 41}`）として読んでいたので、
 * `stages['exploit']` は配列の添字を引いて常に undefined になり、**取得に成功しても
 * 全段階が 0** だった。件数の無い段階はサーバが省くので、ここでは 0 として扱う。
 */
export function killChainCounts(rows: unknown): Record<string, number> {
  const out: Record<string, number> = {}
  if (!Array.isArray(rows)) return out
  for (const r of rows) {
    if (r && typeof r.stage === 'string' && typeof r.count === 'number') {
      out[r.stage] = (out[r.stage] ?? 0) + r.count
    }
  }
  return out
}
