// エグゼクティブダッシュボード（/admin/executive-dashboard）の数字。
//
// **読めなかったものを 0 として扱わない。** 以前の画面は `/metrics/detection-stats`
// の返さない項目（total_detections・open_incidents）を探していたので、検知統計が
// 毎回空の既定値に落ち、「アクティブ脅威 0 件」「SLA 0%（赤）」「平均対応時間
// 0 時間（緑）」を出していた。読めなかったことは画面のどこにも出なかった。
// ここでは、読めなかった（または形が違った）ものを null で表す。

/** `/api/v1/metrics/agent-stats` */
export interface AgentStats {
  total: number
  online: number
  offline: number
}

/** `/api/v1/metrics/detection-stats`。率は 0〜1 の小数。 */
export interface DetectionStats {
  total_alerts: number
  /** 人が解決した割合（自動クローズと統合の写しは入らない）。 */
  resolution_rate: number
  auto_closed_rate?: number
  avg_resolution_hours: number
  false_positive_rate?: number
}

/** `/api/v1/admin/vulnerabilities/stats` */
export interface VulnStats {
  total: number
  critical: number
  high: number
  open: number
}

/** `/api/v1/dashboard/summary` のうち、ここで使う項目。 */
export interface SummaryStats {
  open_incidents: number
}

/** `/api/v1/admin/security-sla/stats`。測れないとき compliance_rate は null。 */
export interface SLAStats {
  compliance_rate: number | null
  total: number
  days?: number
}

function isNum(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v)
}

/** 応答がその API の形をしていれば返す。違えば null（読めなかったと同じ）。 */
export function asAgentStats(v: unknown): AgentStats | null {
  const o = v as Partial<AgentStats> | null
  return o && isNum(o.total) && isNum(o.online) ? { total: o.total, online: o.online, offline: isNum(o.offline) ? o.offline : o.total - o.online } : null
}

export function asDetectionStats(v: unknown): DetectionStats | null {
  const o = v as Partial<DetectionStats> | null
  return o && isNum(o.total_alerts) && isNum(o.resolution_rate) && isNum(o.avg_resolution_hours) ? (o as DetectionStats) : null
}

export function asVulnStats(v: unknown): VulnStats | null {
  const o = v as Partial<VulnStats> | null
  return o && isNum(o.total) && isNum(o.critical) && isNum(o.high) && isNum(o.open) ? (o as VulnStats) : null
}

export function asSummaryStats(v: unknown): SummaryStats | null {
  const o = v as Partial<SummaryStats> | null
  return o && isNum(o.open_incidents) ? { open_incidents: o.open_incidents } : null
}

export function asSLAStats(v: unknown): SLAStats | null {
  const o = v as Partial<SLAStats> | null
  if (!o || !isNum(o.total)) return null
  return { compliance_rate: isNum(o.compliance_rate) ? o.compliance_rate : null, total: o.total, days: o.days }
}

/** 人が解決した割合（%）。母数が 0 なら測れない。 */
export function resolutionPct(d: DetectionStats | null): number | null {
  if (!d || d.total_alerts <= 0) return null
  return Math.round(d.resolution_rate * 100)
}

/**
 * 人が解決するまでの平均時間。人が解決したものが無ければ測れない
 * （サーバはその場合 0 を返す。0 時間は「即時に解決した」ではない）。
 */
export function avgResolutionHours(d: DetectionStats | null): number | null {
  if (!d || d.total_alerts <= 0 || d.resolution_rate <= 0) return null
  return d.avg_resolution_hours
}

/** SLA の遵守率（%）。方針に照らして判定できたものが無ければ測れない。 */
export function slaPct(s: SLAStats | null): number | null {
  if (!s || s.compliance_rate === null) return null
  return Math.round(s.compliance_rate)
}

export interface ExecInputs {
  agentStats: AgentStats | null
  detectionStats: DetectionStats | null
  vulnStats: VulnStats | null
  summary: SummaryStats | null
}

export interface ExecScore {
  score: number | null
  measured: number
  total: number
}

/**
 * 4 項目（各 25 点）の合計を 100 点に直したもの。測れなかった項目は除き、
 * 測れた項目の満点で割り直す。以前は読めなかった項目が既定値の 0 で入り、
 * 未解決インシデント 0 件として満点が付いていた。
 */
export function execSecurityScore(i: ExecInputs): ExecScore {
  const parts: (number | null)[] = [
    i.agentStats && i.agentStats.total > 0 ? (i.agentStats.online / i.agentStats.total) * 25 : null,
    resolutionPct(i.detectionStats) === null ? null : (i.detectionStats as DetectionStats).resolution_rate * 25,
    i.vulnStats ? Math.max(0, 25 - i.vulnStats.critical * 2 - i.vulnStats.high * 0.5) : null,
    i.summary ? Math.max(0, 25 - i.summary.open_incidents * 1.5) : null,
  ]
  const got = parts.filter((p): p is number => p !== null)
  if (got.length === 0) return { score: null, measured: 0, total: parts.length }
  const sum = got.reduce((s, p) => s + p, 0)
  return { score: Math.round((sum / (25 * got.length)) * 100), measured: got.length, total: parts.length }
}
