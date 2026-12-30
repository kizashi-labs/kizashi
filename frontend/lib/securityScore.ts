// セキュリティスコアの計算。
//
// **測れないものに点を付けない。** 以前の画面は、API が項目を返さないときに
// 固定の点（脅威検知 65・インシデント対応 58・脆弱性管理 48・端末 0 台なら 72・
// コンプライアンス 71）を置いていました。どれも本番で毎回出ており、合計点の
// 大半は作り物でした。ここでは測れないカテゴリを null（＝未計測）として返し、
// 合計は測れたカテゴリだけで重みを配り直します。

/** カテゴリの点。null は未計測（出どころが無い／読めなかった）。 */
export type CategoryScore = number | null

function clamp(v: number, min: number, max: number) {
  return Math.max(min, Math.min(max, v))
}

/** 端末のうちオンラインの割合。端末が 0 台なら測れない。 */
export function endpointScore(agents: { status?: string }[] | undefined): CategoryScore {
  if (!agents || agents.length === 0) return null
  const online = agents.filter(a => a.status === 'online').length
  return clamp(Math.round((online / agents.length) * 100), 0, 100)
}

/** `/api/v1/dashboard/detection-rate` のうち、ここで使う項目。 */
export interface DetectionRateLike {
  resolved_7d?: number
  avg_resolution_hours?: number
}

/**
 * 人が解決するまでの平均時間（直近 7 日）から付ける。人が解決したものが
 * 1 件も無ければ測れない（平均 0 時間は「即時に解決した」ではない）。
 *
 * サーバは更新時刻が作成時刻より後の行だけで平均を取り、1 行も無ければ 0 を
 * 返す。平均は 0 より大きくなるはずなので、0 以下は「測れなかった」と読む
 * （そうしないと、解決 1 件・平均 0 で最高の 95 が付く）。
 */
export function incidentResponseScore(d: DetectionRateLike | undefined): CategoryScore {
  if (!d || typeof d.resolved_7d !== 'number' || d.resolved_7d <= 0) return null
  const mttr = d.avg_resolution_hours
  if (typeof mttr !== 'number' || !Number.isFinite(mttr) || mttr <= 0) return null
  if (mttr <= 1) return 95
  if (mttr <= 4) return 75
  if (mttr <= 8) return 55
  if (mttr <= 24) return 35
  return 20
}

/** `/api/v1/admin/vulnerabilities/stats` のうち、ここで使う項目。 */
export interface VulnStatsLike {
  total?: number
  /** 対処を終えた件数（resolved・accepted・false_positive）。in_progress は入らない。 */
  handled?: number
}

/**
 * 記録された脆弱性のうち、対処を終えたものの割合。対処中（in_progress）は
 * 終えていないので入れない。記録が 0 件なら「脆弱性が無い」のか「走査して
 * いない」のか分からないので測れない。
 */
export function vulnScore(v: VulnStatsLike | undefined): CategoryScore {
  if (!v || typeof v.total !== 'number' || typeof v.handled !== 'number' || v.total <= 0) return null
  return clamp(Math.round((v.handled / v.total) * 100), 0, 100)
}

/**
 * `/api/v1/compliance/scores` が返す形。端末とフレームワーク（CIS など）の
 * 組ごとに 1 行。以前の画面は score / overall / frameworks という、この API が
 * 返さない形を読んでいたので、点があっても読めなかった。
 */
export interface ComplianceScoresLike {
  scores?: { score?: number }[]
}

/** 端末ごとのベンチマークの点の平均。点が 1 つも無ければ測れない。 */
export function complianceScore(c: ComplianceScoresLike | undefined): CategoryScore {
  const scored = (c?.scores ?? []).filter(s => typeof s.score === 'number' && Number.isFinite(s.score))
  if (scored.length === 0) return null
  return clamp(Math.round(scored.reduce((sum, s) => sum + (s.score as number), 0) / scored.length), 0, 100)
}

export interface WeightedCategory {
  score: CategoryScore
  weight: number
}

export interface OverallScore {
  /** 測れたカテゴリの加重平均。1 つも測れなければ null。 */
  score: number | null
  /** 計算に入ったカテゴリの数。 */
  measured: number
  /** カテゴリの総数。 */
  total: number
}

/** 測れたカテゴリだけで重みを配り直した加重平均。 */
export function overallScore(categories: WeightedCategory[]): OverallScore {
  const measured = categories.filter(c => c.score !== null && c.weight > 0)
  const weightSum = measured.reduce((s, c) => s + c.weight, 0)
  if (measured.length === 0 || weightSum <= 0) {
    return { score: null, measured: 0, total: categories.length }
  }
  const sum = measured.reduce((s, c) => s + (c.score as number) * c.weight, 0)
  return {
    score: clamp(Math.round(sum / weightSum), 0, 100),
    measured: measured.length,
    total: categories.length,
  }
}

/** ATT&CK Enterprise の 14 戦術（サーバの TacticForTechnique が返す名前）。 */
export const ATTACK_TACTICS = [
  'reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence',
  'privilege-escalation', 'defense-evasion', 'credential-access', 'discovery',
  'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact',
] as const

/** `/api/v1/admin/detection-metrics/mitre-coverage` の形（戦術 → テクニック）。 */
export interface MitreCoverageLike {
  mitre_coverage?: Record<string, string[] | null | undefined>
}

/**
 * 脅威検知: 有効な検知ルール（rules 表）が ATT&CK の 14 戦術のうちいくつを
 * 押さえているか。戦術が分からないテクニック（unknown）は数えない。
 *
 * **これは「備えの幅」で、実際に検知できた割合ではない。** ルールの MITRE の印から
 * 数えるので、印の無いルールや Go の組み込みルールは入らない（少なめに出る）。
 * 読めなかったときは null。
 */
export function threatDetectionScore(c: MitreCoverageLike | undefined): CategoryScore {
  const cov = c?.mitre_coverage
  if (!cov || typeof cov !== 'object') return null
  const covered = ATTACK_TACTICS.filter(t => (cov[t] ?? []).length > 0).length
  return clamp(Math.round((covered / ATTACK_TACTICS.length) * 100), 0, 100)
}

/** `/api/v1/agents-protection-summary` のうち、ここで使う項目（OS → 収集方式 → 台数）。 */
export interface ProtectionSummaryLike {
  telemetry_by_os?: Record<string, Record<string, number> | null | undefined>
}

/**
 * 可視性: 収集方式を報告する Linux 端末のうち、eBPF で実際に集めている割合。
 * /proc の巡回（poll）・停止（off）・失敗（failed）は見えていない部分がある。
 *
 * Windows / macOS は収集方式を報告しない（unreported）ので数えない。報告する
 * Linux 端末が 1 台も無ければ測れない（null）。
 */
export function visibilityScore(p: ProtectionSummaryLike | undefined): CategoryScore {
  const linux = p?.telemetry_by_os?.linux
  if (!linux) return null
  let reported = 0
  let ebpf = 0
  for (const [mode, n] of Object.entries(linux)) {
    if (mode === 'unreported' || typeof n !== 'number' || n <= 0) continue
    reported += n
    if (mode === 'ebpf') ebpf += n
  }
  if (reported === 0) return null
  return clamp(Math.round((ebpf / reported) * 100), 0, 100)
}
