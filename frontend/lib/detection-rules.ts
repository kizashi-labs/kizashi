/**
 * 検知ルールエディタ (app/admin/detection-studio) が扱う形と、サーバの
 * `rules` テーブルが返す形の変換。
 *
 * この画面は長らく `/api/v1/admin/detection-rules` を呼んでいた。**その接頭辞に
 * サーバのルートは 1 本も無い。** 検知ルールの CRUD は最初から
 * `/api/v1/rules` にあり、手書きルールの置き場も `rules` テーブルの
 * `pack_key IS NULL` として migration 449 で決まっている。画面だけが
 * 存在しない宛先を呼んでいた。
 *
 * ここを lib に置くのは、App Router の page.tsx がコンポーネント以外を
 * export できないため（software-diff.ts と同じ理由）。
 */

/**
 * サーバの `rules.type` は CHECK 制約で 3 値に限られる。
 * 画面には以前 'kql' と 'json' もあったが、**選ぶと保存が必ず 400 になる**
 * 種別だったので落とした。
 */
export type RuleType = 'sigma' | 'yara' | 'behavioral'

export type RuleLevel = 'informational' | 'low' | 'medium' | 'high' | 'critical'

/** サーバが返す 1 行（store.RuleRow の JSON）。 */
export interface ServerRule {
  id: string
  name: string
  type: string
  platform?: string[] | null
  severity?: number
  content: string
  enabled?: boolean
  source?: string
  mitre_tags?: string[] | null
  description?: string | null
  created_at?: string
  updated_at?: string
}

/** 画面が扱う形。 */
export interface DetectionRule {
  id: string
  name: string
  type: RuleType
  category: string
  level: RuleLevel
  content: string
  enabled: boolean
  source: string
  platform: string[]
  severity: number
  tags: string[]
  description: string
  created_at: string
  updated_at: string
}

export const RULE_TYPES: RuleType[] = ['sigma', 'yara', 'behavioral']

export function isRuleType(v: unknown): v is RuleType {
  return typeof v === 'string' && (RULE_TYPES as string[]).includes(v)
}

/**
 * severity(1..10) と表示上の level の対応。
 * **保存時は severityFromLevel の逆写像を使う。** 別々に決めると、保存して
 * 読み直しただけで level が変わる。
 */
export function levelFromSeverity(severity: number): RuleLevel {
  if (severity >= 9) return 'critical'
  if (severity >= 7) return 'high'
  if (severity >= 5) return 'medium'
  if (severity >= 3) return 'low'
  return 'informational'
}

export function severityFromLevel(level: RuleLevel): number {
  const map: Record<RuleLevel, number> = {
    critical: 9, high: 7, medium: 5, low: 3, informational: 1,
  }
  return map[level]
}

/**
 * ルールの分類。**DB に category 列は無い。** 代わりに Sigma の
 * `logsource:` が実際に持っている値から決める —— ここは推測ではなく、
 * ルール本文に書かれている事実を読んでいる。
 *
 * logsource を持たない YARA / behavioral は 'Custom' に落とす。
 */
export function categoryFromContent(type: string, content: string): string {
  if (type !== 'sigma') return 'Custom'

  const m = /^\s*(category|service)\s*:\s*['"]?([\w./-]+)/im.exec(
    logsourceBlock(content))
  const key = (m?.[2] ?? '').toLowerCase()
  if (!key) return 'Custom'

  if (key.startsWith('registry')) return 'Registry'
  if (key.startsWith('file_') || key === 'file') return 'File'
  if (key.startsWith('process') || key.startsWith('image_load') ||
      key.startsWith('ps_') || key === 'create_remote_thread') return 'Process'
  if (key.startsWith('network') || key.startsWith('dns') ||
      key === 'firewall' || key === 'proxy' || key === 'webserver') return 'Network'
  return 'Custom'
}

/** `logsource:` セクションだけを切り出す。次の非インデント行で終わり。 */
function logsourceBlock(content: string): string {
  const lines = content.split('\n')
  const start = lines.findIndex(l => /^\s*logsource\s*:/.test(l))
  if (start < 0) return ''
  const out: string[] = []
  for (const line of lines.slice(start + 1)) {
    if (line.trim() === '') continue
    if (!/^\s/.test(line)) break
    out.push(line)
  }
  return out.join('\n')
}

export function normalizeRule(raw: ServerRule): DetectionRule {
  const type: RuleType = isRuleType(raw.type) ? raw.type : 'sigma'
  const severity = typeof raw.severity === 'number' ? raw.severity : 5
  return {
    id: String(raw.id ?? ''),
    name: raw.name ?? '(名前なし)',
    type,
    category: categoryFromContent(type, raw.content ?? ''),
    level: levelFromSeverity(severity),
    content: raw.content ?? '',
    enabled: raw.enabled ?? false,
    source: raw.source ?? 'custom',
    platform: raw.platform ?? [],
    severity,
    tags: raw.mitre_tags ?? [],
    description: raw.description ?? '',
    created_at: raw.created_at ?? '',
    updated_at: raw.updated_at ?? '',
  }
}

/**
 * `GET /api/v1/rules` は `{rules, total, page, per_page, has_more}` を返す。
 * 配列そのものではないので、剥がす側を間違えると 0 件に見える。
 */
export function rulesFromResponse(res: unknown): DetectionRule[] {
  if (Array.isArray(res)) return res.map(normalizeRule)
  if (res && typeof res === 'object') {
    const arr = (res as Record<string, unknown>).rules
    if (Array.isArray(arr)) return arr.map(r => normalizeRule(r as ServerRule))
  }
  return []
}

/** 保存時に送る本体。level ではなく severity を送る（DB の列は severity）。 */
export function saveBody(rule: {
  name: string
  type: RuleType
  content: string
  level: RuleLevel
  platform?: string[]
}) {
  return {
    name: rule.name,
    type: rule.type,
    content: rule.content,
    severity: severityFromLevel(rule.level),
    platform: rule.platform ?? ['windows', 'linux', 'macos'],
    source: 'custom',
  }
}

/** `POST /api/v1/rules/test-content` の応答。 */
export interface TestResult {
  matched: boolean
  matched_terms: string[]
  note: string
  eval_time_ms: number
}

export function normalizeTestResult(raw: unknown): TestResult {
  const o = (raw ?? {}) as Record<string, unknown>
  return {
    matched: o.matched === true,
    matched_terms: Array.isArray(o.matched_terms) ? o.matched_terms as string[] : [],
    // **note を捨てない。** サーバは「キーワードによる簡易評価」だと
    // 明示して返している。それを落とすと、画面の「マッチしました」が
    // 完全な Sigma 評価の結果として読まれる。
    note: typeof o.note === 'string' ? o.note : '',
    eval_time_ms: typeof o.eval_time_ms === 'number' ? o.eval_time_ms : 0,
  }
}
