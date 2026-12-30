/**
 * セキュリティ研修の型と語彙。
 *
 * **画面とサーバで語彙が一致していませんでした。**
 *
 *   種別  画面 video / quiz / simulation / live / document
 *         表   awareness / technical / compliance / leadership / phishing
 *         → **重なりがゼロ。** `TYPE_BADGES[p.type].cls` は必ず
 *           undefined 参照になる。一覧が常に空（サーバが 501）だった
 *           ので、誰も踏まなかっただけ。
 *
 *   状態  画面 completed / in_progress / not_started / overdue
 *         表   enrolled / in_progress / completed / failed / expired
 *         → `enrolled` / `failed` / `expired` の3つが落ちる。
 *
 * ★**分析画面のカテゴリも別物でした** —— phishing / malware / policy /
 * password / social_engineering。表の CHECK と重なるのは `phishing` だけ
 * です。画面の語彙に寄せると、**保存の瞬間に 23514 で弾かれる値を
 * 選べる画面**になります。ここは表の語彙を正とします。
 *
 * ★**`department` はどの表にもありません**（`users` にも）。画面は
 * 「営業 62% / 人事 71% / マーケティング 68%」を固定で描いていました。
 * 部署別の低評価は人事上の判断に使われうるので、作り物のまま置けません。
 */

export type ProgramType =
  | 'awareness' | 'technical' | 'compliance' | 'leadership' | 'phishing'

export type EnrollmentStatus =
  | 'enrolled' | 'in_progress' | 'completed' | 'failed' | 'expired'

export const PROGRAM_TYPES: ProgramType[] =
  ['awareness', 'technical', 'compliance', 'leadership', 'phishing']

export const ENROLLMENT_STATUSES: EnrollmentStatus[] =
  ['enrolled', 'in_progress', 'completed', 'failed', 'expired']

export const TYPE_BADGES: Record<ProgramType, { label: string; cls: string }> = {
  awareness:  { label: '意識向上',   cls: 'bg-blue-500/20 text-blue-400' },
  technical:  { label: '技術',       cls: 'bg-purple-500/20 text-purple-400' },
  compliance: { label: '法令順守',   cls: 'bg-teal-500/20 text-teal-400' },
  leadership: { label: 'マネジメント', cls: 'bg-gray-500/20 text-gray-300' },
  phishing:   { label: 'フィッシング', cls: 'bg-orange-500/20 text-orange-400' },
}

export const STATUS_BADGES: Record<
  EnrollmentStatus,
  { label: string; cls: string; pulse: boolean }
> = {
  enrolled:    { label: '登録済',   cls: 'bg-gray-500/20 text-gray-300',   pulse: false },
  in_progress: { label: '進行中',   cls: 'bg-blue-500/20 text-blue-400',   pulse: true },
  completed:   { label: '完了',     cls: 'bg-green-500/20 text-green-400', pulse: false },
  failed:      { label: '不合格',   cls: 'bg-red-500/20 text-red-400',     pulse: false },
  expired:     { label: '期限切れ', cls: 'bg-orange-500/20 text-orange-400', pulse: false },
}

export function typeBadge(t: string) {
  return TYPE_BADGES[t as ProgramType] ??
    { label: t || '—', cls: 'bg-gray-500/20 text-gray-300' }
}

export function statusBadge(s: string) {
  return STATUS_BADGES[s as EnrollmentStatus] ??
    { label: s || '—', cls: 'bg-gray-500/20 text-gray-300', pulse: false }
}

// ── サーバが返す形 ──────────────────────────────────────────────────

export interface Program {
  id: string
  name: string
  description: string
  program_type: string
  target_audience: string[]
  required_for_roles: string[]
  duration_hours: number
  passing_score: number
  certification_valid_days: number
  modules: string[]
  enabled: boolean
  created_at: string
}

export interface Enrollment {
  id: string
  program_id: string
  program_name: string
  user_id: string
  username: string
  status: string
  score: number | null
  progress_pct: number
  enrolled_at: string
  started_at: string | null
  completed_at: string | null
  expires_at: string | null
  attempts: number
}

/** プログラム別の集計。**割合の分母も一緒に返る。** */
export interface CourseStat {
  id: string
  name: string
  program_type: string
  duration_min: number
  passing_score: number
  enrolled: number
  completed: number
  completion_rate: number
  pass_rate: number
  avg_score: number
  scored: number
  score_buckets: number[]
  failed_users: string[]
  monthly_labels: string[]
  monthly_completions: number[]
  last_activity: string | null
}

/** 受講者別の集計。**部署は無い。** */
export interface LearnerStat {
  user_id: string
  username: string
  courses_total: number
  courses_completed: number
  avg_score: number
  scored: number
  last_activity: string | null
}

export interface ExpiringCert {
  username: string
  program_name: string
  expires_at: string
  days: number
}

export interface MgmtStats {
  programs: number
  learners: number
  enrollments: number
  completed: number
  completion_rate: number
  avg_score: number
  scored: number
  expiring_soon: ExpiringCert[]
  monthly_labels: string[]
  monthly_completions: number[]
}

export const EMPTY_STATS: MgmtStats = {
  programs: 0, learners: 0, enrollments: 0, completed: 0,
  completion_rate: 0, avg_score: 0, scored: 0,
  expiring_soon: [], monthly_labels: [], monthly_completions: [],
}

// ── 表示の小物 ──────────────────────────────────────────────────────

export function fmtDate(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleDateString('ja-JP', { year: 'numeric', month: '2-digit', day: '2-digit' })
}

export function durationMin(hours: number): number {
  return Math.round(hours * 60)
}

/**
 * 割合の表示。
 *
 * **分母が 0 のときは `—` を返します。** 「受講者がいない」と
 * 「全員が落ちた」はどちらも 0% になるので、区別できるようにします。
 */
export function pct(value: number, denominator: number): string {
  if (denominator <= 0) return '—'
  return `${value}%`
}

// ── フィッシング演習 ────────────────────────────────────────────────────
//
// 宛先は `/api/v1/training/campaigns` です（`/admin/training/phishing-campaigns`
// ではありません）。**こちら側は最初から本物でした** —— `training_campaigns`
// を実際に読むハンドラが在り、画面だけが別の綴りを呼んでいました。

export interface PhishingCampaign {
  id: string
  name: string
  campaign_type: string
  status: string
  target_count: number
  sent_count: number
  opened_count: number
  clicked_count: number
  reported_count: number
  scheduled_at: string | null
  completed_at: string | null
  created_at: string
}

export function campaignsFromResponse(res: unknown): PhishingCampaign[] {
  if (Array.isArray(res)) return res as PhishingCampaign[]
  if (res && typeof res === 'object') {
    const v = (res as Record<string, unknown>).campaigns
    if (Array.isArray(v)) return v as PhishingCampaign[]
  }
  return []
}

/** クリック率。**送信数が 0 なら `—`。** 0% と「まだ送っていない」は別。 */
export function clickRate(c: PhishingCampaign): string {
  if (c.sent_count <= 0) return '—'
  return `${Math.round((c.clicked_count / c.sent_count) * 100)}%`
}

/** 報告率。同じく分母を見る。 */
export function reportRate(c: PhishingCampaign): string {
  if (c.sent_count <= 0) return '—'
  return `${Math.round((c.reported_count / c.sent_count) * 100)}%`
}
