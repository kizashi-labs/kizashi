// トリアージ画面（app/alerts/triage）が GET /api/v1/alerts に送るクエリ。
//
// 見直し B1: 以前の画面はサーバが受けない形で送っていました。
//   - 重大度を 1〜5 で扱い、複数選択を `severity=4,5` で送る → サーバは 1〜10 の
//     整数 1 つ（下限）なので 400
//   - 状態を `status=open,in_progress` で送る → サーバは 1 値の完全一致で、
//     in_progress / closed は表に無い状態 → 0 件
//   - `date_from` / `date_to` / `sort_by` を送る → サーバは読まず、効いたように
//     見えるだけ
// ここでは**サーバが読む名前と値だけ**を組みます。受け口は
// server/internal/api/handlers/alerts_handler.go の List で、
// tests/lib/triage-query.test.ts が両方を突き合わせています。

import { localDayEnd, localDayStart } from './dateRange'

export { localDayEnd, localDayStart }

/** 重大度の区分。サーバの 1〜10 を、一覧画面（app/alerts）と同じ帯で切る。 */
export const SEVERITY_BANDS = [
  { id: 'critical', label: 'CRITICAL', min: 9, max: 10 },
  { id: 'high', label: 'HIGH', min: 7, max: 8 },
  { id: 'medium', label: 'MEDIUM', min: 5, max: 6 },
  { id: 'low', label: 'LOW', min: 1, max: 4 },
] as const

export type SeverityBandId = (typeof SEVERITY_BANDS)[number]['id']

/** 1〜10 の重大度が属する帯。範囲外は undefined。 */
export function severityBandOf(severity: number) {
  return SEVERITY_BANDS.find(b => severity >= b.min && severity <= b.max)
}

/** 一覧が ?status= に受ける状態（表の CHECK と同じ 5 つ）。 */
export const TRIAGE_STATUSES = [
  'open',
  'investigating',
  'resolved',
  'false_positive',
  'auto_resolved',
] as const

export type TriageStatus = (typeof TRIAGE_STATUSES)[number]

/**
 * 並べ替えに受ける列（索引で答えられる列だけ。store.AlertSortColumns）。
 * 重大度は並べ替えられない（索引が migration 596 で落ちている）ので、帯で絞る。
 */
export const TRIAGE_SORT_COLUMNS = ['created_at'] as const

export type TriageSortColumn = (typeof TRIAGE_SORT_COLUMNS)[number]

export interface TriageFilters {
  /**
   * 選んだ重大度の帯。サーバが受けるのは範囲 1 つ（severity / severity_max）
   * なので、**隣り合う帯だけ**を選べる（toggleSeverityBand が保つ）。
   */
  severityBands: SeverityBandId[]
  statuses: TriageStatus[]
  agent: string
  /** YYYY-MM-DD（端末の現地日付）。 */
  dateFrom: string
  dateTo: string
  search: string
}

export interface TriageSort {
  column: TriageSortColumn
  direction: 'asc' | 'desc'
}

/** 選んだ帯をまとめた範囲。何も選ばなければ null。 */
export function severityRange(bands: readonly SeverityBandId[]): { min: number; max: number } | null {
  const picked = SEVERITY_BANDS.filter(b => bands.includes(b.id))
  if (picked.length === 0) return null
  return {
    min: Math.min(...picked.map(b => b.min)),
    max: Math.max(...picked.map(b => b.max)),
  }
}

/**
 * 帯を 1 つ足す／外す。足すときは間の帯も埋め、外すときは外した帯より
 * 片側だけを残す —— 範囲 1 つで表せない選び方（LOW と CRITICAL だけ、など）
 * を作らない。表せない選び方を許すと、送る範囲が画面の選択より広くなる。
 */
export function toggleSeverityBand(current: readonly SeverityBandId[], band: SeverityBandId): SeverityBandId[] {
  const order = SEVERITY_BANDS.map(b => b.id)
  const idx = order.indexOf(band)
  const selected = order
    .map((id, i) => (current.includes(id) ? i : -1))
    .filter(i => i >= 0)
  if (current.includes(band)) {
    // 外す: 外した帯の上下で大きい方の塊を残す（端なら残りがそのまま残る）。
    const above = selected.filter(i => i < idx)
    const below = selected.filter(i => i > idx)
    const keep = above.length >= below.length ? above : below
    return keep.map(i => order[i])
  }
  if (selected.length === 0) return [band]
  const lo = Math.min(idx, ...selected)
  const hi = Math.max(idx, ...selected)
  return order.slice(lo, hi + 1)
}

/** GET /api/v1/alerts のクエリを組む。サーバが読む名前だけを使う。 */
export function buildTriageQuery(
  filters: TriageFilters,
  sort: TriageSort,
  page: number,
  perPage: number,
): URLSearchParams {
  const p = new URLSearchParams()
  p.set('page', String(page))
  p.set('per_page', String(perPage))
  p.set('sort_by', sort.column)
  p.set('sort_dir', sort.direction)
  const range = severityRange(filters.severityBands)
  if (range) {
    p.set('severity', String(range.min))
    p.set('severity_max', String(range.max))
  }
  if (filters.statuses.length) p.set('status', filters.statuses.join(','))
  if (filters.agent) p.set('agent_id', filters.agent)
  const from = filters.dateFrom ? localDayStart(filters.dateFrom) : null
  if (from) p.set('from', from)
  const to = filters.dateTo ? localDayEnd(filters.dateTo) : null
  if (to) p.set('to', to)
  if (filters.search) p.set('search', filters.search)
  return p
}

export const EMPTY_TRIAGE_FILTERS: TriageFilters = {
  severityBands: [],
  statuses: [],
  agent: '',
  dateFrom: '',
  dateTo: '',
  search: '',
}

// 以前の画面が localStorage に保存したプリセットは、重大度を 1〜5
// （`severities: number[]`）、状態を in_progress / closed で持っていました。
// どちらもサーバに効かない値だったので、読み込むときに今の語彙へ移します。
const LEGACY_SEVERITY_TO_BAND: Record<number, SeverityBandId> = {
  5: 'critical',
  4: 'high',
  3: 'medium',
  2: 'low',
  1: 'low',
}
const LEGACY_STATUS: Record<string, TriageStatus> = {
  in_progress: 'investigating',
  closed: 'resolved',
}

const str = (v: unknown) => (typeof v === 'string' ? v : '')

/** 保存されたプリセットの条件を、今の形（サーバが受ける語彙）に揃える。 */
export function normalizeTriageFilters(raw: unknown): TriageFilters {
  const r = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>
  let bands: SeverityBandId[] = []
  const rawBands = Array.isArray(r.severityBands) ? r.severityBands : []
  const legacy = Array.isArray(r.severities) ? r.severities : []
  const wanted = [
    ...rawBands.filter((b): b is SeverityBandId => SEVERITY_BANDS.some(x => x.id === b)),
    ...legacy.map(n => LEGACY_SEVERITY_TO_BAND[Number(n)]).filter(Boolean),
  ]
  for (const b of wanted) {
    if (!bands.includes(b)) bands = toggleSeverityBand(bands, b)
  }
  const statuses: TriageStatus[] = []
  for (const s of Array.isArray(r.statuses) ? r.statuses : []) {
    const v = LEGACY_STATUS[String(s)] ?? String(s)
    if ((TRIAGE_STATUSES as readonly string[]).includes(v) && !statuses.includes(v as TriageStatus)) {
      statuses.push(v as TriageStatus)
    }
  }
  return {
    severityBands: bands,
    statuses,
    agent: str(r.agent),
    dateFrom: /^\d{4}-\d{2}-\d{2}$/.test(str(r.dateFrom)) ? str(r.dateFrom) : '',
    dateTo: /^\d{4}-\d{2}-\d{2}$/.test(str(r.dateTo)) ? str(r.dateTo) : '',
    search: str(r.search),
  }
}

/** 端末の現地日付（YYYY-MM-DD）。toISOString は UTC なので日本の朝 9 時前は前日になる。 */
export function localDateString(d: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}
