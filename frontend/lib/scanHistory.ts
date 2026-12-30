// 対応履歴の「スキャン」を、1 回 = 1 行にまとめる。
//
// サーバは指示（scan）と結果（scan_result）を別の行で返す。結果が届くと、
// サーバが結果の details に元の指示の ID（scan_action_id）を残すので、それで
// 組にする。ID の無い過去の記録だけは時刻から推定する。
//
// 以前は「指示から 10 分以内の結果」だけを組にしていた。走査は最長 60 分かかる
// ので、10 分を超えたスキャンは「タイムアウト」と結果の 2 行に割れていた
// （2026-12-24、ENDPOINT-01 で 61 分のスキャンがこの形になった）。

import { scanRuleCoverage, type ScanRuleCounts, type ScanRuleCoverage } from '@/lib/scanRuleCoverage'

/** 対応履歴の行のうち、ここで使う項目 */
export interface ScanAction {
  id: string
  action_type: string
  status: string
  triggered_by: string
  triggered_by_name?: string
  triggered_at: string
  details?: Record<string, unknown>
}

export type ScanRow = {
  type: 'scan'
  key: string
  triggeredAt: string
  triggeredBy?: string
  triggeredByName?: string
  completedAt?: string
  status: 'pending' | 'success' | 'warning' | 'failed' | 'cancelled' | 'timeout'
  scanType?: string
  target?: string
  scanned?: number
  matched?: number
  matches?: { file: string; rule: string; sha256?: string; size?: number }[]
  /** 時間の上限で途中まで。利用者が止めたのとは違う */
  timedOut?: boolean
  // 走査器が読み込んだ / 評価できずに読み込まなかった YARA ルールの本数（古い agent は null）
  ruleCoverage?: ScanRuleCoverage | null
}

type ResultDetails = {
  scan_action_id?: string
  target?: string
  scanned?: number
  matched?: number
  matches?: ScanRow['matches']
  timed_out?: boolean
  duration_sec?: number
} & ScanRuleCounts

const MINUTE = 60 * 1000
// 指示を出してから走査が始まるまでに見込む最長の時間（サーバの scanStartSlack と同じ）
const START_SLACK_MS = 30 * MINUTE
// 所要時間を送らない古い agent の結果で遡る範囲
const UNKNOWN_DURATION_WINDOW_MS = 10 * MINUTE

const at = (a: ScanAction) => new Date(a.triggered_at).getTime()

/** 結果に元の指示の ID が無いとき、走査の開始時刻より前で最も新しい指示を選ぶ */
function guessScan(result: ScanAction, scans: ScanAction[], paired: Map<string, ScanAction>) {
  const duration = (result.details as ResultDetails | undefined)?.duration_sec
  const known = typeof duration === 'number' && duration >= 0
  const start = at(result) - (known ? duration * 1000 : 0)
  const window = known ? START_SLACK_MS : UNKNOWN_DURATION_WINDOW_MS
  return scans
    .filter(s => !paired.has(s.id) && s.status !== 'failure' && at(s) <= start && start - at(s) <= window)
    .sort((a, b) => at(b) - at(a))[0]
}

/** 結果の無い指示の状態。待つ期限はサーバが決める（store.ScanResultDeadline） */
function statusWithoutResult(status: string): ScanRow['status'] {
  switch (status) {
    case 'pending':
    case 'dispatched':
    case 'running':
      return 'pending'
    case 'failure':
      return 'failed'
    default:
      return 'timeout'
  }
}

export function buildScanRows(actions: ScanAction[]): ScanRow[] {
  const scans = actions.filter(a => a.action_type === 'scan')
  const results = actions.filter(a => a.action_type === 'scan_result').sort((a, b) => at(a) - at(b))

  const paired = new Map<string, ScanAction>()
  const unlinked: ScanAction[] = []
  for (const r of results) {
    const id = (r.details as ResultDetails | undefined)?.scan_action_id
    if (id && !paired.has(id) && scans.some(s => s.id === id)) paired.set(id, r)
    else unlinked.push(r)
  }
  const orphans: ScanAction[] = []
  for (const r of unlinked) {
    // ID はあるのに指示が一覧に無い（ページの外）ものは、別の指示と組にしない
    const linked = (r.details as ResultDetails | undefined)?.scan_action_id
    const scan = linked ? undefined : guessScan(r, scans, paired)
    if (scan) paired.set(scan.id, r)
    else orphans.push(r)
  }

  const row = (issued: ScanAction, result?: ScanAction): ScanRow => {
    const d = (result?.details ?? {}) as ResultDetails
    return {
      type: 'scan',
      key: issued.id,
      triggeredAt: issued.triggered_at,
      triggeredBy: issued.triggered_by,
      triggeredByName: issued.triggered_by_name,
      completedAt: result?.triggered_at,
      status: result ? (result.status as ScanRow['status']) : statusWithoutResult(issued.status),
      scanType: (issued.details as { scan_type?: string } | undefined)?.scan_type,
      target: d.target,
      scanned: d.scanned,
      matched: d.matched,
      matches: d.matches,
      timedOut: d.timed_out === true,
      ruleCoverage: scanRuleCoverage(d),
    }
  }
  return [...scans.map(s => row(s, paired.get(s.id))), ...orphans.map(r => row(r, r))]
}

/** 途中で終わったスキャンの表示。時間の上限と、人が止めたのを分ける */
export function stoppedScanLabel(row: Pick<ScanRow, 'timedOut' | 'scanned' | 'matched'>): string {
  const head = row.timedOut ? '時間の上限で終了' : '停止済み'
  const hits = (row.matched ?? 0) > 0 ? `・検知 ${row.matched}件` : ''
  return `${head} (${row.scanned ?? 0}件走査${hits})`
}
