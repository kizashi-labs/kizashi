/**
 * 特権セッション（PAM）の型。
 *
 * 宛先は `/api/v1/pam/sessions` です。**`/admin/privileged-sessions` では
 * ありません。** 実装は最初から本物で（`pam_sessions` を実際に引きます）、
 * 画面が別の綴りを呼んでいたので **記録があるのに一切見えていません
 * でした。**
 *
 * ★**画面が持っていて、表に出どころが無かったもの:**
 *
 *   session_type       SSH / RDP / DB / WebConsole —— 列がありません。
 *                      アイコンも色もバッジも全部これに乗っていました。
 *   risk_score         列がありません。
 *   bytes_transferred  列がありません。
 *   recording_size_mb  `recording_path` はありますが**大きさの列が
 *                      ありません**。録画が「ある」ことは数えられても、
 *                      何 GB かは誰も知りません。
 *   activity[]         **命令の履歴を残す表がありません。**
 *                      `commands_executed` は件数だけです。
 *
 * ★★**いちばん問題だったのは `LIVE_COMMANDS` です。** 14 個の固定
 * コマンドを1文字ずつタイプライター風に流していました ——
 * `cat /etc/passwd`、`env | grep -i pass`、
 * `curl http://169.254.169.254/latest/meta-data/`（IMDS 窃取）。
 * しかも画面には `SUSPICIOUS_PATTERNS` があり、**作り物のコマンドが
 * 危険判定されて赤く光ります。** 特権セッションの監視画面で、誰も
 * 打っていない命令が「いま実行中」として流れる形でした。表に履歴が
 * 無いので、直す手段もありません。消しました。
 */

/** サーバが返す1行（handlers の PAMSession）。 */
export interface PamSession {
  id: string
  request_id: string
  session_token: string
  started_at: string
  ended_at: string | null
  commands_executed: number
  recording_path: string | null
  is_active: boolean
  target_resource: string
  requester_id: string
  flagged_at: string | null
  flagged_reason: string
  /** 継続時間は **DB が数えた値**。端末の時計に依らない。 */
  duration_seconds: number
}

export interface PamStats {
  pending_count: number
  approved_today: number
  avg_approval_time_minutes: number
  active_sessions: number
  flagged_sessions: number
  started_today: number
  recorded_count: number
}

export const EMPTY_STATS: PamStats = {
  pending_count: 0,
  approved_today: 0,
  avg_approval_time_minutes: 0,
  active_sessions: 0,
  flagged_sessions: 0,
  started_today: 0,
  recorded_count: 0,
}

export function sessionsFromResponse(res: unknown): PamSession[] {
  if (Array.isArray(res)) return res as PamSession[]
  if (res && typeof res === 'object') {
    const v = (res as Record<string, unknown>).sessions
    if (Array.isArray(v)) return v as PamSession[]
  }
  return []
}

/** 状態は3つ。**表にあるのは `is_active` と旗だけ**なので、それで決める。 */
export type SessionState = 'active' | 'ended' | 'flagged'

export function stateOf(s: PamSession): SessionState {
  if (s.flagged_at) return 'flagged'
  return s.is_active ? 'active' : 'ended'
}

export const STATE_LABELS: Record<SessionState, string> = {
  active: '進行中',
  ended: '終了',
  flagged: '要確認',
}

export const STATE_STYLES: Record<SessionState, string> = {
  active: 'bg-green-500/20 text-green-400 border-green-500/30',
  ended: 'bg-gray-500/20 text-gray-300 border-gray-500/30',
  flagged: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
}

export function fmtDuration(seconds: number): string {
  if (seconds < 0) return '—'
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (h > 0) return `${h}時間 ${m}分`
  if (m > 0) return `${m}分`
  return `${seconds}秒`
}

export function fmtTime(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString('ja-JP', {
    month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  })
}

/** 表示名。**`requester_id` しかないので、それをそのまま出す。** */
export function actorOf(s: PamSession): string {
  return s.requester_id || '—'
}

/**
 * 録画の有無。
 *
 * **大きさは返しません。** 画面は「1.2 GB」のように出していましたが、
 * その数字の出どころはどこにもありませんでした。
 */
export function hasRecording(s: PamSession): boolean {
  return !!s.recording_path && s.recording_path !== ''
}
