/**
 * フォレンジック成果物の画面 (`app/forensics/artifacts`) が扱う形と、
 * サーバが返す形の変換。
 *
 * 画面は `/api/v1/forensics/artifacts` を呼んでいた。**その綴りはサーバに
 * 無い。** 実物は `/api/v1/forensics/jobs` で、表 (`forensics_jobs`) も
 * ハンドラも登録も揃っていた。収集の依頼は `/forensics/collect` ではなく
 * `POST /forensics/jobs`。
 *
 * ★**語彙が 2 つずれている。画面側を表に合わせる。**
 *
 *   種別  画面 memory_dump / process_list / artifact_collect と同じだが、
 *         項目名が `artifact_type`（サーバは `type`）
 *   状態  画面 pending / collecting / ready / failed
 *         表   pending / running  / done  / failed
 *
 * 「それらしく写す」と、依頼して読み直しただけで状態表示が変わる。
 *
 * ★**`file_name` は出どころが無い。** 表に列が無く、書く側もいない
 * （収集結果は `artifact_data` という 1 本の bytea で届く）。画面から外した。
 * 代わりにサーバが `hostname` / `size_bytes` / `sha256` / `completed_at` を
 * 返すようにしてある —— どれも表から取れる値で、**`sha256` は
 * `artifact_data` の実際のハッシュ**。まだ結果が届いていない行では空文字に
 * なるので、画面は「未算出」と書ける（偽の 64 桁を作らない）。
 */

export type JobType = 'memory_dump' | 'process_list' | 'artifact_collect'
export type JobStatus = 'pending' | 'running' | 'done' | 'failed'

export const JOB_TYPES: JobType[] = ['memory_dump', 'process_list', 'artifact_collect']
export const JOB_STATUSES: JobStatus[] = ['pending', 'running', 'done', 'failed']

export const TYPE_LABELS: Record<JobType, string> = {
  memory_dump: 'メモリダンプ',
  process_list: 'プロセス一覧',
  artifact_collect: 'アーティファクト収集',
}

export const STATUS_LABELS: Record<JobStatus, string> = {
  pending: '待機中',
  running: '収集中',
  done: '完了',
  failed: '失敗',
}

/** サーバが返す 1 行（handlers.ForensicsJob の JSON）。 */
export interface ServerJob {
  id?: string
  agent_id?: string
  type?: string
  process_id?: number
  status?: string
  created_at?: string
  created_by?: string
  hostname?: string
  size_bytes?: number
  sha256?: string
  completed_at?: string | null
}

/** 画面が扱う形。**表から取れるものだけ。** */
export interface ForensicJob {
  id: string
  agent_id: string
  hostname: string
  type: JobType
  process_id: number
  status: JobStatus
  size_bytes: number
  /** `artifact_data` の実ハッシュ。結果が届く前は空。 */
  sha256: string
  created_at: string
  completed_at: string | null
}

export function normalizeJob(raw: unknown): ForensicJob {
  const o = (raw ?? {}) as ServerJob
  return {
    id: String(o.id ?? ''),
    agent_id: String(o.agent_id ?? ''),
    // 表示名は `agents` との結合で来る。**無ければ id をそのまま出す**
    // （それらしいホスト名を作らない）。
    hostname: o.hostname || String(o.agent_id ?? ''),
    type: JOB_TYPES.includes(o.type as JobType) ? (o.type as JobType) : 'artifact_collect',
    process_id: typeof o.process_id === 'number' ? o.process_id : 0,
    status: JOB_STATUSES.includes(o.status as JobStatus) ? (o.status as JobStatus) : 'pending',
    size_bytes: typeof o.size_bytes === 'number' ? o.size_bytes : 0,
    sha256: typeof o.sha256 === 'string' ? o.sha256 : '',
    created_at: typeof o.created_at === 'string' ? o.created_at : '',
    completed_at: typeof o.completed_at === 'string' ? o.completed_at : null,
  }
}

/** `GET /forensics/jobs` は配列を返す。将来包まれても剥がせるようにする。 */
export function jobsFromResponse(res: unknown): ForensicJob[] {
  if (Array.isArray(res)) return res.map(normalizeJob)
  if (res && typeof res === 'object') {
    const v = (res as Record<string, unknown>).jobs
    if (Array.isArray(v)) return v.map(normalizeJob)
  }
  return []
}

/** 収集の依頼本体。サーバは `type` を要求する（`artifact_type` ではない）。 */
export function collectBody(in_: { agent_id: string; type: JobType; process_id?: number }) {
  return {
    agent_id: in_.agent_id,
    type: in_.type,
    process_id: in_.process_id ?? 0,
  }
}

export function formatBytes(n: number): string {
  if (n <= 0) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`
}
