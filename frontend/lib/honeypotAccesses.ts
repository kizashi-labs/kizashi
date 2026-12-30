// ハニーポットのアクセスログ（管理画面の「アクセスログ」タブ）。
//
// 以前の画面は `apiFetchList('/api/v1/admin/honeypots/accesses')` を呼んでいたが、
// 2 つの理由で必ず 0 件になっていた（2026-12-04 確認）:
//   1. サーバにそのルートが無く、`/:id` に当たって 404 になっていた
//   2. 応答の包みは `accesses` で、apiFetchList の ARRAY_KEYS に無い。
//      ルートがあっても [] が返っていた
// ★だから `apiFetch` で形を明示して読む。404 や 500 は投げたまま返し、
// 画面は「読めなかった」と「0 件」を分けて出す。

import { apiFetch } from '@/lib/api'

export interface HoneypotAccess {
  id: string
  honeypot_id: string
  /** ハニーポットを消すと記録だけ残り、名前は null になる */
  honeypot_name: string | null
  source_ip: string
  source_port: number | null
  method: string | null
  path: string | null
  user_agent: string | null
  /** 画面の「模擬アクセス」で作った記録（実際のアクセスではない） */
  simulated: boolean
  accessed_at: string
}

export interface HoneypotAccessPage {
  accesses: HoneypotAccess[]
  count: number
  limit: number
  has_more: boolean
}

export const HONEYPOT_ACCESS_LIMIT = 200

export function honeypotAccessesQuery(honeypotId?: string): string {
  const q = new URLSearchParams({ limit: String(HONEYPOT_ACCESS_LIMIT) })
  if (honeypotId) q.set('honeypot_id', honeypotId)
  return q.toString()
}

export async function fetchHoneypotAccesses(honeypotId?: string): Promise<HoneypotAccessPage> {
  // 宛先は文字列のまま書く（宛先の走査ゲートが読めるように）。
  const res = await apiFetch<HoneypotAccessPage>(`/api/v1/admin/honeypots/accesses?${honeypotAccessesQuery(honeypotId)}`)
  if (!res || !Array.isArray(res.accesses)) {
    // 形が違うものを 0 件として出さない。
    throw new Error('アクセスログの応答の形が想定と違います')
  }
  return res
}

/**
 * 「上位攻撃元 IP」に数えるアクセス。模擬アクセスは管理者が画面から作った
 * もので攻撃元ではないので除く。
 */
export function realAccesses(accesses: HoneypotAccess[]): HoneypotAccess[] {
  return accesses.filter(a => !a.simulated)
}

/** 表示用の短縮（null は「—」）。 */
export function clip(s: string | null | undefined, n: number): string {
  if (!s) return '—'
  return s.length > n ? s.substring(0, n) + '…' : s
}
