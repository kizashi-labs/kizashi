// レポートの定期配信（/api/v1/reports/schedules）の表示と入力の補助。
// サーバの頻度は daily / weekly / monthly と、曜日（0=日曜）・日（1〜28）・時（UTC）。

export type Frequency = 'daily' | 'weekly' | 'monthly'

export const WEEKDAYS = ['日', '月', '火', '水', '木', '金', '土']

export interface ScheduleTiming {
  frequency: Frequency
  day_of_week?: number | null
  day_of_month?: number | null
  hour: number
}

export function describeSchedule(s: ScheduleTiming): string {
  const at = `${String(s.hour).padStart(2, '0')}:00 (UTC)`
  switch (s.frequency) {
    case 'daily':   return `毎日 ${at}`
    case 'weekly':  return `毎週${WEEKDAYS[s.day_of_week ?? 0] ?? '?'}曜 ${at}`
    case 'monthly': return `毎月${s.day_of_month ?? 1}日 ${at}`
    default:        return String(s.frequency)
  }
}

// 宛先の欄（カンマ・空白・改行区切り）を配列にします。形の悪いものは返して知らせる。
export function parseRecipients(raw: string): { ok: string[]; bad: string[] } {
  const parts = raw.split(/[\s,;、]+/).map(x => x.trim()).filter(Boolean)
  const ok: string[] = [], bad: string[] = []
  for (const p of parts) (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(p) ? ok : bad).push(p)
  return { ok, bad }
}

