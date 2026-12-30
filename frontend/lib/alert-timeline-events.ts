// GET /api/v1/alerts/{id}/timeline は配列ではなく
// { agent_id, events: [...], hourly_alerts, attack_phases, ... } を返す。
// 管理画面のアラート詳細はこれを TimelineEvent[] とみなして `ev.title.includes`
// を呼び、描画が落ちていた（Cannot read properties of undefined (reading 'includes')）。
// 包みから events を取り出し、欠けた項目を空文字で埋める。

export interface AlertTimelineEvent {
  id: string
  timestamp: string
  title: string
  event_type: string
  severity: number | string
  is_alert: boolean
}

// サーバ（timeline.BuildAlertTimeline）は ±6 時間の事象を古い順に返す。先頭から
// limit 件を取ると、前に事象が多いときに当のアラートとその後が切り落とされる
// （Codex の指摘）。当のアラート（id か alert_id が一致する行）を中心に窓を取る。
// 見つからなければ最初のアラート行、それも無ければ先頭から。
export function timelineWindow<T>(list: T[], limit: number, centerIndex: number): T[] {
  if (list.length <= limit) return list
  if (centerIndex < 0) return list.slice(0, limit)
  const start = Math.min(Math.max(0, centerIndex - Math.floor(limit / 2)), list.length - limit)
  return list.slice(start, start + limit)
}

export function alertTimelineEvents(raw: unknown, limit = 50, currentAlertId?: string): AlertTimelineEvent[] {
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === 'object' && Array.isArray((raw as { events?: unknown }).events)
      ? (raw as { events: unknown[] }).events
      : []
  const rec = (e: unknown) => (e && typeof e === 'object' ? e : {}) as Record<string, unknown>
  let center = currentAlertId
    ? list.findIndex(e => rec(e).id === currentAlertId || rec(e).alert_id === currentAlertId)
    : -1
  if (center < 0) center = list.findIndex(e => rec(e).is_alert === true)
  return timelineWindow(list, limit, center).map((e, i) => {
    const o = (e && typeof e === 'object' ? e : {}) as Record<string, unknown>
    return {
      id: typeof o.id === 'string' && o.id ? o.id : `ev-${i}`,
      timestamp: typeof o.timestamp === 'string' ? o.timestamp : '',
      title: typeof o.title === 'string' ? o.title : '',
      event_type: typeof o.event_type === 'string' ? o.event_type : '',
      severity: typeof o.severity === 'number' || typeof o.severity === 'string' ? o.severity : '',
      is_alert: o.is_alert === true,
    }
  })
}
