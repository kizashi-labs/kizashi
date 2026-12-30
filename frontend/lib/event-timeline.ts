// /admin/event-timeline が GET /api/v1/events を読むための変換。
//
// 実応答（検証 EC2、2026-12-11）:
//   { data: [{ id, agent_id, event_type, timestamp, raw_data: {...} }], page, per_page, total, has_more }
// 画面は `.then(r => r.events)` で読み、undefined を返して react-query の
// 「data is undefined」で赤帯になっていた。絞り込みも `event_type` で送っており、
// サーバは `type` しか読まないので、種類を選んでも全種類が返っていた。
// 事象に severity・hostname・description は無いので、raw_data から説明を組み、
// 重大度は 0（情報）とする（捏造しない）。

export interface TimelineSecurityEvent {
  id: string
  timestamp: string
  event_type: string
  severity: number
  agent_hostname: string
  description: string
}

export function eventTimelineQuery(typeFilter: string, sinceMs: number, now = Date.now()): string {
  const params = new URLSearchParams({ per_page: '100' })
  if (typeFilter !== 'all') params.set('type', typeFilter)
  params.set('from', new Date(now - sinceMs).toISOString())
  return params.toString()
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : typeof v === 'number' ? String(v) : ''
}

export function describeEvent(eventType: string, raw: Record<string, unknown>): string {
  switch (eventType) {
    case 'process': {
      const name = str(raw.command_line) || str(raw.image_path) || str(raw.process_name)
      const action = str(raw.action)
      return [action, name].filter(Boolean).join(' ')
    }
    case 'network': {
      const dst = str(raw.dst_ip) || str(raw.remote_ip) || str(raw.remote_addr)
      const port = str(raw.dst_port) || str(raw.remote_port)
      const proc = str(raw.process_name)
      return [proc, dst ? (port ? `${dst}:${port}` : dst) : ''].filter(Boolean).join(' → ')
    }
    case 'file':
      return [str(raw.action) || str(raw.operation), str(raw.path) || str(raw.file_path)].filter(Boolean).join(' ')
    case 'dns':
      return str(raw.query) || str(raw.domain) || str(raw.query_name)
    case 'auth':
      return [str(raw.username) || str(raw.user), str(raw.result) || str(raw.action)].filter(Boolean).join(' ')
    default:
      return ''
  }
}

export function eventTimelineEvents(resp: unknown): TimelineSecurityEvent[] {
  const list = Array.isArray(resp)
    ? resp
    : resp && typeof resp === 'object' && Array.isArray((resp as { data?: unknown }).data)
      ? (resp as { data: unknown[] }).data
      : []
  return list.map((e, i) => {
    const o = (e && typeof e === 'object' ? e : {}) as Record<string, unknown>
    const raw = (o.raw_data && typeof o.raw_data === 'object' ? o.raw_data : {}) as Record<string, unknown>
    const eventType = str(o.event_type)
    const sev = typeof o.severity === 'number' ? o.severity : 0
    return {
      id: str(o.id) || `ev-${i}`,
      timestamp: str(o.timestamp),
      event_type: eventType,
      severity: sev,
      agent_hostname: str(o.agent_hostname) || str(o.hostname) || str(raw.hostname) || str(o.agent_id).slice(0, 8),
      description: str(o.description) || describeEvent(eventType, raw) || eventType,
    }
  })
}
