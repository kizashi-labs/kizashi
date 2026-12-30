// 公開版に入っている機能（本流の frontend/lib/edition.ts を差し替えます）。
// ここに並ぶ機能は API も画面も公開版にありません。**名前は本流の型と揃えること**
// —— 本流で増えた名前がここに無ければ、公開版の型検査が落ちて気づけます。
const ABSENT = [
  'alert_heatmap',
  'alert_timeline',
  'api_keys',
  'compliance',
  'custom_fields',
  'dashboard_preferences',
  'favorites',
  'incidents',
  'ioc',
  'process_rules',
  'process_tree',
  'quick_actions',
  'rules',
  'scorecard',
  'soc_metrics',
  'soc_queue',
  'software_inventory',
  'tenants',
  'threat_feeds',
  'threat_hunting',
  'vulnerabilities',
  'watchlist',
] as const

export type EditionFeature = (typeof ABSENT)[number]

const absent: ReadonlySet<string> = new Set<string>(ABSENT)

/** この版にその機能の API と画面があれば true。 */
export function inEdition(feature: EditionFeature): boolean {
  return !absent.has(feature)
}
