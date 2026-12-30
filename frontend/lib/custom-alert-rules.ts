// カスタムアラートルール（/api/v1/custom-alert-rules）の形と、書ける値。
//
// ★**評価する側（server/internal/detection/custom_rules.go）と同じ値だけを置きます。**
// 以前の画面は `process_event` / `equals` / `starts_with` / `threshold` のような、
// サーバのどこにも無い名前を送っていました。サーバは知らない項目を捨てて 201 を
// 返していたので、**作れるのに一度も鳴らないルール**になっていました（2026-12-27）。
// 今はサーバが 400 で断ります。tests/lib/custom-alert-rules-contract.test.ts が
// 種別と演算子を Go の側と突き合わせています。

export interface RuleCondition {
  field: string
  operator: string
  value: string
}

/** 一覧・作成・更新の応答（store.CustomAlertRule）。 */
export interface CustomAlertRule {
  id: string
  name: string
  description: string
  enabled: boolean
  /** 空は「全種別が対象」。 */
  event_type: string
  conditions: RuleCondition[] | null
  threshold_count: number
  time_window_seconds: number
  /** 1〜10。 */
  severity: number
  alert_title: string
  alert_description: string
  mitre_tags: string[] | null
  created_at: string
  updated_at: string
}

/** 作成・更新で送る形（handlers.customAlertRuleRequest）。知らない項目は 400。 */
export interface CustomAlertRuleRequest {
  name: string
  description: string
  event_type: string
  conditions: RuleCondition[]
  threshold_count: number
  time_window_seconds: number
  severity: number
  alert_title: string
  alert_description: string
  mitre_tags: string[]
}

export const OPERATORS: { value: string; label: string }[] = [
  { value: 'eq', label: '等しい' },
  { value: 'ne', label: '等しくない' },
  { value: 'contains', label: '含む' },
  { value: 'regex', label: '正規表現' },
  { value: 'gt', label: 'より大きい' },
  { value: 'gte', label: '以上' },
  { value: 'lt', label: 'より小さい' },
  { value: 'lte', label: '以下' },
]

/** 画面で選べる種別と、その種別のイベントが持つ主な項目（候補。ほかの名前も書ける）。 */
export const EVENT_TYPES: { value: string; label: string; fields: string[] }[] = [
  { value: 'process', label: 'プロセス', fields: ['process_name', 'command_line', 'image_path', 'parent_name', 'parent_image', 'username', 'sha256'] },
  { value: 'network', label: 'ネットワーク', fields: ['dst_ip', 'dst_port', 'src_ip', 'src_port', 'protocol', 'direction', 'process_name', 'image_path'] },
  { value: 'file', label: 'ファイル', fields: ['path', 'operation', 'file_size', 'old_path', 'process_name', 'username'] },
  { value: 'dns', label: 'DNS', fields: ['query', 'query_type', 'answers', 'process_name'] },
  { value: 'auth', label: '認証', fields: ['username', 'source_ip', 'action', 'auth_method', 'success', 'failure_reason'] },
  { value: 'registry', label: 'レジストリ', fields: ['key_path', 'value_name', 'value_data', 'operation', 'process_name'] },
  { value: 'image_load', label: 'モジュール読み込み', fields: ['image_loaded', 'process_name', 'signature_status', 'signed', 'signer'] },
]

export function eventTypeLabel(type: string): string {
  if (!type) return 'すべて'
  return EVENT_TYPES.find(t => t.value === type)?.label ?? type
}

/** 秒を「90秒」「5分」「2時間」にする。割り切れないときに丸めて別の値に見せない。 */
export function formatWindow(seconds: number): string {
  if (seconds > 0 && seconds % 3600 === 0) return `${seconds / 3600}時間`
  if (seconds > 0 && seconds % 60 === 0) return `${seconds / 60}分`
  return `${seconds}秒`
}
