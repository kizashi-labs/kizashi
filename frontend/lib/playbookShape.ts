// プレイブックビルダーが読む形を、サーバが実際に返す形から作ります。
//
// ── なぜ変換が要るのか ────────────────────────────────────────────────
//
// サーバの `store.Playbook` が持つのは **条件 1 組とアクション配列**だけです
// (`server/internal/store/playbooks.go`):
//
//     conditions {min_severity, max_severity, rule_name, hostname,
//                 mitre_technique, status}
//     actions    [{type, title?, severity?, message?, user_id?}]
//
// ビルダーの画面は **trigger と、分岐つきの順序ステップ**を読んでいました:
//
//     trigger {trigger_type, alert_severity, alert_category}
//     steps   [{step_number, title, type, action_type, parameters,
//               timeout_minutes, on_failure, yes_branch, no_branch}]
//
// **どれ 1 つもサーバから返っていません。** アクションが 3 つあるプレイブックを
// 開いても「ステップがありません」と表示され、トリガーは空欄でした。
// `step_number` / `timeout_minutes` / `on_failure` / `yes_branch` / `no_branch`
// を置く列は**どこにも無い**（migration にも store にも）ので、
// ★**既定値で埋めると、保存できない値を画面が約束することになります。**
// 無いものは `undefined` のままにして、画面が「—」と出します。
//
// 編集と保存は別の話で、こちらは画面側で止めてあります
// （`POST /api/v1/playbooks` は `actions` を必須にしており、ビルダーが送る
// `{trigger, steps}` は毎回 400 でした）。

/** サーバの conditions。どれも省略されることがあります。 */
export interface ServerPlaybookConditions {
  min_severity?: number
  max_severity?: number
  rule_name?: string
  hostname?: string
  mitre_technique?: string
  status?: string
}

/** サーバの action。`type` 以外は種類によって有無が変わります。 */
export interface ServerPlaybookAction {
  type: string
  title?: string
  severity?: number
  message?: string
  user_id?: string
}

/** `GET /api/v1/playbooks` が `data` に入れて返す 1 件。 */
export interface ServerPlaybook {
  id: string
  name: string
  description?: string
  conditions: ServerPlaybookConditions
  actions: ServerPlaybookAction[]
  is_active: boolean
  run_count: number
  last_run_at?: string
  created_by_name?: string
  created_at: string
  updated_at: string
  /** 条件/アクションを解釈できなかったとき。**有効でも実行されません。** */
  config_error?: string
}

/**
 * 画面に並べる 1 ステップ。
 *
 * ★`timeout_minutes` / `on_failure` / 分岐が無いのは**意図**です。
 * サーバがそれらを保存しないので、埋めれば嘘になります。
 */
export interface BuilderStep {
  id: string
  step_number: number
  title: string
  /** サーバの `action.type` をそのまま。知らない種類も素通しします。 */
  action_type: string
  parameters: { key: string; value: string }[]
}

export interface BuilderPlaybook {
  id: string
  name: string
  description: string
  is_active: boolean
  steps: BuilderStep[]
  /** 条件を人が読める 1 行に。空なら「すべてのアラート」。 */
  conditionSummary: string
  runCount: number
  lastRunAt?: string
  updatedAt: string
  configError?: string
}

/** サーバが実行できるアクションの種類（`internal/playbook` と同じ 4 つ）。 */
export const SERVER_ACTION_LABELS: Record<string, string> = {
  isolate_endpoint: '端末を隔離',
  create_incident: 'インシデントを作成',
  notify: '通知を送る',
  assign_alert: '担当を割り当て',
}

export function actionLabel(type: string): string {
  // ★知らない種類を「不明」に丸めません。**保存されている文字列をそのまま
  // 見せる**ほうが、直す人にとっての手がかりになります。
  return SERVER_ACTION_LABELS[type] ?? type
}

/**
 * action の中身を key/value に開きます。**空の値は出しません。**
 *
 * 画面は「パラメータ」として並べるので、入っていない項目を空欄で並べると
 * 「設定されているが空」に見えます。
 */
export function actionParameters(a: ServerPlaybookAction): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = []
  if (a.severity !== undefined && a.severity !== null) {
    out.push({ key: 'severity', value: String(a.severity) })
  }
  if (a.message) out.push({ key: 'message', value: a.message })
  if (a.user_id) out.push({ key: 'user_id', value: a.user_id })
  return out
}

/**
 * conditions を 1 行にします。
 *
 * ★**条件が空のときは「すべてのアラート」。** 空欄で出すと「条件未設定だから
 * 何も起きない」と読めますが、サーバは条件なしを**全件一致**として扱います
 * （`ListActiveForAlert`）。読み違えると、実際には全アラートで動くものを
 * 止まっていると判断します。
 */
export function conditionSummary(c?: ServerPlaybookConditions): string {
  if (!c) return 'すべてのアラート'
  const parts: string[] = []
  if (c.min_severity !== undefined) parts.push(`深刻度 ${c.min_severity} 以上`)
  if (c.max_severity !== undefined) parts.push(`深刻度 ${c.max_severity} 以下`)
  if (c.rule_name) parts.push(`ルール名: ${c.rule_name}`)
  if (c.hostname) parts.push(`ホスト: ${c.hostname}`)
  if (c.mitre_technique) parts.push(`MITRE: ${c.mitre_technique}`)
  if (c.status) parts.push(`状態: ${c.status}`)
  return parts.length > 0 ? parts.join(' / ') : 'すべてのアラート'
}

/** サーバの 1 件を、画面が並べる形にします。 */
export function adaptPlaybook(sp: ServerPlaybook): BuilderPlaybook {
  const actions = Array.isArray(sp.actions) ? sp.actions : []
  return {
    id: sp.id,
    name: sp.name,
    description: sp.description ?? '',
    is_active: sp.is_active,
    steps: actions.map((a, i) => ({
      // ★id はサーバに無いので位置で作ります。**並べ替えができない以上、
      // 位置以外の同一性は要りません。**
      id: `${sp.id}-${i}`,
      step_number: i + 1,
      title: a.title && a.title !== '' ? a.title : actionLabel(a.type),
      action_type: a.type,
      parameters: actionParameters(a),
    })),
    conditionSummary: conditionSummary(sp.conditions),
    runCount: sp.run_count ?? 0,
    lastRunAt: sp.last_run_at,
    updatedAt: sp.updated_at ?? sp.created_at,
    configError: sp.config_error,
  }
}
