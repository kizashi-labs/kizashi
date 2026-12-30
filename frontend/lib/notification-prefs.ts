/**
 * 個人の通知設定（`app/profile/notifications`）が扱う形と、サーバが返す形の変換。
 *
 * 画面は `/api/v1/profile/notification-preferences` を呼んでいた。**その綴りは
 * サーバに無い。** 実物は `/api/v1/notifications/preferences` で、表
 * (`notification_preferences`) は migration 039 からある。
 *
 * ★**効く設定は 3 つだけ。**
 *
 * 送信側 (`internal/notification/email_notifier.go`) が読むのは
 * `ListEmailEnabled(ctx, severity)` の 3 条件に限られる:
 *
 *   email_enabled = true
 *   email_address <> ''
 *   min_severity <= そのアラートの重大度
 *
 * 画面にはこのほかに Slack・デスクトップ通知・9 種のフィルタ・静穏時間・
 * 曜日・タイムゾーンがあったが、**表に列が無いだけでなく、honor する側も
 * どこにも無い。**
 *
 * これらを保存できるようにするのは害になる。**静穏時間を設定しても深夜に
 * 鳴る**という、守られない約束を作るからだ。効かない設定を保存できることは、
 * 効かないことを隠す。画面から外す。
 *
 * `notify_incidents` / `notify_agent_offline` は表にあるが、送信側は読んで
 * いない。保存はできるので消さないが、**画面では「保存されるが、まだ送信の
 * 判断には使われない」と書く。**
 */

export type MinSeverity = 'critical' | 'high' | 'medium' | 'low'

export const MIN_SEVERITIES: MinSeverity[] = ['critical', 'high', 'medium', 'low']

/** サーバが返す 1 行（store.NotificationPrefs の JSON）。 */
export interface ServerPrefs {
  id?: string
  user_id?: string
  email_enabled?: boolean
  email_address?: string
  min_severity?: string
  notify_incidents?: boolean
  notify_agent_offline?: boolean
}

/** 画面が扱う形。**実際に保存できるものだけ。** */
export interface NotificationPreferences {
  email_enabled: boolean
  email_address: string
  min_severity: MinSeverity
  notify_incidents: boolean
  notify_agent_offline: boolean
}

export const DEFAULT_PREFS: NotificationPreferences = {
  email_enabled: false,
  email_address: '',
  min_severity: 'critical',
  notify_incidents: true,
  notify_agent_offline: false,
}

export function normalizePrefs(raw: unknown): NotificationPreferences {
  const o = (raw ?? {}) as ServerPrefs
  return {
    email_enabled: o.email_enabled === true,
    email_address: typeof o.email_address === 'string' ? o.email_address : '',
    min_severity: MIN_SEVERITIES.includes(o.min_severity as MinSeverity)
      ? (o.min_severity as MinSeverity)
      : 'critical',
    notify_incidents: o.notify_incidents !== false,
    notify_agent_offline: o.notify_agent_offline === true,
  }
}

/**
 * 保存時に送る本体。
 *
 * `notify_*` はサーバ側がポインタで受けるので、**送らないと既定値に戻る。**
 * 常に送る。
 */
export function saveBody(p: NotificationPreferences) {
  return {
    email_enabled: p.email_enabled,
    email_address: p.email_address,
    min_severity: p.min_severity,
    notify_incidents: p.notify_incidents,
    notify_agent_offline: p.notify_agent_offline,
  }
}

export const SEVERITY_LABELS: Record<MinSeverity, string> = {
  critical: '重大以上',
  high: '高以上',
  medium: '中以上',
  low: 'すべて',
}

/**
 * 送信側が読まない設定。画面がそう表示するために名指しする。
 *
 * **「保存できる」と「効く」を同じ顔で並べない。**
 */
export const SAVED_BUT_NOT_HONORED: readonly string[] = [
  'notify_incidents',
  'notify_agent_offline',
]
