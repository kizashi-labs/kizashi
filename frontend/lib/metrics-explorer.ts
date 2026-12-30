/**
 * `/admin/metrics-explorer` が読む、セキュリティ指標の時系列。
 *
 * ★**この画面は宛先を間違えていました。** `/api/v1/metrics/*` を叩いて
 * いましたが、そちらのハンドラが読む `security_metrics` 表は
 * **誰も書いていません**（migration 105 で作られたまま）。値を書いているのは
 * `internal/scheduler/security_metrics_collector.go` で、書き先は
 * `security_metrics_history` —— こちらを読むのは
 * `/api/v1/admin/security-metrics*` の方です。
 *
 * 宛先違いは4か所で同時に起きていて、**どれも画面には出ませんでした**:
 *
 *	引数名   metric=          サーバは metric_name= を要求 → 必ず 400
 *	応答の鍵 res.points       サーバは data を返す
 *	一覧の鍵 res.names        サーバは metric_names を返す（しかもオブジェクト）
 *	要約の形 {metrics,endpoints} サーバはスカラー6個の map
 *
 * 400 は `.catch(() => null)` が飲み、`?? generatePoints(50, 20, 14)` が
 * **折れ線そのものを生成**していました。CSV エクスポートもその作り物を
 * 書き出します。グラフは一度も本物を映していません。
 *
 * 生きている宛先の語彙は `app/admin/security-metrics/page.tsx` が既に
 * 使っているものと同じです。**2つ目の語彙を作らない**ため、ここに寄せます。
 */

/** サーバが受け付ける集計期間。`from`/`to` は受け付けません。 */
export type Period = '1d' | '7d' | '30d'

export const PERIODS: ReadonlyArray<readonly [Period, string]> = [
  ['1d', '24時間'],
  ['7d', '7日'],
  ['30d', '30日'],
] as const

export interface MetricPoint {
  timestamp: string
  value: number
}

export interface MetricSeries {
  name: string
  unit: string
  points: MetricPoint[]
}

/** `/api/v1/admin/security-metrics` が返す1点。 */
interface RawPoint {
  metric_name?: unknown
  metric_value?: unknown
  metric_unit?: unknown
  recorded_at?: unknown
}

/**
 * 収集器が書く指標名の日本語表示。
 * ここに無い名前はそのまま出します —— `POST /admin/security-metrics` で
 * 誰でも新しい名前を記録できるので、**一覧を閉じてはいけません。**
 */
const LABELS: Record<string, string> = {
  total_agents: '登録端末数',
  online_agents: '稼働中の端末',
  open_alerts: '未対応アラート',
  alert_count: 'アラート数 (24時間)',
  critical_alerts: '重大アラート (24時間)',
  open_incidents: '対応中インシデント',
}

export function metricLabel(name: string): string {
  return LABELS[name] ?? name
}

export function seriesFromResponse(res: unknown): MetricSeries[] {
  const raw = (res as { metrics?: unknown })?.metrics
  if (!Array.isArray(raw)) return []

  const byName = new Map<string, MetricSeries>()
  for (const item of raw as RawPoint[]) {
    if (item === null || typeof item !== 'object') continue
    const name = String(item.metric_name ?? '')
    if (name === '') continue
    const timestamp = String(item.recorded_at ?? '')
    if (timestamp === '') continue

    const value = Number(item.metric_value)
    if (!Number.isFinite(value)) continue

    let s = byName.get(name)
    if (s === undefined) {
      s = { name, unit: String(item.metric_unit ?? ''), points: [] }
      byName.set(name, s)
    }
    s.points.push({ timestamp, value })
  }

  // サーバは recorded_at の昇順で返しますが、`name` を指定しない問い合わせでは
  // 指標が混ざって届くので、束ねたあとに各系列を並べ直します。
  for (const s of byName.values()) {
    s.points.sort((a, b) => a.timestamp.localeCompare(b.timestamp))
  }
  return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name))
}

/** 直近の値。**点が無いときは 0 ではなく null**（「0件」と「未取得」は別）。 */
export function latestOf(s: MetricSeries): number | null {
  return s.points.length > 0 ? s.points[s.points.length - 1].value : null
}

/** 期間の最初の値。増減の比較対象。 */
export function firstOf(s: MetricSeries): number | null {
  return s.points.length > 0 ? s.points[0].value : null
}

/**
 * 変化率 (%)。**比較できないときは null を返します。**
 *
 * 分母が 0 のときに 0 を返すと「変化なし」に見えますが、
 * 0 件から 5 件になったのは変化なしではありません。
 */
export function changePct(s: MetricSeries): number | null {
  const now = latestOf(s)
  const before = firstOf(s)
  if (now === null || before === null) return null
  if (before === 0) return null
  return ((now - before) / before) * 100
}

export function formatPoint(iso: string, period: Period): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  if (period === '1d') {
    return d.toLocaleTimeString('ja-JP', { hour: '2-digit', minute: '2-digit' })
  }
  return d.toLocaleDateString('ja-JP', { month: '2-digit', day: '2-digit' })
}

/** CSV。**作り物ではなく、画面に出ている点をそのまま書き出します。** */
export function toCsv(s: MetricSeries): string {
  return ['timestamp,value', ...s.points.map(p => `${p.timestamp},${p.value}`)].join('\n')
}
