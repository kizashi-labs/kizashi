// エグゼクティブ画面（/executive）の「検知」の数字。
//
// **出どころの無い数字を出さない。** 以前の画面は `/metrics/detection-stats` に
// MTTD・MTTR・前月比・業界平均・30 日のインシデント数・ブロック数・脅威の
// 種類別内訳を求めていたが、この API はどれも返さない。本番では毎回空の既定値に
// 落ち、「MTTD 0 時間」「+0時間 悪化」（赤）「業界平均より優秀」が出ていた。
//
// ここでは出どころのある数字だけを組み立て、無いものは null（＝未計測）にする。
//   MTTD・MTTR・重大度別の件数  … `/api/v1/soc-metrics/summary?days=30`
//   未解決のクリティカル        … `/api/v1/dashboard/detection-rate`（直近 7 日）
//   前月比・業界平均・インシデント数・ブロック数 … 出どころが無い

/** 画面が描く形。null は未計測。 */
export interface DetectionView {
  mttd_hours: number | null
  mttd_trend: number | null
  mttd_benchmark: number | null
  mttr_hours: number | null
  mttr_trend: number | null
  mttr_benchmark: number | null
  incidents_30d: number | null
  /** 過去 30 日に発生したクリティカル（重大度 9 以上）。 */
  critical_alerts: number | null
  /** 直近 7 日に発生し、まだ閉じていないクリティカル。 */
  open_critical: number | null
  blocked_threats: number | null
  threat_categories: { name: string; count: number }[]
  /** 内訳が何の内訳か（見出しに出す）。 */
  categories_label: string
}

function isNum(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v)
}

/**
 * 平均時間。サーバは測れる記録が無いとき 0 を返す（COALESCE）。0 時間は
 * 「即時に見つけた／対応した」ではないので、0 以下は測れなかったと読む。
 */
function hours(v: unknown): number | null {
  if (!isNum(v) || v <= 0) return null
  // 0.05 時間（3 分）未満を小数 1 桁に丸めると「0 時間」に見える。2 桁で出す。
  return v < 0.05 ? Math.round(v * 100) / 100 : Math.round(v * 10) / 10
}

interface SeverityBand {
  severity?: number
  label?: string
  count?: number
}

/**
 * SOC 指標（30 日）とダッシュボードの未解決クリティカルから画面の形を作る。
 * SOC 指標が読めない／形が違うときは null（検知の欄はすべて未計測）。
 */
export function toDetectionView(soc30: unknown, detectionRate: unknown): DetectionView | null {
  const s = soc30 as { mttd_hours?: unknown; mttr_hours?: unknown; total_alerts?: unknown; severity_dist?: unknown } | null
  if (!s || !isNum(s.mttd_hours) || !isNum(s.mttr_hours) || !Array.isArray(s.severity_dist)) return null
  const bands = (s.severity_dist as SeverityBand[]).filter(b => isNum(b.count) && isNum(b.severity))
  const critical = bands.find(b => b.severity === 9)
  // サーバは重大度別の集計に失敗しても空の配列を返す。アラートがあるのに帯が
  // 1 つも無ければ、「0 件」ではなく内訳を読めなかったと読む。
  const breakdownUnread = bands.length === 0 && isNum(s.total_alerts) && s.total_alerts > 0
  const d = detectionRate as { open_critical?: unknown } | null
  return {
    mttd_hours: hours(s.mttd_hours),
    mttd_trend: null,
    mttd_benchmark: null,
    mttr_hours: hours(s.mttr_hours),
    mttr_trend: null,
    mttr_benchmark: null,
    incidents_30d: null,
    // 帯が無ければ、その重大度のアラートは 0 件（severity_dist は件数のある帯だけ返す）。
    critical_alerts: breakdownUnread ? null : critical ? (critical.count as number) : 0,
    open_critical: d && isNum(d.open_critical) ? d.open_critical : null,
    blocked_threats: null,
    threat_categories: bands
      .filter(b => (b.count as number) > 0)
      .map(b => ({ name: b.label || `重大度 ${b.severity}`, count: b.count as number })),
    categories_label: breakdownUnread ? '重大度別の内訳（取得できていません）' : '重大度別の内訳',
  }
}
