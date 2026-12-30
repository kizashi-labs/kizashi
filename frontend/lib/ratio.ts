// 分母が 0・欠落・非有限のときに NaN% / Infinity% を出さないための割り算。
// 2026-12-11 の全画面巡回で、/admin/automation・/admin/security-budget・
// /admin/tip-integration・/reports/security-scorecard が NaN% や +Infinity% を出していた。
// 分母 0 は「0%」ではなく「測れない」なので、表示は「—」にする。

/** num / den。分母が 0 か、どちらかが有限でなければ null。 */
export function safeRatio(num: number | null | undefined, den: number | null | undefined): number | null {
  if (typeof num !== 'number' || typeof den !== 'number') return null
  if (!Number.isFinite(num) || !Number.isFinite(den) || den === 0) return null
  return num / den
}

/** 割合を百分率の文字列で。測れなければ「—」。 */
export function pctOrDash(num: number | null | undefined, den: number | null | undefined, digits = 1, sign = false): string {
  const r = safeRatio(num, den)
  if (r === null) return '—'
  const v = r * 100
  return `${sign && v > 0 ? '+' : ''}${v.toFixed(digits)}%`
}

/** 有限でない値を「—」に。すでに計算済みの数値を表示するとき用。 */
export function finiteOrDash(v: number | null | undefined, digits = 1, suffix = ''): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${v.toFixed(digits)}${suffix}` : '—'
}

/** 配列の平均。空なら null。 */
export function meanOrNull(xs: number[]): number | null {
  const ys = xs.filter(x => typeof x === 'number' && Number.isFinite(x))
  return ys.length === 0 ? null : ys.reduce((s, x) => s + x, 0) / ys.length
}
