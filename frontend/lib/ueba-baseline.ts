// ベースライン乖離チャートの目盛り。
//
// ★**空の系列を「NaN」として描かないための関門である。**
//
// **実測 (2026-11-22、検証 EC2)**: 画面の軸ラベルが `NaN` と出ていた。
// 系列は `USE_MOCK ? generateMockBaseline() : []` で、**モック以外では必ず
// 空配列**（過去 7 日の実測を返す口がまだ無い）。空配列に対して
//
//     Math.min(...[])  ===  Infinity
//     Math.max(...[])  === -Infinity
//
// なので `minV = Infinity` / `maxV = -Infinity` となり、目盛りの
// `Math.round(minV + (maxV - minV) * f)` が `NaN` を返していた。
//
// ★**「データが無い」が「NaN」として出ていた。** 読む側からは壊れている
// ようにしか見えず、「取得先がまだ無い」ことが画面から分からない。
// ここで `null` を返し、呼び出し側に空の表示をさせる。

import { canDrawSeries } from './chart-series'

export interface BaselinePoint {
  day: string
  /** x 軸に出す短い別名（曜日）。無ければ day をそのまま使う。 */
  label?: string
  actual: number
  /**
   * ★**null を許す。** 直前の記録が足りずベースラインを
   * 出せないとき、サーバは 0 ではなく null を返す—— 0 だと
   * 「平常は活動が無かった」と読めてしまう。
   */
  baseline: number | null
}

export interface BaselineScale {
  minV: number
  maxV: number
  /** ベースラインの線を描けるか（全点で null でない）。 */
  hasBaseline: boolean
}

/**
 * 目盛りを返す。線が引けないときは `null`（呼び出し側は空の表示にする）。
 *
 * 1 点以下を弾くのは NaN だけが理由ではない。`xScale` が
 * `i / (points.length - 1)` なので、**1 点だと 0 除算で Infinity** になる。
 */
export function baselineChartScale(points: BaselinePoint[]): BaselineScale | null {
  if (points.length < 2) return null

  // 実測の系列が描けなければ、図そのものが描けない。
  const actuals = points.map(p => p.actual)
  if (!canDrawSeries(actuals)) return null

  // ★ベースラインは無くてもよい。全点に値が揃っているときだけ描く。
  const baselines = points.map(p => p.baseline)
  const hasBaseline =
    baselines.every((v): v is number => v !== null) && canDrawSeries(baselines as number[])

  const allVals = hasBaseline ? [...actuals, ...(baselines as number[])] : actuals

  return {
    minV: Math.max(0, Math.min(...allVals) - 10),
    maxV: Math.max(...allVals) + 10,
    hasBaseline,
  }
}
