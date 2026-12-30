// 系列が描けるかどうか。
//
// ★**空の系列を「NaN」や「-Infinity」として描かないための判定である。**
//
// 空配列に対して `Math.min(...[])` は `Infinity`、`Math.max(...[])` は
// `-Infinity` を返す。これを軸や目盛りに通すと
//
//     Math.round(minV + (maxV - minV) * f)   →  NaN
//
// となり、**「データが無い」が「NaN」として画面に出る**。読む側からは壊れて
// いるようにしか見えず、「取得先がまだ無い」「まだ記録がない」ことが分からない。
//
// 1 点のときも描けない。折れ線の x 座標は `i / (values.length - 1)` なので、
// **1 点だと 0 除算**になる（空とは別の壊れ方をする）。
//
// **実測 (2026-11-22、検証 EC2)**: /ueba の「ベースライン乖離チャート」の軸が
// `NaN` と出ていた。系列は本番では必ず空配列だった。

/** 折れ線・棒を描ける系列か。false のときは呼び出し側が空の表示をする。 */
export function canDrawSeries(values: number[]): boolean {
  if (values.length < 2) return false
  // NaN・Infinity が 1 つでも混ざれば、目盛り全体が NaN になる。
  return values.every(v => Number.isFinite(v))
}
