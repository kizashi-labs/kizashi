import { describe, it, expect } from 'vitest'
import { baselineChartScale, type BaselinePoint } from '@/lib/ueba-baseline'

// ★**空の系列を「NaN」として描かないこと。**
//
// **実測 (2026-11-22、検証 EC2)**: /ueba の「ベースライン乖離チャート」の
// 軸ラベルが `NaN` と出ていた。系列は
// `USE_MOCK ? generateMockBaseline() : []` で、**モック以外では必ず空配列**。
//
// 「データが無い」が「NaN」として出ていたので、読む側からは壊れているように
// しか見えず、**取得先がまだ無いことが画面から分からなかった**。

/** 目盛りのラベルを、チャートが描くのと同じ式で求める。 */
function axisLabel(minV: number, maxV: number, f: number): number {
  return Math.round(minV + (maxV - minV) * f)
}

describe('ベースライン乖離チャートの目盛り', () => {
  it('★空配列では目盛りを返さない（呼び出し側が空の表示をする）', () => {
    expect(baselineChartScale([])).toBeNull()
  })

  // ★相手役。これが無いと「null を返す」だけの試験になり、
  //   **何から守っているのかが試験から読めない。**
  it('★旧実装の式は、空配列で実際に NaN を返す（守っている対象）', () => {
    const allVals: number[] = []
    const minV = Math.max(0, Math.min(...allVals) - 10)   // Infinity
    const maxV = Math.max(...allVals) + 10                // -Infinity

    expect(minV).toBe(Infinity)
    expect(maxV).toBe(-Infinity)
    expect(Number.isNaN(axisLabel(minV, maxV, 0.25))).toBe(true)
  })

  it('★1 点でも目盛りを返さない（x 軸が 0 除算になる）', () => {
    const one: BaselinePoint[] = [{ day: '月', actual: 30, baseline: 35 }]
    expect(baselineChartScale(one)).toBeNull()

    // 相手役: 1 点だと xScale が Infinity になる。
    expect(0 / (one.length - 1)).toBeNaN()
  })

  it('2 点以上なら、目盛りは有限で minV < maxV', () => {
    const pts: BaselinePoint[] = [
      { day: '月', actual: 30, baseline: 35 },
      { day: '火', actual: 90, baseline: 36 },
    ]
    const scale = baselineChartScale(pts)
    expect(scale).not.toBeNull()
    expect(Number.isFinite(scale!.minV)).toBe(true)
    expect(Number.isFinite(scale!.maxV)).toBe(true)
    expect(scale!.minV).toBeLessThan(scale!.maxV)

    for (const f of [0.25, 0.5, 0.75, 1]) {
      expect(Number.isNaN(axisLabel(scale!.minV, scale!.maxV, f))).toBe(false)
    }
  })

  it('★値に NaN が混ざっていても目盛りを返さない', () => {
    const pts: BaselinePoint[] = [
      { day: '月', actual: 30, baseline: 35 },
      { day: '火', actual: Number.NaN, baseline: 36 },
    ]
    expect(baselineChartScale(pts)).toBeNull()
  })

  it('下限は 0 で止まる（負の目盛りを描かない）', () => {
    const pts: BaselinePoint[] = [
      { day: '月', actual: 1, baseline: 2 },
      { day: '火', actual: 3, baseline: 4 },
    ]
    expect(baselineChartScale(pts)!.minV).toBe(0)
  })
})

describe('ベースラインが無いとき', () => {
  // ★直前の記録が足りなければサーバは null を返す（0 ではない）。
  //   そのときでも**実測の線は描ける**こと。
  const noBase: BaselinePoint[] = [
    { day: '2026-11-17', label: '火', actual: 30, baseline: null },
    { day: '2026-11-18', label: '水', actual: 90, baseline: null },
  ]

  it('★実測だけで目盛りを返し、hasBaseline は false', () => {
    const scale = baselineChartScale(noBase)
    expect(scale).not.toBeNull()
    expect(scale!.hasBaseline).toBe(false)
    expect(Number.isFinite(scale!.minV)).toBe(true)
    expect(Number.isFinite(scale!.maxV)).toBe(true)
  })

  it('★null を 0 として目盛りに入れない', () => {
    // 0 を混ぜると minV が 0 に引き寄せられ、実測の差が潰れる。
    const scale = baselineChartScale(noBase)!
    expect(scale.minV).toBe(20) // min(30,90) - 10
  })

  it('一部の点だけベースラインがあっても描かない', () => {
    const mixed: BaselinePoint[] = [
      { day: '2026-11-17', actual: 30, baseline: 40 },
      { day: '2026-11-18', actual: 90, baseline: null },
    ]
    expect(baselineChartScale(mixed)!.hasBaseline).toBe(false)
  })

  it('全点に揃っていれば描く', () => {
    const full: BaselinePoint[] = [
      { day: '2026-11-17', actual: 30, baseline: 40 },
      { day: '2026-11-18', actual: 90, baseline: 40 },
    ]
    expect(baselineChartScale(full)!.hasBaseline).toBe(true)
  })
})
