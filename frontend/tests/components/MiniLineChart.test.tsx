import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MiniLineChart } from '@/components/MiniLineChart'

// ★**空の系列を、平らな図として黙って描かないこと。**
//
// **実測 (2026-11-22)**: `/api/v1/admin/feed-analytics` は月次の配列を空で返す
// 経路が 2 本ある（列が NULL のときの `COALESCE(...,'[]')` と、表が無いときの
// 既定行 `buildDefaultFeeds`）。以前の実装は空配列でも月名のラベルだけを並べた
// 図を描いたので、**「活動がなかった」と読めてしまった**。
//
// 同じ日に /ueba の「ベースライン乖離チャート」が、空配列から
// `Math.min(...[]) === Infinity` を経て軸に `NaN` を描いていた。症状は違うが
// 原因は同じ（空の系列を描こうとしている）。

const MONTHS = ['11月', '12月', '1月', '2月', '3月', '4月']

function renderChart(data: number[]) {
  return render(
    <MiniLineChart data={data} color="#22c55e" label="ヒット率トレンド (%)" months={MONTHS} />,
  )
}

describe('MiniLineChart', () => {
  it('★空の系列では「記録がありません」と出し、図を描かない', () => {
    const { container } = renderChart([])

    expect(screen.getByText(/記録がありません/)).toBeTruthy()
    expect(container.querySelector('polyline')).toBeNull()
    // 月名だけが並ぶと「活動がなかった」と読めるので、ラベルも出さない。
    expect(screen.queryByText('11月')).toBeNull()
  })

  it('空でも、どの図が空なのかは分かる（見出しは残す）', () => {
    renderChart([])
    expect(screen.getByText('ヒット率トレンド (%)')).toBeTruthy()
  })

  it('★1 点でも描かない（x 座標が 0 除算になる）', () => {
    const { container } = renderChart([12])
    expect(container.querySelector('polyline')).toBeNull()

    // 相手役: 1 点だと i / (length - 1) が NaN になる。
    expect(0 / (1 - 1)).toBeNaN()
  })

  it('2 点以上なら折れ線を描き、座標に NaN が入らない', () => {
    const { container } = renderChart([10, 20, 15])

    const poly = container.querySelector('polyline')
    expect(poly).not.toBeNull()

    const pts = poly!.getAttribute('points') ?? ''
    expect(pts).not.toBe('')
    expect(pts).not.toMatch(/NaN|Infinity/)
    expect(container.querySelectorAll('circle').length).toBe(3)
    expect(screen.getByText('11月')).toBeTruthy()
  })

  it('★値に NaN が混ざっていたら描かない（座標が NaN になる）', () => {
    const { container } = renderChart([10, Number.NaN, 15])
    expect(container.querySelector('polyline')).toBeNull()
    expect(screen.getByText(/記録がありません/)).toBeTruthy()
  })
})
