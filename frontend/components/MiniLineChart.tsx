'use client'

import { canDrawSeries } from '@/lib/chart-series'

// 月次の小さな折れ線。
//
// ★**空の系列を黙って平らな図として描かない。** 系列が空でも月名のラベルだけは
// 並ぶので、**「活動がなかった」と読めてしまう**。空のときはそう書く。
//
// **実測 (2026-11-22)**: `/api/v1/admin/feed-analytics` は月次の配列を空で返す
// 経路が 2 本ある —— 列が NULL のとき（`COALESCE(monthly_hit_rate,'[]')`）と、
// `feed_analytics` 表が無いときの既定行（`buildDefaultFeeds` は 3 本とも空配列）。

export function MiniLineChart({
  data,
  color,
  label,
  months,
}: {
  data: number[]
  color: string
  label: string
  months: string[]
}) {
  if (!canDrawSeries(data)) {
    return (
      <div>
        <p className="text-[#7d92b0] text-xs mb-1">{label}</p>
        <div className="h-12 flex items-center justify-center rounded-sm border border-dashed border-[#1e2d42]">
          <span className="text-[#3d5068] text-[10px]">月次の記録がありません（未観測）</span>
        </div>
      </div>
    )
  }

  const max = Math.max(...data) * 1.1
  const min = Math.min(...data) * 0.9
  const W = 200, H = 50
  const pts = data.map((v, i) => {
    const x = (i / (data.length - 1)) * W
    const y = H - ((v - min) / (max - min || 1)) * H
    return `${x},${y}`
  }).join(' ')

  return (
    <div>
      <p className="text-[#7d92b0] text-xs mb-1">{label}</p>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-12">
        <polyline fill="none" stroke={color} strokeWidth="2" points={pts} />
        {data.map((v, i) => {
          const x = (i / (data.length - 1)) * W
          const y = H - ((v - min) / (max - min || 1)) * H
          return <circle key={i} cx={x} cy={y} r="3" fill={color} />
        })}
      </svg>
      <div className="flex justify-between">
        {months.map(m => <span key={m} className="text-[#3d5068] text-[9px]">{m}</span>)}
      </div>
    </div>
  )
}
