import { describe, it, expect } from 'vitest'
import {
  alertAggregatePath, countStatuses, foldSeverity, unresolvedByLevel,
} from '@/lib/alertAggregate'

// /alerts/aggregate への引数は、サーバ（parseAlertAggregateQuery）が受ける名前だけ。
const ACCEPTED = new Set(['status', 'agent_id', 'severity', 'from', 'to', 'interval', 'top_agents'])

describe('alertAggregatePath', () => {
  it('サーバが受ける名前だけで組む', () => {
    const p = alertAggregatePath({
      status: 'open', agentId: 'a1', from: '2026-12-01T00:00:00.000Z', to: '2026-12-02T00:00:00.000Z',
      byDay: true, topAgents: 10,
    })
    const q = new URLSearchParams(p.split('?')[1])
    for (const k of q.keys()) expect(ACCEPTED.has(k), k).toBe(true)
    expect(q.get('interval')).toBe('day')
    expect(q.get('top_agents')).toBe('10')
  })

  it('上位の台数はサーバの上限 1000 に丸める（超えると 400 になる）', () => {
    const q = new URLSearchParams(alertAggregatePath({ topAgents: 5000 }).split('?')[1])
    expect(q.get('top_agents')).toBe('1000')
  })

  it('何も指定しなければ引数を付けない', () => {
    expect(alertAggregatePath({})).toBe('/api/v1/alerts/aggregate')
  })
})

describe('foldSeverity', () => {
  it('1〜10 を levelFromSeverity の境目で 5 段に畳む（20 件を超える件数をそのまま足す）', () => {
    expect(foldSeverity({ '10': 100, '9': 23, '8': 7, '7': 40, '6': 1, '5': 2, '4': 300, '3': 5, '2': 9, '1': 1 }))
      .toEqual({ critical: 123, high: 47, medium: 3, low: 305, informational: 10 })
  })

  it('空・欠けた応答は 0', () => {
    expect(foldSeverity(undefined)).toEqual({ critical: 0, high: 0, medium: 0, low: 0, informational: 0 })
  })
})

describe('countStatuses / unresolvedByLevel', () => {
  const agg = {
    total: 140, by_severity: {}, by_status: { open: 90, investigating: 10, resolved: 40 },
    cells: [
      { status: 'open', severity: 9, count: 50 },
      { status: 'open', severity: 2, count: 40 },
      { status: 'investigating', severity: 7, count: 10 },
      { status: 'resolved', severity: 9, count: 40 },
    ],
  }
  it('状態の集合で数える', () => {
    expect(countStatuses(agg.by_status, ['resolved'])).toBe(40)
    expect(countStatuses(undefined, ['resolved'])).toBe(0)
  })
  it('未解決（open・investigating）を 4 段で数え、informational は低へ寄せる', () => {
    expect(unresolvedByLevel(agg)).toEqual({ critical: 50, high: 10, medium: 0, low: 40 })
  })
})
