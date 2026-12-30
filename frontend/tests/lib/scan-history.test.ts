import { describe, expect, it } from 'vitest'
import { buildScanRows, stoppedScanLabel, type ScanAction } from '@/lib/scanHistory'

const scan = (id: string, at: string, status = 'dispatched'): ScanAction => ({
  id, action_type: 'scan', status, triggered_by: 'u1', triggered_at: at, details: { scan_type: 'full' },
})
const result = (id: string, at: string, details: Record<string, unknown>, status = 'cancelled'): ScanAction => ({
  id, action_type: 'scan_result', status, triggered_by: 'agent', triggered_at: at, details,
})

describe('buildScanRows', () => {
  it('10 分を超えたスキャンも 1 行になる（2026-12-24 の ENDPOINT-01 の記録）', () => {
    const rows = buildScanRows([
      result('r1', '2026-12-24T04:02:59Z', { scanned: 33340, matched: 113, timed_out: true, duration_sec: 3600 }),
      scan('s1', '2026-12-24T03:01:40Z', 'timeout'),
    ])
    expect(rows).toHaveLength(1)
    expect(rows[0]).toMatchObject({
      key: 's1', status: 'cancelled', triggeredBy: 'u1', timedOut: true, scanned: 33340,
      triggeredAt: '2026-12-24T03:01:40Z', completedAt: '2026-12-24T04:02:59Z',
    })
  })

  it('サーバが残した指示の ID を、時刻より優先する', () => {
    const rows = buildScanRows([
      scan('s1', '2026-12-24T03:00:00Z', 'success'),
      scan('s2', '2026-12-24T03:01:00Z'),
      result('r1', '2026-12-24T03:02:00Z', { scan_action_id: 's1', scanned: 1, duration_sec: 5 }, 'success'),
    ])
    expect(rows.map(r => [r.key, r.status])).toEqual([['s1', 'success'], ['s2', 'pending']])
  })

  it('置き換えられたスキャンの結果を、置き換えた側の指示に付けない', () => {
    const rows = buildScanRows([
      scan('s1', '2026-12-24T03:00:00Z', 'timeout'),
      scan('s2', '2026-12-24T03:05:00Z', 'timeout'),
      result('r1', '2026-12-24T03:05:01Z', { scanned: 10, duration_sec: 299 }),
      result('r2', '2026-12-24T03:20:00Z', { scanned: 20, duration_sec: 890 }, 'success'),
    ])
    expect(rows.map(r => [r.key, r.scanned])).toEqual([['s1', 10], ['s2', 20]])
  })

  it('結果の無い指示は、サーバの状態で表す', () => {
    const old = '2020-01-01T00:00:00Z'
    const rows = buildScanRows([scan('a', old), scan('b', old, 'timeout'), scan('c', old, 'failure')])
    expect(rows.map(r => r.status)).toEqual(['pending', 'timeout', 'failed'])
  })

  it('指示が一覧に無い結果も消さず、別の指示と組にしない', () => {
    const rows = buildScanRows([
      scan('s2', '2026-12-24T03:00:00Z'),
      result('r1', '2026-12-24T03:01:00Z', { scan_action_id: 'gone', scanned: 7 }, 'success'),
    ])
    expect(rows.map(r => [r.key, r.status])).toEqual([['s2', 'pending'], ['r1', 'success']])
  })
})

describe('stoppedScanLabel', () => {
  it('時間の上限と、人が止めたのを分ける', () => {
    expect(stoppedScanLabel({ timedOut: true, scanned: 33340, matched: 113 })).toBe('時間の上限で終了 (33340件走査・検知 113件)')
    expect(stoppedScanLabel({ scanned: 5, matched: 0 })).toBe('停止済み (5件走査)')
  })
})
