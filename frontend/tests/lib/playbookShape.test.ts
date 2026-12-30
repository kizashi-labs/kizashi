import { describe, it, expect } from 'vitest'
import {
  adaptPlaybook, conditionSummary, actionParameters, actionLabel,
  type ServerPlaybook,
} from '@/lib/playbookShape'

// プレイブックビルダーは、サーバが持っていない形（trigger と分岐つきの
// 順序ステップ）を読んでいました。アクションが入っているプレイブックを
// 開いても「ステップがありません」と表示され、トリガーは空欄でした。
//
// この変換は、**サーバが実際に持っているもの**だけを画面の形にします。
// 置き場所の無い項目（timeout_minutes / on_failure / 分岐）は埋めません。

function server(over: Partial<ServerPlaybook> = {}): ServerPlaybook {
  return {
    id: 'pb-1',
    name: 'ランサム対応',
    description: '説明',
    conditions: { min_severity: 8 },
    actions: [
      { type: 'isolate_endpoint' },
      { type: 'notify', title: 'SOC へ通知', message: '至急確認', severity: 9 },
    ],
    is_active: true,
    run_count: 3,
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-02T00:00:00Z',
    ...over,
  }
}

describe('adaptPlaybook', () => {
  it('アクションがステップとして並ぶ — 「ステップがありません」にならない', () => {
    const pb = adaptPlaybook(server())
    expect(pb.steps).toHaveLength(2)
    expect(pb.steps[0].step_number).toBe(1)
    expect(pb.steps[1].step_number).toBe(2)
  })

  it('title が無いアクションは種類の名前で出す（空欄にしない）', () => {
    const pb = adaptPlaybook(server())
    expect(pb.steps[0].title).toBe('端末を隔離')
    expect(pb.steps[1].title).toBe('SOC へ通知')
  })

  it('★サーバが保存しない項目を作らない — timeout や分岐を既定値で埋めない', () => {
    const pb = adaptPlaybook(server())
    const step = pb.steps[0] as unknown as Record<string, unknown>
    for (const k of ['timeout_minutes', 'on_failure', 'yes_branch', 'no_branch', 'type']) {
      expect(step[k]).toBeUndefined()
    }
  })

  it('actions が配列でなくても落ちない（壊れた行も画面に出す）', () => {
    const pb = adaptPlaybook(server({ actions: undefined as never }))
    expect(pb.steps).toEqual([])
  })

  it('config_error をそのまま運ぶ — 「有効」でも実行されない行を見せる', () => {
    const pb = adaptPlaybook(server({ config_error: 'conditions を解釈できません' }))
    expect(pb.configError).toBe('conditions を解釈できません')
  })

  it('updated_at が無ければ created_at を使う', () => {
    const pb = adaptPlaybook(server({ updated_at: undefined as never }))
    expect(pb.updatedAt).toBe('2026-10-01T00:00:00Z')
  })
})

describe('conditionSummary', () => {
  it('条件を 1 行にする', () => {
    expect(conditionSummary({ min_severity: 8, hostname: 'web-01' }))
      .toBe('深刻度 8 以上 / ホスト: web-01')
  })

  it('★条件が空なら「すべてのアラート」 — 空欄にしない', () => {
    // サーバは条件なしを全件一致として扱います（ListActiveForAlert）。
    // 空欄で出すと「設定されていないから動かない」と読み違えます。
    expect(conditionSummary({})).toBe('すべてのアラート')
    expect(conditionSummary(undefined)).toBe('すべてのアラート')
  })

  it('深刻度 0 を落とさない（0 は値）', () => {
    expect(conditionSummary({ min_severity: 0 })).toBe('深刻度 0 以上')
  })
})

describe('actionParameters', () => {
  it('入っている値だけを並べる', () => {
    expect(actionParameters({ type: 'notify', message: 'x', severity: 5 }))
      .toEqual([{ key: 'severity', value: '5' }, { key: 'message', value: 'x' }])
  })

  it('空の項目は出さない — 「設定されているが空」に見せない', () => {
    expect(actionParameters({ type: 'isolate_endpoint' })).toEqual([])
    expect(actionParameters({ type: 'notify', message: '' })).toEqual([])
  })

  it('severity 0 は出す（0 は値）', () => {
    expect(actionParameters({ type: 'notify', severity: 0 }))
      .toEqual([{ key: 'severity', value: '0' }])
  })
})

describe('actionLabel', () => {
  it('知らない種類は保存されている文字列をそのまま出す（「不明」に丸めない）', () => {
    expect(actionLabel('run_script')).toBe('run_script')
    expect(actionLabel('isolate_endpoint')).toBe('端末を隔離')
  })
})
