import { describe, it, expect } from 'vitest'
import { describePublishState, summarizeAgentVersions } from '@/components/RuleBundlePublishState'

// 台帳 P4-21: 保存しただけの変更を「届いている」ように見せない。

const base = {
  current_version: 'aaaaaaaa1111',
  rule_count: 3,
  published_version: 'aaaaaaaa1111',
  published_rule_count: 3,
  published_known: true,
  has_unpublished_changes: false,
}

describe('describePublishState', () => {
  it('公開済みで差分が無ければ ok', () => {
    const r = describePublishState(base)
    expect(r.tone).toBe('ok')
    expect(r.text).toContain('公開済み')
  })

  it('未公開の変更があれば pending で、両方の版と本数を出す', () => {
    const r = describePublishState({
      ...base,
      current_version: 'bbbbbbbb2222',
      rule_count: 4,
      has_unpublished_changes: true,
    })
    expect(r.tone).toBe('pending')
    expect(r.text).toContain('未公開の変更があります')
    expect(r.text).toContain('aaaaaaaa')
    expect(r.text).toContain('bbbbbbbb')
    expect(r.text).toContain('edr-cli rules publish')
  })

  it('何も配っていないなら「公開済み」とは言わない', () => {
    const r = describePublishState({ ...base, published_version: '', published_rule_count: 0, has_unpublished_changes: true })
    expect(r.tone).toBe('pending')
    expect(r.text).not.toContain('公開済み')
  })

  it('公開した後に全部無効にしたら「公開済み」と言わず、端末が前の一式を使い続けると言う', () => {
    const r = describePublishState({ ...base, rule_count: 0, current_version: 'eeeeeeee', has_unpublished_changes: true })
    expect(r.tone).toBe('pending')
    expect(r.text).not.toContain('公開済み')
    expect(r.text).toContain('使い続けています')
  })

  it('配布の口を知らないなら、未公開ありともなしとも言わない', () => {
    const r = describePublishState({ ...base, published_known: false, has_unpublished_changes: false })
    expect(r.tone).toBe('unknown')
    expect(r.text).not.toContain('公開済み')
    expect(r.text).not.toContain('未公開の変更')
  })
})

// 台帳 P4-21 の残り 1: 公開中の版と端末ごとの適用版を並べ、食い違う端末を出す。
const agent = (id: string, v: string) => ({
  agent_id: id,
  hostname: id,
  status: 'online',
  agent_version: '1.4.60',
  last_seen: null,
  rule_bundle_version: v,
  rule_bundle_reported_at: v ? '2026-12-16T00:00:00Z' : null,
})

describe('summarizeAgentVersions', () => {
  it('公開中の版と同じ端末・別の版の端末・申告の無い端末を分ける', () => {
    const r = summarizeAgentVersions({
      ...base,
      agents_known: true,
      agents: [agent('ok', 'aaaaaaaa1111'), agent('stale', 'cccccccc3333'), agent('old', '')],
    })
    expect(r.known).toBe(true)
    expect(r.matching).toBe(1)
    expect(r.differing.map((a) => a.agent_id)).toEqual(['stale'])
    expect(r.unreported.map((a) => a.agent_id)).toEqual(['old'])
    expect(r.text).toContain('別の版のまま: 1 台')
  })

  it('申告が無い端末を「届いていない」とは言わない', () => {
    const r = summarizeAgentVersions({ ...base, agents_known: true, agents: [agent('old', '')] })
    expect(r.differing).toHaveLength(0)
    expect(r.text).toContain('申告なし')
    expect(r.text).not.toContain('届いていない')
  })

  it('読めなかったら台数を言わない（0 台・全台未達に見せない）', () => {
    for (const s of [{ ...base, agents_known: false, agents: [] }, { ...base }]) {
      const r = summarizeAgentVersions(s)
      expect(r.known).toBe(false)
      expect(r.text).toContain('分かりません')
      expect(r.text).not.toContain('台')
    }
  })

  it('申告が止まった端末を適用済みに数えない（前の値は残るが、いまの証拠ではない）', () => {
    const stale = {
      ...agent('lost', 'aaaaaaaa1111'),
      last_seen: '2026-12-16T03:00:00Z',
      rule_bundle_reported_at: '2026-12-16T01:00:00Z',
    }
    const fresh = {
      ...agent('ok', 'aaaaaaaa1111'),
      last_seen: '2026-12-16T03:00:30Z',
      rule_bundle_reported_at: '2026-12-16T03:00:30Z',
    }
    const r = summarizeAgentVersions({ ...base, agents_known: true, agents: [stale, fresh] })
    expect(r.matching).toBe(1)
    expect(r.stale.map((a) => a.agent_id)).toEqual(['lost'])
    expect(r.text).toContain('申告が止まっている: 1 台')
  })

  it('上限で切られた一覧を全台の数として言わない', () => {
    const r = summarizeAgentVersions({
      ...base,
      agents_known: true,
      agents_total: 7000,
      agents: [agent('ok', 'aaaaaaaa1111')],
    })
    expect(r.text).toContain('全 7000 台のうち先頭 1 台')
  })

  it('公開中の一式が無ければ一致とは言わない', () => {
    const r = summarizeAgentVersions({
      ...base,
      published_version: '',
      agents_known: true,
      agents: [agent('x', 'aaaaaaaa1111')],
    })
    expect(r.matching).toBe(0)
    expect(r.text).toContain('比べられません')
  })
})
