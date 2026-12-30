import { describe, it, expect } from 'vitest'
import { enrolledAgentsPath, verdictFromTokenAgents, type TokenEnrolledAgent } from '@/lib/deploymentVerify'

// 見直し B4: 展開ウィザードの「接続を確認」は、既に居る端末を成功に見せていた。
// いまはこのウィザードのトークンで入った端末（サーバが返す一覧）だけで判定する。

const enrolled = (over: Partial<TokenEnrolledAgent> = {}): TokenEnrolledAgent => ({
  agent_id: 'a-1',
  used_at: '2026-12-21T00:00:00Z',
  hostname: 'new-host',
  os_type: 'linux',
  agent_version: '1.4.60',
  status: 'online',
  last_seen: '2026-12-21T00:00:05Z',
  ...over,
})

describe('verdictFromTokenAgents', () => {
  it('このトークンで入った端末が無ければ成功にしない（既存の端末が何台居ても）', () => {
    // サーバはトークンに結ばれた端末だけを返すので、既存の端末は一覧に入らない。
    expect(verdictFromTokenAgents([])).toEqual({ kind: 'none' })
  })

  it('証明書は出たが端末の行がまだ無ければ、登録中として扱う', () => {
    expect(verdictFromTokenAgents([enrolled({ hostname: null, status: null })])).toEqual({
      kind: 'enrolling',
      agentID: 'a-1',
    })
  })

  it('入った端末があれば、その端末を見せる（最後に入ったもの）', () => {
    const v = verdictFromTokenAgents([enrolled(), enrolled({ agent_id: 'a-2', hostname: 'second' })])
    expect(v.kind).toBe('connected')
    if (v.kind === 'connected') expect(v.agent.hostname).toBe('second')
  })
})

describe('enrolledAgentsPath', () => {
  it('トークンの ID で引き、平文のトークンは URL に入らない', () => {
    expect(enrolledAgentsPath('3f1c2a9e-7b4d-4e21-9c0a-5d6e7f8a9b0c')).toBe(
      '/api/v1/settings/enrollment-tokens/3f1c2a9e-7b4d-4e21-9c0a-5d6e7f8a9b0c/agents',
    )
  })
})
