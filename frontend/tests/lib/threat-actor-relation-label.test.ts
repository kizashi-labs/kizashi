import { describe, expect, it } from 'vitest'
import { relationLabel } from '@/lib/threatActorLabels'

// 関連アクターの語は、STIX の relationship_type を日本語にし、向きも出す。
// 知らない語は捨てずにそのまま出す（手入力の語やまだ訳していない語）。
describe('relationLabel', () => {
  it('STIX の語を訳す', () => {
    expect(relationLabel({ relationship: 'attributed-to', direction: 'outgoing' })).toBe('帰属')
  })
  it('相手が主語の関係は向きを添える', () => {
    expect(relationLabel({ relationship: 'attributed-to', direction: 'incoming' })).toBe('帰属（相手から）')
  })
  it('知らない語はそのまま出す', () => {
    expect(relationLabel({ relationship: 'mentors' })).toBe('mentors')
  })
})
