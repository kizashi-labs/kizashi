import { describe, it, expect } from 'vitest'
import { actorLabels, fieldsFromLabels } from '@/lib/threatActorLabels'

describe('threat actor labels', () => {
  it('入力した項目がラベルを通って戻る（以前は保存されず消えていた）', () => {
    const f = {
      sophistication: 'advanced', sponsorship: 'state', origin_country: 'CN',
      motivation: ['espionage', 'financial'], target_sectors: ['Finance', 'Energy'],
    }
    expect(fieldsFromLabels(actorLabels(f))).toEqual(f)
  })
  it('空の値はラベルにしない・ほかのラベルは無視する', () => {
    expect(actorLabels({ sophistication: ' ', target_sectors: [''] })).toEqual([])
    expect(fieldsFromLabels(['apt', 'sector:Retail', null as unknown as string].filter(Boolean)).target_sectors).toEqual(['Retail'])
    expect(fieldsFromLabels(undefined).motivation).toEqual([])
  })
})
