import { describe, it, expect } from 'vitest'
import { describeSchedule, parseRecipients } from '@/lib/reportSchedule'

describe('describeSchedule', () => {
  it('頻度ごとに日本語で出す（時は UTC）', () => {
    expect(describeSchedule({ frequency: 'daily', hour: 8 })).toBe('毎日 08:00 (UTC)')
    expect(describeSchedule({ frequency: 'weekly', day_of_week: 1, hour: 0 })).toBe('毎週月曜 00:00 (UTC)')
    expect(describeSchedule({ frequency: 'monthly', day_of_month: 15, hour: 23 })).toBe('毎月15日 23:00 (UTC)')
  })
  it('サーバの既定（曜日なし＝日曜・日なし＝1 日）に合わせる', () => {
    expect(describeSchedule({ frequency: 'weekly', hour: 0 })).toBe('毎週日曜 00:00 (UTC)')
    expect(describeSchedule({ frequency: 'monthly', day_of_month: null, hour: 0 })).toBe('毎月1日 00:00 (UTC)')
  })
})

describe('parseRecipients', () => {
  it('カンマ・空白・改行で分け、形の悪いものを分ける', () => {
    expect(parseRecipients(' a@x.io, b@y.co\nnot-mail  c@z.jp ')).toEqual({
      ok: ['a@x.io', 'b@y.co', 'c@z.jp'],
      bad: ['not-mail'],
    })
  })
  it('空なら 0 件（送信ボタンは押せない）', () => {
    expect(parseRecipients('  ')).toEqual({ ok: [], bad: [] })
  })
})
