// 期間の入力欄を API へ渡す形。
//
// タイムライン画面は日付をそのまま送っていて、サーバが読めずに**期間の指定が
// 丸ごと無視されていた**。アラート・イベント・FIM は `new Date('2026-12-20')`
// （UTC の 0 時 ＝ 日本の 9 時）を開始にしていて、開始日の 0 時〜9 時が抜けていた。
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { readdirSync, readFileSync, statSync } from 'fs'
import path from 'path'
import { dayRangeParams, inDayRange, localDateTime, localDayEnd, localDayStart, toLocalInput } from '@/lib/dateRange'

const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/

// CI は UTC で走る。UTC では「現地の 0 時」と「UTC の 0 時」が同じになって、
// 直したかった間違いを見分けられないので、時刻帯を日本に固定する。
const originalTZ = process.env.TZ
beforeAll(() => {
  process.env.TZ = 'Asia/Tokyo'
  if (new Date(2026, 11, 20).getTimezoneOffset() !== -540) throw new Error('時刻帯を固定できていません')
})
afterAll(() => {
  if (originalTZ === undefined) delete process.env.TZ
  else process.env.TZ = originalTZ
})

describe('日付の入力欄', () => {
  it('現地の 0 時から、その日の終わりまで', () => {
    expect(localDayStart('2026-12-20')).toBe('2026-12-19T15:00:00.000Z')
    expect(localDayEnd('2026-12-20')).toBe('2026-12-20T14:59:59.999Z')
  })
  it('空の側は付けない', () => {
    expect(dayRangeParams('', '')).toEqual({})
    expect(Object.keys(dayRangeParams('2026-12-20', ''))).toEqual(['from'])
    expect(Object.keys(dayRangeParams('', '2026-12-20'))).toEqual(['to'])
  })
  it('画面側の絞り込みも同じ境目', () => {
    const only20 = (at: string) => inDayRange(at, '2026-12-20', '2026-12-20')
    expect(only20('2026-12-19T14:59:59Z')).toBe(false) // 19 日 23:59:59
    expect(only20('2026-12-19T15:00:00Z')).toBe(true) //  20 日 00:00
    expect(only20('2026-12-20T14:59:59Z')).toBe(true) //  20 日 23:59:59
    expect(only20('2026-12-20T15:00:00Z')).toBe(false) // 21 日 00:00
    expect(inDayRange('2026-12-20T00:00:00Z', '', '')).toBe(true)
    expect(only20('')).toBe(false)
  })
})

describe('日時の入力欄', () => {
  it('現地時刻として読み、RFC3339 で出す', () => {
    expect(localDateTime('2026-12-20T10:00')).toBe('2026-12-20T01:00:00.000Z')
    expect(localDateTime('2026-12-20T10:00')).toMatch(RFC3339)
  })
  it('空や日付だけは null', () => {
    expect(localDateTime('')).toBeNull()
    expect(localDateTime('2026-12-20')).toBeNull()
  })
  it('入力欄の値へ戻して往復する', () => {
    expect(toLocalInput(new Date('2026-12-20T01:05:00Z'))).toBe('2026-12-20T10:05')
  })
})

describe('画面が共通の関数を通っている', () => {
  const root = path.join(__dirname, '../..')
  function files(dir: string): string[] {
    return readdirSync(dir).flatMap(n => {
      const p = path.join(dir, n)
      if (statSync(p).isDirectory()) return files(p)
      return /\.tsx?$/.test(n) ? [p] : []
    })
  }
  const all = [...files(path.join(root, 'app')), ...files(path.join(root, 'components'))]
  // `toDate + 'T23:59:59'` は日の終わりを手で組んでいる印。隣の開始日はたいてい
  // `new Date(fromDate)`（UTC の 0 時）になっている。
  const handmade = /\w\s*\+\s*['"`]T(?:23:59|00:00)|\$\{(?:from|to|start|end|since|until|date|filter)\w*\}T(?:23:59|00:00)/

  it('日の境目を手で組んでいる画面が無い', () => {
    expect(all.length).toBeGreaterThan(20)
    expect(handmade.test("new Date(toDate + 'T23:59:59')")).toBe(true)
    const hits = all.filter(f => handmade.test(readFileSync(f, 'utf8'))).map(f => path.relative(root, f))
    expect(hits, '@/lib/dateRange の dayRangeParams / inDayRange を使ってください').toEqual([])
  })

  const page = (p: string) => readFileSync(path.join(root, 'app', p, 'page.tsx'), 'utf8')
  it('アラートの CSV は重大度を範囲で送る', () => {
    const src = page('alerts')
    const csv = src.slice(src.indexOf('function downloadCSV'), src.indexOf('/api/v1/alerts/export'))
    expect(csv).toMatch(/severity: severityMin/)
    expect(csv).toMatch(/severity_max: severityMax/)
    expect(csv).not.toMatch(/\{ severity \}/)
  })
})
