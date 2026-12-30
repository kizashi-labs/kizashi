import { describe, expect, it } from 'vitest'
import { scanRuleCoverage } from '@/lib/scanRuleCoverage'

// 手動スキャンの結果に、走査器が評価できずに読み込まなかった YARA ルールの本数
// （rules_skipped）を出す。読み込まなかった本はその走査では調べていないので、
// 出さないと「クリーン」が「全ルールで調べて何も無かった」に見える。
describe('scanRuleCoverage', () => {
  it('読み込まなかった本があれば、本数と「調べていない」を言う', () => {
    const c = scanRuleCoverage({ rules_loaded: 1013, rules_skipped: 217 })
    expect(c).not.toBeNull()
    expect(c!.partial).toBe(true)
    expect(c!.summary).toContain('1,013')
    expect(c!.summary).toContain('217')
    expect(c!.badge).toBe('未評価 217本')
  })

  it('全部読み込めたら partial ではない', () => {
    const c = scanRuleCoverage({ rules_loaded: 50, rules_skipped: 0 })
    expect(c!.partial).toBe(false)
    expect(c!.badge).toBeNull()
  })

  // 古い agent は送らない。送られなかったものを「0 本」と言わない。
  it('送られていなければ何も言わない', () => {
    expect(scanRuleCoverage({})).toBeNull()
    expect(scanRuleCoverage({ rules_loaded: 10 })).toBeNull()
  })
})
