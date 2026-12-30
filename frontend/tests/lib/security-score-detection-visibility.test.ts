import { describe, expect, it } from 'vitest'
import { ATTACK_TACTICS, threatDetectionScore, visibilityScore } from '@/lib/securityScore'

// 脅威検知と可視性は、以前は出どころが無く常に「未計測」だった。
// 脅威検知 = 有効な検知ルールが押さえる ATT&CK の戦術の割合（14 戦術が分母）。
// 可視性 = 収集方式を報告する Linux 端末のうち eBPF で集めている割合。
describe('threatDetectionScore', () => {
  it('読めなければ未計測', () => {
    expect(threatDetectionScore(undefined)).toBeNull()
    expect(threatDetectionScore({})).toBeNull()
  })
  it('押さえている戦術の割合（unknown と空の戦術は数えない）', () => {
    expect(threatDetectionScore({
      mitre_coverage: { execution: ['T1059'], persistence: ['T1547'], impact: [], unknown: ['T9999'] },
    })).toBe(Math.round((2 / 14) * 100))
  })
  it('全部押さえれば 100', () => {
    const all = Object.fromEntries(ATTACK_TACTICS.map(t => [t, ['T0000']]))
    expect(threatDetectionScore({ mitre_coverage: all })).toBe(100)
  })
  it('ルールに印が 1 つも無ければ 0（読めたうえで、押さえている戦術が無い）', () => {
    expect(threatDetectionScore({ mitre_coverage: {} })).toBe(0)
  })
})

describe('visibilityScore', () => {
  it('Linux の報告が無ければ未計測（Windows・macOS は報告しない）', () => {
    expect(visibilityScore(undefined)).toBeNull()
    expect(visibilityScore({ telemetry_by_os: { windows: { unreported: 5 } } })).toBeNull()
    expect(visibilityScore({ telemetry_by_os: { linux: { unreported: 3 } } })).toBeNull()
  })
  it('報告する Linux 端末のうち eBPF の割合（unreported は分母に入れない）', () => {
    expect(visibilityScore({
      telemetry_by_os: { linux: { ebpf: 3, poll: 1, unreported: 10 }, windows: { unreported: 4 } },
    })).toBe(75)
  })
  it('巡回・停止・失敗は見えていない部分がある', () => {
    expect(visibilityScore({ telemetry_by_os: { linux: { poll: 1, off: 1, failed: 2 } } })).toBe(0)
  })
})
