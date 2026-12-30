import { levelFromSeverity } from './detection-rules'

/**
 * ルール一覧の重大度バッジ（/rules/metrics）。
 *
 * ★サーバ（/api/v1/rules）の `severity` は 1〜10 の**数値**です。以前は
 * 文字列とみなして `severity.toUpperCase()` を呼び、画面ごと落ちていました
 * （`e.toUpperCase is not a function`。2026-12-11 の全画面巡回で検出）。
 * 数値は保存時と同じ対応表（levelFromSeverity）で段階名に直します。
 */
export function severityColor(severity: number | string): { cls: string; label: string } {
  // 数値（1〜10）は保存時と同じ対応表で段階名に直す（lib/detection-rules.ts）
  const num = typeof severity === 'number' ? severity : Number(severity)
  const level = Number.isFinite(num) && String(severity).trim() !== ''
    ? levelFromSeverity(num)
    : String(severity ?? '').toLowerCase()
  switch (level) {
    case 'critical': return { cls: 'bg-red-900/40 text-red-400', label: 'CRITICAL' }
    case 'high': return { cls: 'bg-orange-900/40 text-orange-400', label: 'HIGH' }
    case 'medium': return { cls: 'bg-yellow-900/40 text-yellow-400', label: 'MEDIUM' }
    case 'low': return { cls: 'bg-blue-900/40 text-blue-400', label: 'LOW' }
    case 'informational': return { cls: 'bg-[#1e2d42] text-[#7d92b0]', label: 'INFO' }
    default: return { cls: 'bg-[#1e2d42] text-[#7d92b0]', label: level ? level.toUpperCase() : '—' }
  }
}
