// 空・欠落・壊れた日時を「Invalid Date」と出さずに「—」にする。
// `new Date('').toLocaleString()` は例外を投げず "Invalid Date" を返すので、
// 画面には英語の Invalid Date がそのまま並んでいた（2026-12-11 の全画面巡回:
// /admin/threat-intelligence の有効期限・/threat-modeling/advanced の最終更新ほか）。

type Kind = 'datetime' | 'date' | 'time'

export function safeDate(
  value: string | number | null | undefined,
  kind: Kind = 'datetime',
  opts?: Intl.DateTimeFormatOptions,
  locale = 'ja-JP',
): string {
  if (value === null || value === undefined || value === '') return '—'
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return '—'
  if (kind === 'date') return d.toLocaleDateString(locale, opts)
  if (kind === 'time') return d.toLocaleTimeString(locale, opts)
  return d.toLocaleString(locale, opts)
}
