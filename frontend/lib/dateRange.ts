// 画面の日付・日時の入力欄を、API が読む RFC3339 に直す。
//
// ★**入力欄の値をそのまま送ったり `new Date()` に渡したりしないこと。**
//   - `<input type="date">` の値は "2026-12-20"。サーバは RFC3339 しか読まない。
//     そのまま送っていたタイムライン画面では、期間の指定が丸ごと無視されていた
//   - `new Date('2026-12-20')` は**現地ではなく UTC の 0 時**（日本では 9 時）。
//     アラート・イベント・FIM の画面では、開始日の 0 時〜9 時が抜けていた
//   - `<input type="datetime-local">` の値は "2026-12-20T10:00"。時刻帯が無いので
//     これも RFC3339 ではない

/** 現地日付の始まり（00:00:00.000）を RFC3339 で。読めなければ null。 */
export function localDayStart(date: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date)
  if (!m) return null
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 0, 0, 0, 0)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}

/** 現地日付の終わり（23:59:59.999）を RFC3339 で。読めなければ null。 */
export function localDayEnd(date: string): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date)
  if (!m) return null
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59, 999)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}

/** 日時の入力欄（"YYYY-MM-DDTHH:mm"、現地時刻）を RFC3339 で。読めなければ null。 */
export function localDateTime(value: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(value)) return null
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}

/** Date を日時の入力欄の値（"YYYY-MM-DDTHH:mm"、現地時刻）にする。 */
export function toLocalInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

/** 日付の入力欄 2 つを、期間のクエリ（空の側は付けない）にする。 */
export function dayRangeParams(from: string, to: string): { from?: string; to?: string } {
  const start = localDayStart(from)
  const end = localDayEnd(to)
  return { ...(start && { from: start }), ...(end && { to: end }) }
}

/** 時刻が、日付の入力欄 2 つで選んだ期間（両端の日を含む・現地）に入るか。空の側は絞らない。 */
export function inDayRange(at: string, from: string, to: string): boolean {
  const start = localDayStart(from)
  const end = localDayEnd(to)
  if (!start && !end) return true
  const t = new Date(at).getTime()
  // 時刻が読めない行は、期間に入っているとは言えない。
  if (Number.isNaN(t)) return false
  if (start && t < new Date(start).getTime()) return false
  if (end && t > new Date(end).getTime()) return false
  return true
}
