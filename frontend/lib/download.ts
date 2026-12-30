// 画面にある内容をファイルとして書き出す。サーバは呼ばない。

/** テキストを 1 つのファイルとして保存させる。作れなければ例外を投げる（呼び出し側が失敗と伝える）。 */
export function downloadText(filename: string, text: string, mime: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: `${mime};charset=utf-8` }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

// 表計算ソフトは = + - @ とタブ・復帰で始まるセルを式として読む。利用者が書いた
// タイトルなどがそのまま式にならないよう、文字列のときだけ先頭に ' を付ける。
function csvCell(v: string | number): string {
  const s = typeof v === 'string' && /^[=+\-@\t\r]/.test(v) ? `'${v}` : String(v)
  return `"${s.replace(/"/g, '""')}"`
}

/** Excel がそのまま開ける CSV（BOM つき・CRLF）。 */
export function toCsv(header: string[], rows: (string | number)[][]): string {
  return '\uFEFF' + [header, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n')
}
