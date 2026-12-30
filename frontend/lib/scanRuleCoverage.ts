// 手動スキャンの結果（scan_result の details）に agent が載せる、YARA ルールの
// 読み込み本数の表示。
//
// agent の走査器は評価できないルール（pe モジュール・for など）を読み込まずに
// 数える（rules_skipped）。**読み込まなかった本はその走査では調べていない**ので、
// 出さないと「クリーン」が「全ルールで調べて何も無かった」に見える。
//
// 古い agent は送らない。送られていなければ null を返し、「0 本」とは言わない。

export type ScanRuleCounts = {
  rules_loaded?: number
  rules_skipped?: number
}

export type ScanRuleCoverage = {
  loaded: number
  skipped: number
  /** 読み込まなかった本があり、全ルールでは調べていない */
  partial: boolean
  /** 展開した欄に出す文 */
  summary: string
  /** 結果の横に出す短い印（partial のときだけ） */
  badge: string | null
}

export function scanRuleCoverage(d: ScanRuleCounts): ScanRuleCoverage | null {
  const { rules_loaded: loaded, rules_skipped: skipped } = d
  if (typeof loaded !== 'number' || typeof skipped !== 'number') return null
  const partial = skipped > 0
  const summary = partial
    ? `${loaded.toLocaleString('ja-JP')} 本で走査。${skipped.toLocaleString('ja-JP')} 本は走査器が評価できず、この走査では調べていません`
    : `${loaded.toLocaleString('ja-JP')} 本で走査（全ルール）`
  return {
    loaded,
    skipped,
    partial,
    summary,
    badge: partial ? `未評価 ${skipped.toLocaleString('ja-JP')}本` : null,
  }
}
