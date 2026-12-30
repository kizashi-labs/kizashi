#!/usr/bin/env node
/**
 * DB を引かずに作り物を返しているハンドラ関数を数える。
 *
 * ── なぜ要るか ──────────────────────────────────────────────────────
 *
 * 「存在しない宛先 192 本」の仕分けで、綴り違いだから直すだけ、と判断した
 * 3 画面を実際に繋ごうとして止まった。**繋ぎ先のハンドラが DB を引いておらず、
 * ハードコードした値を返していた。**
 *
 *	SupplyChainRiskHandler.ListVendors
 *	  → "Microsoft Corporation" / "Acme Cloud Services" / risk_score 3.2 …
 *
 * 呼び先を直すと、**空の画面が「本物に見える偽データ」に変わる**。空表示より
 * 悪い。しかもこれは `NEXT_PUBLIC_USE_MOCK` の外側なので、フラグを false に
 * しても消えない。画面側の棚卸しでは一切見えなかった層。
 *
 * ── 単位は関数。ファイルではない ──────────────────────────────────
 *
 * 最初ファイル単位で見て取りこぼした。`supply_chain_risk_handler.go` は
 * どこか 1 か所で `tableIsThere` を呼んでいるため「DB に触るファイル」と
 * 判定され、**ハードコードを返す ListVendors ごと候補から外れていた。**
 * 1 関数でも DB を引けばファイル全体が無罪になる見方は使えない。
 *
 * ── この走査自身が取りこぼした (2026-09-11 修正) ──────────────────
 *
 * 初版は「6 個 + 要確認 17 個」と出した。同じファイルを人が読み直したら
 * **同じ層の作り物があと 4 個あり、全部「要確認 17 個」の側に入っていた。**
 *
 *	GetRiskMap    total_vendors 47 / avg_risk_score 4.2 / 社名まで直書き
 *	GetVendor     どの id で引いても "Acme Cloud Services"
 *	CreateVendor  保存せず 201 を返す（登録者には成功に見えて、次に開くと消える）
 *	AssessVendor  評価日時を返すのに表を更新しない
 *
 * 理由は 2 つあり、**どちらも「見落とし」ではなく走査の設計の穴**だった。
 *
 * (1) **委譲の手掛かりに当たった関数をその場で捨てていた。** 誤報を
 *     避けるために入れた条件 (h.X.Y( / h.helper() が、**1438 個中 340 個**を
 *     黙って検査対象から外していた。それでいて出力は「23 個」とだけ書く。
 *     報告された数の 15 倍が、数えられずに消えていた。
 *     → 捨てずに別の枠として数え、件数を必ず出す。
 *
 * (2) 中身の合図が literal の書き方に依存しすぎていた。`[]gin.H{` は見るが
 *     `[]string{...}` は見ない。小数は見るが `"total_vendors": 47` は見ない。
 *     GetRiskMap はこの 2 つの穴をちょうど通り抜けて score 2 になっていた。
 *
 * **教訓: 除外条件は必ず件数を出す。黙って引く走査は、引いた先に何があるか
 * 誰にも分からないまま「全部見た」顔をする。**
 *
 * ── 判定 ──────────────────────────────────────────────────────────
 *
 * 関数の本体を 3 つに分ける。
 *
 *	A. 硬い DB の手掛かりがある      … 対象外（実データを引いている）
 *	B. 委譲だけがある                … 別枠で報告（読んで判断が要る）
 *	C. どちらも無い                  … 中身の合図で採点
 *
 * **候補出しであって判定ではない。** 設定を返すだけ・受け取った値をそのまま
 * 返すだけの関数は正当に DB を引かない。必ず中身を読んでから結論を出すこと。
 *
 * 使い方: node scripts/audit-stub-handlers.js [--list] [--delegated]
 */

const fs = require('fs')
const path = require('path')

const ROOT = process.env.AUDIT_ROOT || path.resolve(__dirname, '..')
const HANDLERS = path.join(ROOT, 'server', 'internal', 'api', 'handlers')

// 硬い手掛かり: この関数自身が DB を引いている。
const HARD_DB = /(h\.pool|h\.db|h\.Pool|h\.DB|\bStore\b|\.Query\(|\.QueryRow\(|\.Exec\(|tableIsThere|tableExists|ReadOK\()/

// 委譲の手掛かり: 実データはどこか別の場所で取っているかもしれない。
//
// `h.Users.ListBackupCodeStatus(...)` で実装されている AuthHandler.GetBackupCodes、
// `h.statsOrAbort(c)` を使う PredictiveAnalyticsHandler.ListPredictions のように、
// **これを無視すると重大な誤報になる。** だが**捨ててもいけない** (上記(1))。
const DELEGATION = /(h\.[A-Za-z]\w*\.[A-Za-z]\w*\(|h\.[a-z][A-Za-z0-9]*\()/

// ── 中身の合図 ───────────────────────────────────────────────────
// 空の literal (`[]gin.H{}`) は正当な「該当なし」なので数えない。
const COMPOSITE = /\[\][\w.]*\{\s*[^\s}]/                     // 中身のある slice literal（型を問わない）
const NAMED = /"[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*)+"/          // "Microsoft Corporation" "Legacy Connector Ltd."
const JP = /"[^"]*[ぁ-んァ-ヶ一-龠][^"]*"/                     // 日本語の文言
const DECIMAL = /:\s*-?\d+\.\d+/                              // risk_score: 6.7
const BIGINT = /:\s*\d{2,}\b(?!\d*\s*\*)/                     // "total_vendors": 47 （0/1 と時刻の掛け算は除く）

function signals(body) {
  return [
    ['中身のある配列', COMPOSITE.test(body) ? 2 : 0],
    ['固有名詞', NAMED.test(body) ? 1 : 0],
    ['日本語の文言', JP.test(body) ? 1 : 0],
    ['小数', DECIMAL.test(body) ? 1 : 0],
    ['2桁以上の整数', BIGINT.test(body) ? 1 : 0],
  ]
}

// 関数本体を波括弧の対応で切り出す。
function functions(src) {
  const out = []
  const re = /^func \((\w+) \*(\w+)\)\s+(\w+)\([^)]*\)\s*\{/gm
  for (const m of src.matchAll(re)) {
    const start = m.index + m[0].length - 1
    let depth = 0
    let i = start
    for (; i < src.length; i++) {
      if (src[i] === '{') depth++
      else if (src[i] === '}') { depth--; if (depth === 0) { i++; break } }
    }
    out.push({
      recv: m[2], name: m[3],
      body: src.slice(start, i),
      line: src.slice(0, m.index).split('\n').length,
    })
  }
  return out
}

const files = fs.readdirSync(HANDLERS).filter(f => f.endsWith('.go') && !f.endsWith('_test.go'))
const direct = []      // C: DB も委譲も無い
const delegated = []   // B: 委譲だけある
let scanned = 0, withDB = 0

for (const f of files) {
  const src = fs.readFileSync(path.join(HANDLERS, f), 'utf8')
  for (const fn of functions(src)) {
    if (!/c\.JSON\(/.test(fn.body)) continue   // 応答を返す関数だけ
    scanned++
    if (HARD_DB.test(fn.body)) { withDB++; continue }
    const sig = signals(fn.body)
    const score = sig.reduce((a, [, v]) => a + v, 0)
    if (score === 0) continue                   // 中身の無い応答（エラー返却等）
    const rec = {
      file: f, ...fn, score, lines: fn.body.split('\n').length,
      why: sig.filter(([, v]) => v).map(([k]) => k).join('/'),
    }
    ;(DELEGATION.test(fn.body) ? delegated : direct).push(rec)
  }
}

const by = (a, b) => b.score - a.score || b.lines - a.lines
direct.sort(by); delegated.sort(by)

const strong = direct.filter(h => h.score >= 3)
const weak = direct.filter(h => h.score < 3)

console.log(`応答を返すハンドラ関数: ${scanned} 個`)
console.log(`  A. 自分で DB を引いている        : ${withDB} 個（対象外）`)
console.log(`  B. 委譲のみ・中身のある応答      : ${delegated.length} 個（要読解／--delegated で一覧）`)
console.log(`  C. DB も委譲も無く中身のある応答 : ${direct.length} 個`)
console.log(`       作り物の疑いが濃い (score>=3): ${strong.length} 個`)
console.log(`       要確認 (score 1-2)           : ${weak.length} 個`)
console.log(`\n**候補出しであって判定ではない。設定や受け取った値を返すだけの関数も DB を引かない。**`)
console.log(`**B は「無罪」ではない。委譲先が実データとは限らないので、件数を伏せずに出している。**`)

function dump(title, list) {
  const byFile = {}
  for (const h of list) (byFile[h.file] = byFile[h.file] || []).push(h)
  console.log(`\n${'─'.repeat(74)}\n${title}: ${list.length} 個 / ${Object.keys(byFile).length} ファイル\n${'─'.repeat(74)}`)
  for (const [f, l] of Object.entries(byFile).sort((a, b) => b[1].length - a[1].length)) {
    console.log(`  ${f}  (${l.length} 関数)`)
    for (const h of l) {
      console.log(`      L${String(h.line).padStart(4)}  ${h.recv}.${h.name}  ${h.lines}行  score=${h.score}  ${h.why}`)
    }
  }
}

if (process.argv.includes('--list')) {
  dump('作り物の疑いが濃い (C, score>=3)', strong)
  dump('要確認 (C, score 1-2)', weak)
}
if (process.argv.includes('--delegated')) dump('委譲のみ (B)', delegated)
