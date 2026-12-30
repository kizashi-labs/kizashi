#!/usr/bin/env node
/**
 * 書き込みの経路に登録されていながら、何も書かないハンドラを数える。
 *
 * ── なぜ別の走査が要るか ────────────────────────────────────────────
 *
 * `audit-stub-handlers.js` は「DB を引かずに中身のある JSON を返す」関数を
 * 探す。中身の合図（固有名詞・小数・配列 literal）で採点するので、
 * **応答の中身が呼び出し側から来る関数は原理的に見えない。**
 *
 *	SupplyChainRiskHandler.CreateVendor
 *	  受け取った JSON に id と created_at を足して 201 を返す。**保存しない。**
 *	  literal が 1 つも無いので中身の走査は score 0 を付ける。
 *
 *	SupplyChainRiskHandler.AssessVendor
 *	  risk_score を**読んで** assessed_at / next_assessment を返す。
 *	  読むので「DB を引いている」側に分類され、対象外になる。
 *	  だが「評価した」と名乗るのに評価結果を**書かない**。
 *
 * どちらも運用者には成功に見える。**登録したベンダーは次に開くと消えており、
 * 評価の履歴はどこにも残らない。** 画面にもログにも失敗として出ない。
 *
 * 中身の走査を広げても届かない。名乗りと副作用の食い違いは別の軸なので、
 * **経路の動詞（POST/PUT/PATCH/DELETE）を根拠にする。**
 *
 * ── 判定 ──────────────────────────────────────────────────────────
 *
 * 変更系の動詞で登録されたハンドラのうち、本体に書き込みの痕跡が無く、
 * それでいて 2xx を返しているものを挙げる。
 *
 * **候補出しであって判定ではない。** 外部へ投げるだけ・検証するだけ・
 * 再計算を非同期に投げるだけの POST は正当に DB を書かない。
 *
 * 使い方: node scripts/audit-write-handlers.js [--list]
 */

const fs = require('fs')
const path = require('path')

const ROOT = process.env.AUDIT_ROOT || path.resolve(__dirname, '..')
const API = path.join(ROOT, 'server', 'internal', 'api')
const HANDLERS = path.join(API, 'handlers')

// ── 1. s.handlers の field → ハンドラ型 ───────────────────────────
const fieldType = {}
for (const f of fs.readdirSync(API).filter(f => f.endsWith('.go'))) {
  const src = fs.readFileSync(path.join(API, f), 'utf8')
  for (const m of src.matchAll(/^\s*(\w+)\s+\*handlers\.(\w+)\s*$/gm)) fieldType[m[1]] = m[2]
}

// ── 2. 変更系の経路に登録された (型, メソッド) ────────────────────
const writeRoutes = new Map()   // "Type.Method" -> Set(動詞)
for (const f of fs.readdirSync(API).filter(f => f.endsWith('.go'))) {
  const src = fs.readFileSync(path.join(API, f), 'utf8')
  for (const m of src.matchAll(/\.(POST|PUT|PATCH|DELETE)\(\s*"[^"]*"\s*,[^)]*?s\.handlers\.(\w+)\.(\w+)\s*\)/g)) {
    const t = fieldType[m[2]]
    if (!t) continue
    const key = `${t}.${m[3]}`
    if (!writeRoutes.has(key)) writeRoutes.set(key, new Set())
    writeRoutes.get(key).add(m[1])
  }
}

// ── 3. 書き込みの痕跡 ─────────────────────────────────────────────
// SQL を直接書く／Store の変更系メソッド／NATS へ投げる／ファイルに書く。
// **Add / Set / Store / Write は動詞から外した。** 標準ライブラリと衝突する。
// `time.Now().Add(90 * 24 * time.Hour)` が「書き込みの痕跡」に当たり、
// **評価結果を保存しない AssessVendor を無罪にしていた。**
// 誤検出は人が読んで落とせる。見逃しは誰にも見えないまま消える。
const WRITE = /(\.Exec\(|\bINSERT\b|\bUPDATE\b|\bDELETE\s+FROM\b|\bUPSERT\b|ON CONFLICT|\.(Create|Update|Delete|Save|Insert|Upsert|Remove|Revoke|Publish|Enqueue)\w*\()/i
const OK2XX = /c\.JSON\(\s*http\.Status(OK|Created|Accepted|NoContent)/

function functions(src) {
  const out = []
  for (const m of src.matchAll(/^func \((\w+) \*(\w+)\)\s+(\w+)\([^)]*\)\s*\{/gm)) {
    const start = m.index + m[0].length - 1
    let depth = 0, i = start
    for (; i < src.length; i++) {
      if (src[i] === '{') depth++
      else if (src[i] === '}') { depth--; if (depth === 0) { i++; break } }
    }
    out.push({ recv: m[2], name: m[3], body: src.slice(start, i), line: src.slice(0, m.index).split('\n').length })
  }
  return out
}

// 委譲: 別の場所へ処理を渡している。**書いているかは読まないと分からない。**
// `h.store.Approve(ctx, id, approver)` のように、動詞の一覧に載らない名前で
// 保存していることがある。**捨てずに別枠で数える**（捨てる設計が今回の穴だった）。
const DELEGATION = /(h\.[A-Za-z]\w*\.[A-Za-z]\w*\(|h\.[a-z][A-Za-z0-9]*\()/

const hits = []
const viaDelegation = []
let matched = 0
const seen = new Set()
for (const f of fs.readdirSync(HANDLERS).filter(f => f.endsWith('.go') && !f.endsWith('_test.go'))) {
  const src = fs.readFileSync(path.join(HANDLERS, f), 'utf8')
  for (const fn of functions(src)) {
    const key = `${fn.recv}.${fn.name}`
    if (!writeRoutes.has(key)) continue
    seen.add(key)
    matched++
    if (WRITE.test(fn.body)) continue
    if (!OK2XX.test(fn.body)) continue          // 常に 4xx/5xx を返すなら名乗っていない
    const rec = {
      file: f, ...fn, verbs: [...writeRoutes.get(key)].join('/'),
      lines: fn.body.split('\n').length,
    }
    ;(DELEGATION.test(fn.body) ? viaDelegation : hits).push(rec)
  }
}

const unresolved = [...writeRoutes.keys()].filter(k => !seen.has(k))

hits.sort((a, b) => b.lines - a.lines)
viaDelegation.sort((a, b) => b.lines - a.lines)

console.log(`s.handlers の field → 型: ${Object.keys(fieldType).length} 件`)
console.log(`変更系の経路に登録された (型.メソッド): ${writeRoutes.size} 件`)
console.log(`  うち本体を見つけられた          : ${matched} 件`)
console.log(`  本体が見つからなかった          : ${unresolved.length} 件（埋め込み構造体・別パッケージ等。**無罪ではない**）`)
console.log(`\n書き込みの痕跡が無いのに 2xx を返す: ${hits.length + viaDelegation.length} 件`)
console.log(`  委譲も無い（濃い）  : ${hits.length} 件`)
console.log(`  委譲はある（要読解）: ${viaDelegation.length} 件`)
console.log(`\n**候補出しであって判定ではない。検証するだけ・外部へ投げるだけの POST は正当に DB を書かない。**`)

function dump(title, list) {
  const byFile = {}
  for (const h of list) (byFile[h.file] = byFile[h.file] || []).push(h)
  console.log(`\n${'─'.repeat(74)}\n${title}: ${list.length} 件 / ${Object.keys(byFile).length} ファイル\n${'─'.repeat(74)}`)
  for (const [f, l] of Object.entries(byFile).sort((a, b) => b[1].length - a[1].length)) {
    console.log(`  ${f}  (${l.length} 関数)`)
    for (const h of l) console.log(`      L${String(h.line).padStart(4)}  ${h.verbs.padEnd(6)} ${h.recv}.${h.name}  ${h.lines}行`)
  }
}

if (process.argv.includes('--list')) {
  dump('書き込みの痕跡も委譲も無い', hits)
  dump('委譲はあるが書き込みの痕跡が無い', viaDelegation)
  if (unresolved.length) {
    console.log(`\n本体が見つからなかった ${unresolved.length} 件:`)
    for (const k of unresolved.sort()) console.log(`      ${k}`)
  }
}
