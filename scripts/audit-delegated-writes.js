#!/usr/bin/env node
/**
 * 委譲先を 1 段辿って、「保存したと名乗って保存しない」を絞り込む。
 *
 * ── なぜ要るか ──────────────────────────────────────────────────────
 *
 * `audit-write-handlers.js` は変更系の経路に登録されたハンドラのうち、
 * **本体に書き込みの痕跡が無いのに 2xx を返す**ものを挙げる。だが大半は
 * 委譲しているだけで、実際は委譲先が書いている:
 *
 *	AgentHandler.Isolate  →  h.Isolator.Isolate(...)  →  UPDATE agents ...
 *
 * そこで「委譲はある（要読解）」という枠に 124 件が積まれ、**人が読むまで
 * 何も分からない**状態だった。124 件は読まれない。
 *
 * この走査は委譲先を 1 段辿る。ハンドラ構造体のフィールド型から
 * `func (x *Type) Method` を探し、**その本体に書き込みがあるか**を見る。
 *
 * ── 辿れなかったものを隠さない ──────────────────────────────────────
 *
 * インタフェース経由の委譲（`Isolator endpointIsolator`）は実装が複数あり
 * うるので、1 段では決まらないことがある。**そういうものは「無罪」でも
 * 「有罪」でもなく、辿れなかったものとして別に数える。**
 *
 * 前の版でこれを間違えた —— 判定できないものを黙って除外したせいで、
 * 1438 個中 340 個が数えられないまま「23 個」と報告されていた。
 * **除外条件は必ず件数を出す。**
 *
 * 使い方: node scripts/audit-delegated-writes.js [--list]
 */

const fs = require('fs')
const path = require('path')

const ROOT = process.env.AUDIT_ROOT || path.resolve(__dirname, '..')
const API = path.join(ROOT, 'server', 'internal', 'api')
const HANDLERS = path.join(API, 'handlers')
const INTERNAL = path.join(ROOT, 'server', 'internal')

// SQL を直接書く形だけを「書き込み」とする。動詞の一覧は行き止まりなので
// 使わない（`time.Now().Add(...)` が Add に当たった前例がある）。
const WRITE = /(\.Exec\(|\bINSERT\s+INTO\b|\bUPDATE\s+\w|\bDELETE\s+FROM\b|ON CONFLICT|\.SendBatch\(|\.CopyFrom\()/i
const OK2XX = /c\.JSON\(\s*http\.Status(OK|Created|Accepted|NoContent)|c\.Status\(\s*http\.Status(OK|Created|Accepted|NoContent)/

function goFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) goFiles(p, out)
    else if (e.name.endsWith('.go') && !e.name.endsWith('_test.go')) out.push(p)
  }
  return out
}

// 波括弧の対応で関数本体を切り出す。
function functionsIn(src) {
  const out = []
  for (const m of src.matchAll(/^func \((\w+) \*?(\w+)\)\s+(\w+)\([^)]*\)/gm)) {
    const brace = src.indexOf('{', m.index + m[0].length)
    if (brace < 0) continue
    let depth = 0, i = brace
    for (; i < src.length; i++) {
      if (src[i] === '{') depth++
      else if (src[i] === '}') { depth--; if (depth === 0) { i++; break } }
    }
    out.push({
      recv: m[2], name: m[3], body: src.slice(brace, i),
      line: src.slice(0, m.index).split('\n').length,
    })
  }
  return out
}

// ── 1. internal/ 全体の (型, メソッド) → 本体 ────────────────────────
const methodBody = new Map()   // "Type.Method" -> body
for (const f of goFiles(INTERNAL)) {
  const src = fs.readFileSync(f, 'utf8')
  for (const fn of functionsIn(src)) {
    const k = `${fn.recv}.${fn.name}`
    if (!methodBody.has(k)) methodBody.set(k, fn.body)
  }
}

// ── 2. ハンドラ構造体の field → 型 ──────────────────────────────────
// `Store *store.AgentStore` / `Isolator endpointIsolator` の両方を拾う。
// 型名だけ残す（パッケージ修飾は落とす —— メソッドの受信側は型名で引く）。
const fieldType = new Map()    // "HandlerType.field" -> 型名 | null（インタフェース等）
const ifaceNames = new Set()
for (const f of goFiles(HANDLERS)) {
  const src = fs.readFileSync(f, 'utf8')
  for (const m of src.matchAll(/type\s+(\w+)\s+interface\s*\{/g)) ifaceNames.add(m[1])
  for (const m of src.matchAll(/type\s+(\w+Handler)\s+struct\s*\{([\s\S]*?)\n\}/g)) {
    const owner = m[1]
    for (const line of m[2].split('\n')) {
      const fm = line.match(/^\s*(\w+)\s+\*?(?:\w+\.)?(\w+)\s*(?:\/\/.*)?$/)
      if (!fm) continue
      fieldType.set(`${owner}.${fm[1]}`, fm[2])
    }
  }
}

// ── 3. 変更系の経路 ─────────────────────────────────────────────────
const handlerFieldType = new Map()  // s.handlers.<field> -> ハンドラ型
for (const f of goFiles(API).filter(p => path.dirname(p) === API)) {
  const src = fs.readFileSync(f, 'utf8')
  for (const m of src.matchAll(/^\s*(\w+)\s+\*handlers\.(\w+)\s*$/gm)) handlerFieldType.set(m[1], m[2])
}
const writeRoutes = new Map()
for (const f of goFiles(API).filter(p => path.dirname(p) === API)) {
  const src = fs.readFileSync(f, 'utf8')
  for (const m of src.matchAll(/\.(POST|PUT|PATCH|DELETE)\(\s*"[^"]*"\s*,[^)]*?s\.handlers\.(\w+)\.(\w+)\s*\)/g)) {
    const t = handlerFieldType.get(m[2])
    if (!t) continue
    const key = `${t}.${m[3]}`
    if (!writeRoutes.has(key)) writeRoutes.set(key, new Set())
    writeRoutes.get(key).add(m[1])
  }
}

// ── 4. 判定 ─────────────────────────────────────────────────────────
const direct = []      // 委譲も書き込みも無い
const delegatedNoWrite = []  // 委譲先まで見たが、どこにも書き込みが無い
const unresolved = []  // 委譲先を辿れなかった（インタフェース等）。**無罪ではない**
let withWrite = 0, scanned = 0

for (const f of goFiles(HANDLERS)) {
  const src = fs.readFileSync(f, 'utf8')
  const file = path.basename(f)
  for (const fn of functionsIn(src)) {
    const key = `${fn.recv}.${fn.name}`
    if (!writeRoutes.has(key)) continue
    scanned++
    const verbs = [...writeRoutes.get(key)].join('/')
    if (!OK2XX.test(fn.body)) continue          // 常に 4xx/5xx なら名乗っていない
    if (WRITE.test(fn.body)) { withWrite++; continue }

    // 委譲先を集める。
    //
    // **`h.pool` / `h.db` は委譲ではない。** SQL はこの関数の中に書いてあり、
    // 上の WRITE 判定で既に見ている。これを委譲として辿ろうとすると
    // `Pool.QueryRow` の本体が見つからず「辿れなかった」に落ちる ——
    // 壊し試験で CreateRule の INSERT を消したとき、B ではなく D に入って
    // **見つけられなかった。**
    const POOL = /^(pool|db|Pool|DB|conn|Conn)$/
    const calls = [...fn.body.matchAll(/h\.(\w+)\.(\w+)\(/g)].filter(c => !POOL.test(c[1]))

    // **委譲は `h.<field>.<Method>(` だけではない。** 実測で 3 つ漏れていた:
    //
    //   h.storeConfig(ctx, cfg)        ハンドラ自身のヘルパが書く (LDAP)
    //   conn := h.connectorFromCtx(c)  ローカル変数に受けてから呼ぶ (Identity)
    //   os.Remove(path)                ファイルを消す (Backup)
    //
    // これを見ずに「委譲も書き込みも無い」と出していたので、B の 30 件に
    // **正当なものが混ざっていた**（最初に読んだ 4 件が全部これ）。
    const selfHelpers = [...fn.body.matchAll(/\bh\.([a-z]\w*)\(/g)].map(m => m[1])
    for (const nm of selfHelpers) {
      const body = methodBody.get(`${fn.recv}.${nm}`)
      if (body !== undefined) calls.push([null, fn.recv, nm, body])
    }
    // ローカル変数経由: `x := h.helper(...)` の後の `x.Method(`。
    // 受け側の型は追わず、**ヘルパ自身と、その戻りに対する呼び出し**を
    // 「辿れなかった」に寄せる（無罪にしない）。
    const localFrom = new Set(
      [...fn.body.matchAll(/(\w+)\s*:?=\s*h\.\w+\(/g)].map(m => m[1]))
    const viaLocal = [...fn.body.matchAll(/\b(\w+)\.(\w+)\(/g)]
      .filter(m => localFrom.has(m[1]))
    // ファイル操作も「書き込み」に数える。
    const FSWRITE = /\bos\.(Remove|RemoveAll|WriteFile|Rename|Mkdir|MkdirAll|Create|Truncate)\(/
    if (calls.length === 0) {
      direct.push({ file, ...fn, verbs, lines: fn.body.split('\n').length })
      continue
    }
    let wrote = FSWRITE.test(fn.body), anyUnresolved = viaLocal.length > 0
    const seen = []
    if (viaLocal.length) seen.push(`ローカル変数経由 ${viaLocal.length} 件`)
    for (const c of calls) {
      // selfHelpers 由来は本体を直接持っている。
      if (c[0] === null) {
        if (WRITE.test(c[3]) || FSWRITE.test(c[3])) { wrote = true; break }
        seen.push(`${c[1]}.${c[2]}(自ヘルパ・書き込み無し)`)
        continue
      }
      const t = fieldType.get(`${fn.recv}.${c[1]}`)
      if (!t) { anyUnresolved = true; seen.push(`${c[1]}.${c[2]}(未解決:フィールド)`); continue }
      if (ifaceNames.has(t)) { anyUnresolved = true; seen.push(`${c[1]}.${c[2]}(インタフェース ${t})`); continue }
      const body = methodBody.get(`${t}.${c[2]}`)
      if (body === undefined) { anyUnresolved = true; seen.push(`${t}.${c[2]}(未解決:本体)`); continue }
      if (WRITE.test(body)) { wrote = true; break }
      seen.push(`${t}.${c[2]}(書き込み無し)`)
    }
    if (wrote) { withWrite++; continue }
    const rec = { file, ...fn, verbs, lines: fn.body.split('\n').length, why: seen.slice(0, 4).join(' / ') }
    if (anyUnresolved) unresolved.push(rec)
    else delegatedNoWrite.push(rec)
  }
}

const by = (a, b) => b.lines - a.lines
direct.sort(by); delegatedNoWrite.sort(by); unresolved.sort(by)

console.log(`変更系の経路に登録され、2xx を返すハンドラ: ${scanned} 件`)
console.log(`  A. 本体か委譲先に書き込みがある      : ${withWrite} 件（対象外）`)
console.log(`  B. 委譲も書き込みも無い              : ${direct.length} 件`)
console.log(`  C. 委譲先まで見たが書き込みが無い    : ${delegatedNoWrite.length} 件`)
console.log(`  D. 委譲先を辿れなかった              : ${unresolved.length} 件（**無罪ではない**）`)
console.log(`\n**候補出しであって判定ではない。検証するだけ・外部へ投げるだけの POST は正当に DB を書かない。**`)
console.log(`**D はインタフェース経由などで 1 段では決まらないもの。件数を伏せずに出している。**`)

function dump(title, list) {
  const byFile = {}
  for (const h of list) (byFile[h.file] = byFile[h.file] || []).push(h)
  console.log(`\n${'─'.repeat(74)}\n${title}: ${list.length} 件 / ${Object.keys(byFile).length} ファイル\n${'─'.repeat(74)}`)
  for (const [f, l] of Object.entries(byFile).sort((a, b) => b[1].length - a[1].length)) {
    console.log(`  ${f}  (${l.length} 関数)`)
    for (const h of l) {
      console.log(`      L${String(h.line).padStart(4)}  ${h.verbs.padEnd(6)} ${h.recv}.${h.name}  ${h.lines}行`)
      if (h.why) console.log(`              ${h.why}`)
    }
  }
}

if (process.argv.includes('--list')) {
  dump('B. 委譲も書き込みも無い', direct)
  dump('C. 委譲先まで見たが書き込みが無い', delegatedNoWrite)
}
if (process.argv.includes('--unresolved')) dump('D. 委譲先を辿れなかった', unresolved)
