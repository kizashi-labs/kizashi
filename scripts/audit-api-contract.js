#!/usr/bin/env node
/**
 * 画面が呼ぶ API の宛先が、サーバに実在するかを突き合わせる。
 *
 * ── なぜ静的にやるか ────────────────────────────────────────────
 *
 * 棚卸し (docs/フロントエンド見本データ棚卸し.md) の手順 4 は「フラグを
 * 落として全 route を歩く」だった。実際に走らせようとして分かったのは、
 * **歩いても答えが出ない**ということ。
 *
 *   ・稼働中の API が migration 227 で、リポジトリの 475 から 248 本
 *     遅れていた。その状態では現存ルートまで 404 になり、404 の山を
 *     「未実装」と誤読する。
 *   ・events / ueba_anomalies は cmd/seed が作らないので、依存する画面は
 *     正当に空になる。**空表示は契約不一致と見分けが付かない。**
 *
 * 探しているものは「画面が読むキーがサーバに無い」という**静的な事実**で、
 * 実行しなくても分かる。実行に頼ると、環境の都合が答えに混ざる。
 *
 * ── 何を出すか ──────────────────────────────────────────────
 *
 *   1. 画面が呼ぶ宛先で、サーバに無いもの（= 想像で書かれた API）
 *   2. 応答の包み方の食い違い（裸配列を返すのに `.items` を読む等）
 *
 * **どちらも候補出しであって判定ではない。** 特に 1 は、openapi.yaml の
 * 生成漏れでも同じ顔をする（過去に 23 登録を黙って落とした前例がある)。
 * 報告する前に Go 側を必ず引くこと。
 *
 * 使い方: node scripts/audit-api-contract.js [--json]
 */

const fs = require('fs')
const path = require('path')

const ROOT = path.resolve(__dirname, '..')
const FRONTEND = path.join(ROOT, 'frontend')
const OPENAPI = path.join(ROOT, 'docs', 'openapi.yaml')

// ─── サーバ側の宛先一覧 ───────────────────────────────────────────

function serverPaths() {
  const src = fs.readFileSync(OPENAPI, 'utf8')
  const out = new Set()
  for (const m of src.matchAll(/^ {2}(\/api\/v1\/[^\s:]*):\s*$/gm)) out.add(m[1])
  return out
}

// ─── 画面側の呼び出し ─────────────────────────────────────────────

function walk(dir, out = []) {
  let entries
  try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return out }
  for (const e of entries) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) {
      if (e.name === 'node_modules' || e.name === '.next' || e.name === 'e2e') continue
      walk(p, out)
    } else if (/\.tsx?$/.test(e.name)) out.push(p)
  }
  return out
}

// `/api/v1/...` を含むリテラルの**開始位置**だけを拾い、本体は scanLiteral で読む。
//
// **正規表現 1 本で閉じ引用符まで取ろうとすると壊れる。** テンプレートリテラルの
// ${...} の中に引用符が入る（`items/${id ?? ''}` 等）ので `[^`'"]*` が途中で切れ、
// `items${selectedCampaign ` のような欠けた宛先ができる。そのまま数えると
// 「サーバに無い宛先」として報告してしまう。実際 1 度そう出しかけた。
const CALL_START_RE = /(apiFetchList|apiFetch|fetch)\s*(?:<[^>]*>)?\s*\(\s*([`'"])(?=\/api\/v1\/)/g

// 開き引用符の直後から、対応する閉じ引用符までを返す。
// バッククォートのときだけ ${ } の入れ子を数える。
function scanLiteral(src, openIdx) {
  const quote = src[openIdx]
  let i = openIdx + 1
  let depth = 0
  let out = ''
  while (i < src.length) {
    const ch = src[i]
    if (ch === '\\') { out += ch + src[i + 1]; i += 2; continue }
    if (quote === '`') {
      if (ch === '$' && src[i + 1] === '{') { depth++; out += '${'; i += 2; continue }
      if (ch === '}' && depth > 0) { depth--; out += '}'; i++; continue }
      if (depth > 0) { out += ch; i++; continue }
    }
    if (ch === quote) return { value: out, end: i }
    if (ch === '\n') return null // 1 行に閉じないものは扱わない
    out += ch
    i++
  }
  return null
}

// 画面の `${x}` を openapi の `{id}` 形式に寄せる。
//
// 素朴に `/\$\{[^}]*\}/` で置くと 2 通りに壊れる。
//
//   入れ子   `items${c ? `?campaign_id=${c.id}` : ''}` は内側の `}` で切れ、
//            `items${c ? ` が宛先として残る
//   非区切り `events${params}`（params はクエリ文字列）は `events{id}` になり、
//            実際の宛先 `events` と一致しなくなる
//
// **どちらも「サーバに無い宛先」として報告してしまう。** `${}` の中は
// 波括弧を数えて飛ばし、直前が `/` で直後が `/` か終端のときだけパラメータと
// みなす。それ以外はクエリや接尾辞なので落とす。
function normalize(raw) {
  let out = ''
  let i = 0
  while (i < raw.length) {
    if (raw[i] === '$' && raw[i + 1] === '{') {
      let depth = 1
      let j = i + 2
      while (j < raw.length && depth > 0) {
        if (raw[j] === '{') depth++
        else if (raw[j] === '}') depth--
        j++
      }
      const prevIsSlash = out.endsWith('/')
      const next = raw[j]
      const isSegment = prevIsSlash && (next === undefined || next === '/' || next === '?')
      out += isSegment ? '{id}' : ''
      i = j
      continue
    }
    out += raw[i]
    i++
  }
  return out.split('?')[0].replace(/\/+$/, '')
}

// openapi 側は実際のパラメータ名（{id} / {agentId} 等）を持つので、
// 位置だけで比べる。**名前の違いを不一致として数えない。**
function shapeOf(p) {
  return p.replace(/\{[^}]*\}/g, '{}')
}

function extractCalls() {
  const calls = []
  for (const file of walk(path.join(FRONTEND, 'app')).concat(walk(path.join(FRONTEND, 'components')), walk(path.join(FRONTEND, 'lib')))) {
    const src = fs.readFileSync(file, 'utf8')
    for (const m of src.matchAll(CALL_START_RE)) {
      const openIdx = m.index + m[0].length - 1
      const lit = scanLiteral(src, openIdx)
      if (!lit) continue
      const rawPath = lit.value
      // 直後 300 文字に method 指定があれば拾う（無ければ GET）
      const after = src.slice(m.index, m.index + 400)
      const mm = after.match(/method:\s*['"](\w+)['"]/)
      calls.push({
        file: path.relative(FRONTEND, file).replace(/\\/g, '/'),
        line: src.slice(0, m.index).split('\n').length,
        fn: m[1],
        raw: rawPath,
        path: normalize(rawPath),
        method: (mm ? mm[1] : 'GET').toUpperCase(),
      })
    }
  }
  return calls
}

// ─── 応答の包み方 ─────────────────────────────────────────────────
//
// 「裸の配列を返すのに `.items` を読む」型の食い違いを拾う。
// 呼び出しの直後に `?.items` / `?.data` / `.items ??` が続くかで判定する。
function wrapperUsage(calls) {
  const out = []
  for (const c of calls) {
    const src = fs.readFileSync(path.join(FRONTEND, c.file), 'utf8')
    const idx = src.split('\n').slice(0, c.line).join('\n').length
    const window = src.slice(idx, idx + 1200)
    // useQuery<{ items: X[] }> のような型注釈、または data?.items の参照
    const typed = window.match(/useQuery<\{\s*(\w+)\s*:/)
    const deref = window.match(/\b\w+Data\?\.(\w+)/)
    const key = (typed && typed[1]) || (deref && deref[1])
    if (key) out.push({ ...c, wrapperKey: key })
  }
  return out
}

// ─── 実行 ─────────────────────────────────────────────────────────

const server = serverPaths()
const serverShapes = new Map()
for (const p of server) {
  const s = shapeOf(p)
  if (!serverShapes.has(s)) serverShapes.set(s, [])
  serverShapes.get(s).push(p)
}

const calls = extractCalls()
const missing = []
const seen = new Set()
for (const c of calls) {
  const s = shapeOf(c.path)
  if (serverShapes.has(s)) continue
  const key = `${c.method} ${c.path}`
  if (seen.has(key)) continue
  seen.add(key)
  missing.push(c)
}

const wrappers = wrapperUsage(calls)

if (process.argv.includes('--json')) {
  console.log(JSON.stringify({ missing, wrappers, totals: { calls: calls.length, server: server.size } }, null, 2))
  process.exit(0)
}

console.log(`画面からの API 呼び出し: ${calls.length} 箇所`)
console.log(`openapi.yaml の宛先:     ${server.size} 本\n`)

console.log(`${'─'.repeat(72)}\nサーバ側に見当たらない宛先: ${missing.length} 本`)
console.log(`（openapi の生成漏れでも同じ顔になる。**報告前に Go を引くこと**）\n${'─'.repeat(72)}`)
missing.sort((a, b) => a.path.localeCompare(b.path))
for (const m of missing) {
  console.log(`  ${m.method.padEnd(6)} ${m.path}`)
  console.log(`         ${m.file}:${m.line}`)
}

const byKey = {}
for (const w of wrappers) byKey[w.wrapperKey] = (byKey[w.wrapperKey] || 0) + 1
console.log(`\n${'─'.repeat(72)}\n応答の包み方（画面が読んでいるキー）\n${'─'.repeat(72)}`)
for (const [k, n] of Object.entries(byKey).sort((a, b) => b[1] - a[1])) {
  console.log(`  ${String(n).padStart(4)} 箇所  .${k}`)
}


// ─── Go 側の宛先をグループ接頭辞ごと解決する ──────────────────────
//
// **openapi.yaml に無いことは「サーバに無い」ことの証明にならない。**
// 生成器が登録を落とした前例がある（ヘルパ関数のグループを解決できず 23 登録を
// 黙って捨て、反対側で「仕様にあるのに実装に無い 46 件」として現れていた）。
//
// そして裏取りの側も、**登録文字列だけを見ると同じ穴に落ちる**。
//
//	g := protected.Group("/admin/data-lake")
//	g.GET("/sources")        ← 文字列は "/sources" しか無い
//
// これを `/admin/data-lake/sources` と突き合わせても当たらないので、
// 実在する経路を「Go にも無い」と報告してしまう。最初に書いた版がそれで、
// 166 本を「Go にも見当たらない」と出した。**接頭辞を解決してから比べる。**
function goRoutes() {
  const dir = path.join(ROOT, 'server', 'internal', 'api')
  const files = fs.readdirSync(dir).filter(f => /^(router|routes_).*\.go$/.test(f) && !f.endsWith('_test.go'))
  const src = files.map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n')

  // 変数 → 接頭辞。ルートは router.go の実際の定義から取る。
  //   api := s.router.Group("/api/v1")   /  protected := api.Group("/")
  // ヘルパ関数は (api, protected *gin.RouterGroup) を受けるので、同じ名前が
  // そのまま同じ接頭辞を指す。
  const prefix = new Map([
    ['s.router', ''],
    ['api', '/api/v1'],
    ['protected', '/api/v1'],
  ])

  const join = (a, b) => (a + (b === '/' ? '' : b)).replace(/\/{2,}/g, '/')

  // Group の連鎖は前方参照が起きうるので、増えなくなるまで回す。
  const GROUP_RE = /(\w+)\s*:?=\s*([\w.]+)\.Group\(\s*"([^"]*)"/g
  for (let pass = 0; pass < 6; pass++) {
    let added = 0
    for (const m of src.matchAll(GROUP_RE)) {
      const [, name, parent, seg] = m
      if (!prefix.has(parent)) continue
      const full = join(prefix.get(parent), seg)
      if (prefix.get(name) !== full) { prefix.set(name, full); added++ }
    }
    if (added === 0) break
  }

  const routes = new Set()
  const unresolved = new Set()
  // `s.router.GET(...)` の受け手は `s.router`。`(\w+)\.` だけだと `router` を
  // 捕まえて未解決に落ち、**/api/v1/health/* のような直登録が丸ごと消える。**
  // 自分の診断が「router が未解決」と言ったのは、この取りこぼしのことだった。
  for (const m of src.matchAll(/((?:\w+\.)?\w+)\.(GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]*)"/g)) {
    const [, v, , p] = m
    if (!prefix.has(v)) { unresolved.add(v); continue }
    routes.add(join(prefix.get(v), p))
  }
  return { routes, unresolved, prefixCount: prefix.size }
}

const go = goRoutes()
const goShapes = new Set([...go.routes].map(r => shapeOf(r.replace(/:[^/]+/g, '{}'))))

const verdicts = { 'go-none': [], 'go-different': [], 'openapi-gap': [] }
for (const mm of missing) {
  const shape = shapeOf(mm.path)
  if (goShapes.has(shape)) { verdicts['openapi-gap'].push(mm); continue }
  // 接頭辞違いは「末尾 2 セグメントが一致」では判定できない。
  //
  // それだと `/admin/controls/{}/test` に `/notifications/channels/{}/test` が
  // 当たる。`/{}/test` のような一般名で繋がっただけで、**何の関係も無い経路を
  // 「呼び先違いの候補」として報告してしまう。** 実際そう出た。
  //
  // 実在する取り違えは `/admin` の有無がほとんどなので、その変種だけを見る。
  // 当たらなければ go-none（= 宛先そのものが無い）。
  const variants = shape.startsWith('/api/v1/admin/')
    ? [shape.replace('/api/v1/admin/', '/api/v1/')]
    : [shape.replace('/api/v1/', '/api/v1/admin/')]
  const hit = variants.find(v => goShapes.has(v))
  if (hit) { verdicts['go-different'].push({ ...mm, goRoute: hit }); continue }
  verdicts['go-none'].push(mm)
}

console.log(`\n${'═'.repeat(72)}\nGo 側で裏を取った結果\n${'═'.repeat(72)}`)
console.log(`  Go の登録（接頭辞解決後）  : ${go.routes.size} 本 / 解決した変数 ${go.prefixCount} 個`)
if (go.unresolved.size > 0) {
  console.log(`  ★接頭辞を解決できなかった変数: ${[...go.unresolved].join(', ')}`)
  console.log(`   （この変数配下の登録は数えていない。**足りない分だけ go-none が水増しされる**）`)
}
console.log(`\n  Go にも見当たらない        : ${verdicts['go-none'].length} 本`)
console.log(`  Go にあるが接頭辞が違う候補 : ${verdicts['go-different'].length} 本`)
console.log(`  openapi の生成漏れ          : ${verdicts['openapi-gap'].length} 本`)

for (const [name, list] of Object.entries(verdicts)) {
  if (list.length === 0) continue
  console.log(`\n${'─'.repeat(72)}\n${name}: ${list.length} 本\n${'─'.repeat(72)}`)
  // **打ち切らない。** 60 本で切っていたとき、その先を集計に使って
  // 「29 画面 / 60 本」という部分集計を全体だと思って報告しかけた。
  for (const v of list) {
    console.log(`  ${v.method.padEnd(6)} ${v.path}`)
    console.log(`         ${v.file}:${v.line}${v.goRoute ? `   ← Go: ${v.goRoute}` : ''}`)
  }
}
