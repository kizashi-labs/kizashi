#!/usr/bin/env node
/**
 * 「サーバに無い宛先」が、実は綴り違いで既に在るものを探す。
 *
 * ── なぜ要るか ──────────────────────────────────────────────────────
 *
 * `frontend_route_gaps.txt` は画面が呼んでサーバが 404 を返す宛先の台帳。
 * **これを「未実装の一覧」と読むと、実装済みのものを作り直す。**
 *
 * 実測 (2026-09-21): `GET /api/v1/admin/deception/stats` は台帳にあったが、
 * **実装は最初からあった** —— 登録されていた綴りが
 * `/api/v1/admin/deception/assets/stats` だっただけ。画面が期待する
 * 4 項目をそのまま返すハンドラが、誰にも呼ばれずに在った。
 *
 * 同じ形は以前にも出ている（`/supply-chain-risk/*` と `/supply-chain/*`）。
 * **サーバに無いのは機能ではなく綴り**、という場合がある。
 *
 * ── 判定は厳しくする ────────────────────────────────────────────────
 *
 * 以前ここで緩い類似度を使い、`/admin/controls/{}/test` と
 * `/notifications/channels/{}/test` を「綴り違い」として並べた。
 * **末尾が同じだけの無関係な組が大量に出る。**
 *
 * いま採るのは次のどちらかだけ:
 *
 *	A. 区間を 1 つ足すか引くと一致する   /deception/stats ⇔ /deception/assets/stats
 *	B. 区間の 1 つだけが違い、両方が同じ語を共有する
 *	                                     /supply-chain-risk/x ⇔ /supply-chain/x
 *
 * どちらも**メソッドが一致**していることを要求する。
 *
 * **候補出しであって判定ではない。** 名前が似ていても別の資源のことがある
 * （`/playbooks` と `/admin/incident-playbooks` は意味が違った）。必ず
 * 両方の中身を読んでから結論を出すこと。
 *
 * ── 実測: 候補を全部読んで、直せたものは 0 本 ──────────────────────
 *
 * 2026-09-21  台帳 148 本 → 候補 44 本
 * 2026-09-23  台帳 144 本 → 候補 43 本
 *
 * **2 日で数字が動いた。** #1203 が未ルートの宛先を 3 本、#1206 が 1 本
 * 消したため。ここに書く実測は、**書いた日の main に対するもの**でしかない。
 * ずれていたら走らせ直すこと（この行自体、取り込んだ main で回して
 * 気づいた）。
 *
 * 候補を全部読んで、**1 本も直らなかった。**
 *
 *	大半    別資源。/custom-fields ⇔ /custom-alert-rules、
 *	        /wireless/alerts ⇔ /alerts、/uba/users ⇔ /users など
 *	2 本    綴りは確かに違うが、**繋ぎ先が 501 を返す殻**
 *	        /admin/security-governance/exceptions ⇔ /admin/governance/exceptions
 *	        /admin/dw/query ⇔ /admin/security-dw/query
 *	1 本    /admin/deception/stats ⇔ /admin/deception/assets/stats
 *	        —— これは**実装が本当に在った**。#1206 で解消済み
 *
 * 501 の 2 本は `docs/存在しないAPI宛先の仕分け.md` に**既に同じ判定が
 * 書いてあった**（「繋ぐと 404 が 501 に変わるだけ。画面側を未実装表示に
 * 直す方が筋」）。**過去の文書を先に読めば、この調査は要らなかった。**
 *
 * それでもこの走査を残すのは、**次に台帳を見て「未実装だから作ろう」と
 * する人が、綴り違いと 501 の殻を先に潰せるようにするため。** 期待値は
 * 低い —— 44 本見て 1 本、が実測。
 *
 * 使い方: node scripts/audit-route-spelling.js [--list]
 */

const fs = require('fs')
const path = require('path')

const ROOT = process.env.AUDIT_ROOT || path.resolve(__dirname, '..')
const API = path.join(ROOT, 'server', 'internal', 'api')
const LEDGER = path.join(API, 'testdata', 'frontend_route_gaps.txt')

// ── 1. 登録されている経路を集める ───────────────────────────────────
//
// グループの接頭辞を解決する。`g := protected.Group("/admin/data-lake")`
// のように変数へ受けてから登録する書き方が多く、**解決しないと 166 件を
// 「サーバにも無い」と誤判定する**（前例あり）。
//
// ★**以前は「ファイルごとに 1 つの表」で解いていて、実在しない経路を
// 捏造していた。** 同じ変数名が関数ごとに別の群に使われる:
//
//	wl := admin.Group("/wireless")          ← ある関数
//	wl := admin.Group("/admin/watchlist")   ← 別の関数
//
// 表は後に出た方で上書きされるので、`/wireless/*` は丸ごと消え、
// `/admin/watchlist/networks` のような実在しない経路が出ていた。
// gin の `router.Routes()` と突き合わせた実測 (2026-09-25):
// /api/v1 配下 1,610 本に対して **取りこぼし 112 本・捏造 82 本**。
// 綴り違いを探す道具が経路そのものを取り違えていた。
//
// いまは**関数ごとに、ソースの順に**解く。変数は、その関数の中でその位置より
// 前に最後に代入された群を指す。
//
// ★**引数で群を受け取る関数も解く。** `func darkwebRoutes(rg *gin.RouterGroup)`
// の `rg` は、その関数の中だけ見ても接頭辞が分からない。以前は `continue` で
// 黙って捨てていたので、そこに登録された経路は**「サーバに無い」側に数えられ、
// 実在する綴りの隣にある宛先を「候補なし」と報告していた** —— 上の 166 件と
// 同じ形の誤りである。呼び出し元の実引数から解き、それでも解けないものは
// 数えて報告する（黙って捨てない）。

const SEEDS = [['api', '/api/v1'], ['protected', '/api/v1'], ['s.router', '']]

function joinPath(base, seg) {
  return (base + seg).replace(/\/+$/, '').replace(/\/\//g, '/')
}

// Go の仮引数並びから、*gin.RouterGroup 型の名前と位置を取る。
// `a, b *gin.RouterGroup` は 2 つとも同じ型（型の無い名前は右隣の型を継ぐ）。
function routerGroupParams(paramList) {
  const parts = paramList.split(',').map(x => x.trim()).filter(Boolean)
  const out = []
  let typ = ''
  for (let i = parts.length - 1; i >= 0; i--) {
    const sp = parts[i].search(/\s/)
    const name = sp < 0 ? parts[i] : parts[i].slice(0, sp)
    if (sp >= 0) typ = parts[i].slice(sp).trim()
    if (typ === '*gin.RouterGroup') out.push({ name, index: i })
  }
  return out
}

// 行コメントを落とす。**コメントの中の登録文を経路として拾っていた**
// （`// protected.GET("/dashboard/stats", …)` のように、無効にした登録や
// 説明文の例を残してある箇所がある）。文字列の中の `//` は残す。
function stripLineComments(src) {
  return src.split('\n').map(line => {
    let inStr = false
    for (let i = 0; i < line.length - 1; i++) {
      const c = line[i]
      if (c === '\\' && inStr) { i++; continue }
      if (c === '"') inStr = !inStr
      else if (!inStr && c === '/' && line[i + 1] === '/') return line.slice(0, i)
    }
    return line
  }).join('\n')
}

// ファイルを関数に切る。トップレベルの `func` の行から次のそれまで。
function functionsOf(src) {
  const heads = [...src.matchAll(/^func\s+(?:\([^)]*\)\s*)?(\w+)\(([^)]*)\)/gm)]
  return heads.map((m, i) => ({
    name: m[1],
    params: routerGroupParams(m[2]),
    body: src.slice(m.index, i + 1 < heads.length ? heads[i + 1].index : src.length),
  }))
}

// 式が指す群の接頭辞（複数ありうる）。`x` か `x.Group("…")`。
function resolveExpr(expr, scope) {
  expr = expr.trim()
  const g = expr.match(/^([\w.]+)\.Group\(\s*"([^"]*)"/)
  if (g) return (scope.get(g[1]) || []).map(b => joinPath(b, g[2]))
  return scope.get(expr) || []
}

// 関数本体をソースの順に歩く。群の代入・経路の登録・群を渡す呼び出しを拾う。
function walk(fn, paramPrefixes, groupFuncs, onRoute, onCall, onUnresolved) {
  const scope = new Map(SEEDS.map(([k, v]) => [k, [v]]))
  for (const p of fn.params) {
    const known = paramPrefixes.get(`${fn.name}#${p.index}`)
    if (known && known.size) scope.set(p.name, [...known])
  }
  const events = []
  for (const m of fn.body.matchAll(/(\w+)\s*:?=\s*([\w.]+)\.Group\(\s*"([^"]*)"/g))
    events.push({ at: m.index, kind: 'group', name: m[1], parent: m[2], seg: m[3] })
  for (const m of fn.body.matchAll(/([\w.]+)\.(GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]*)"/g))
    events.push({ at: m.index, kind: 'route', recv: m[1], method: m[2], path: m[3] })
  for (const m of fn.body.matchAll(/(?:\bs\.)?\b(\w+)\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
    if (groupFuncs.has(m[1])) events.push({ at: m.index, kind: 'call', callee: m[1], args: m[2] })
  }
  events.sort((a, b) => a.at - b.at)
  for (const e of events) {
    if (e.kind === 'group') {
      const bases = scope.get(e.parent)
      if (bases && bases.length) scope.set(e.name, bases.map(b => joinPath(b, e.seg)))
    } else if (e.kind === 'route') {
      const bases = scope.get(e.recv)
      if (!bases || !bases.length) { onUnresolved(e.recv); continue }
      for (const b of bases) {
        let full = (b + e.path).replace(/\/\//g, '/')
        if (full.length > 1) full = full.replace(/\/$/, '')
        onRoute(`${e.method} ${full}`)
      }
    } else {
      const args = e.args.split(',')
      for (const p of groupFuncs.get(e.callee)) {
        if (p.index >= args.length) continue
        for (const b of resolveExpr(args[p.index], scope)) onCall(`${e.callee}#${p.index}`, b)
      }
    }
  }
}

function registeredRoutes() {
  const files = fs.readdirSync(API).filter(f => f.endsWith('.go') && !f.endsWith('_test.go'))
  const fns = []
  for (const f of files) {
    const src = stripLineComments(fs.readFileSync(path.join(API, f), 'utf8'))
    for (const fn of functionsOf(src)) fns.push({ ...fn, file: f })
  }
  const groupFuncs = new Map(fns.filter(fn => fn.params.length).map(fn => [fn.name, fn.params]))

  // 群を受け取る関数が、群を受け取る関数を呼ぶことがあるので、増えなくなるまで回す。
  const paramPrefixes = new Map()
  let out, unresolved
  for (let pass = 0; pass < 10; pass++) {
    out = new Set()
    unresolved = new Map()
    let grew = false
    for (const fn of fns) {
      walk(fn, paramPrefixes, groupFuncs,
        r => out.add(r),
        (key, base) => {
          if (!paramPrefixes.has(key)) paramPrefixes.set(key, new Set())
          const set = paramPrefixes.get(key)
          if (!set.has(base)) { set.add(base); grew = true }
        },
        recv => {
          const k = `${fn.file}: ${recv}`
          unresolved.set(k, (unresolved.get(k) || 0) + 1)
        })
    }
    if (!grew) break
  }
  return { routes: out, unresolved }
}

// パラメータの書き方を揃える。`${id}` `:id` `{id}` → `{}`
//
// ★**`?` 以降を先に落とす。** 台帳には `GET /api/v1/audit?${params}` のように
// クエリ文字列を持つ行が 13 本あり、落とさないと**登録されているのと同じ経路を
// 「綴り違い」として報告していた** —— この道具が区別するためだけに在る 1 点で。
function normalize(p) {
  return p.split('?')[0]
    .replace(/\$\{[^}]*\}/g, '{}').replace(/:[A-Za-z_]\w*/g, '{}').replace(/\{[^}]*\}/g, '{}')
}

function segs(p) { return normalize(p).split('/').filter(Boolean) }

// A: 区間を 1 つ足すか引くと一致するか。
function oneSegmentApart(a, b) {
  const [short, long] = a.length <= b.length ? [a, b] : [b, a]
  if (long.length - short.length !== 1) return false
  for (let skip = 0; skip < long.length; skip++) {
    const trimmed = long.filter((_, i) => i !== skip)
    if (trimmed.every((s, i) => s === short[i])) return true
  }
  return false
}

// B: 長さが同じで、違う区間が 1 つだけ。**その 2 つが語を共有している**こと
// も要求する（`controls` と `channels` のような無関係な組を落とす）。
function oneSegmentRenamed(a, b) {
  if (a.length !== b.length) return false
  const diff = []
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) diff.push(i)
  if (diff.length !== 1) return false
  const [x, y] = [a[diff[0]], b[diff[0]]]
  if (x === '{}' || y === '{}') return false
  const wx = new Set(x.split('-')), wy = new Set(y.split('-'))
  for (const w of wx) if (w.length > 2 && wy.has(w)) return true
  // 片方がもう片方を含む（supply-chain-risk ⊃ supply-chain）
  return x.includes(y) || y.includes(x)
}

const { routes, unresolved } = registeredRoutes()

// 解決した経路をそのまま出す。**解決器の答え合わせ用** —— gin の
// `router.Routes()` が返す実際の一覧と突き合わせれば、捏造と取りこぼしが
// 数で出る（下の「解決できない受け手」と同じく、黙って間違えないため）。
if (process.argv.includes('--routes')) {
  for (const r of [...routes].sort()) console.log(r)
  process.exit(0)
}
const byMethod = new Map()
for (const r of routes) {
  const [m, p] = r.split(' ')
  if (!byMethod.has(m)) byMethod.set(m, [])
  byMethod.get(m).push({ raw: p, segs: segs(p) })
}

const ledger = fs.readFileSync(LEDGER, 'utf8').split('\n')
  .map(l => l.trim()).filter(l => l && !l.startsWith('#'))

const hits = []
const noMatch = []
// 台帳にあるのに、綴りまで同じ経路が登録されているもの。**綴り違いでも
// 「サーバに無い」でもない** —— 台帳が古いか、条件付きで登録される経路
// （`if s.auditStore != nil { … }` など）で、台帳を作った構成では無かった。
// 以前はクエリ文字列を落とさなかったので `GET /api/v1/audit?${params}` が
// 同じ `GET /api/v1/audit` を「綴り違い」として出していた。
const exact = []
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i])
for (const line of ledger) {
  const sp = line.indexOf(' ')
  const method = line.slice(0, sp)
  const p = line.slice(sp + 1)
  const s = segs(p)
  const registered = byMethod.get(method) || []
  const twin = registered.find(r => same(s, r.segs))
  if (twin) { exact.push({ line, route: `${method} ${twin.raw}` }); continue }
  const cands = registered.filter(r =>
    oneSegmentApart(s, r.segs) || oneSegmentRenamed(s, r.segs))
  if (cands.length) hits.push({ line, cands: cands.map(c => `${method} ${c.raw}`) })
  else noMatch.push(line)
}

console.log(`登録されている経路: ${routes.size} 本`)
// **解けなかった受け手は黙って捨てない。** そこに登録された経路は上の数に
// 入っておらず、その隣の宛先は「候補なし」に見える。
const unresolvedTotal = [...unresolved.values()].reduce((a, b) => a + b, 0)
if (unresolvedTotal) {
  console.log(`  ★接頭辞を解けなかった登録: ${unresolvedTotal} 本（上の数に入っていない）`)
  for (const [k, n] of [...unresolved].sort()) console.log(`      ${k}  ${n} 本`)
}
console.log(`台帳の宛先        : ${ledger.length} 本`)
console.log(`  綴りまで同じ経路が登録済み: ${exact.length} 本（台帳が古いか、条件付きの登録）`)
for (const e of exact) console.log(`      ${e.line}  =  ${e.route}`)
console.log(`  綴り違いの候補あり: ${hits.length} 本`)
console.log(`  候補なし          : ${noMatch.length} 本`)
console.log(`\n**候補出しであって判定ではない。** 名前が似ていても別の資源のことがある`)
console.log(`（/playbooks と /admin/incident-playbooks は意味が違った）。両方の中身を読むこと。`)

if (process.argv.includes('--list')) {
  console.log(`\n${'─'.repeat(74)}\n綴り違いの候補: ${hits.length} 本\n${'─'.repeat(74)}`)
  for (const h of hits) {
    console.log(`  ${h.line}`)
    for (const c of h.cands) console.log(`      → ${c}`)
  }
}
