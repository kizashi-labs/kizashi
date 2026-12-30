#!/usr/bin/env node
/**
 * 「サーバに無い宛先」192 本を、直し方で仕分ける。
 *
 * ── なぜ仕分けるか ──────────────────────────────────────────────
 *
 * 192 本を「1 本ずつ製品判断」と言ってしまうと着手できない。実際には
 * **判断が要るものと要らないものが混ざっている**。材料の有無で機械的に
 * 分けられるので、判断が要る分だけを残す。
 *
 *   A 結線漏れ  ハンドラの実装がある。登録されていないだけ
 *               → 製品判断は不要。routes に足す
 *   B 資源あり  同じ資源の別経路が実在する
 *               → 画面の呼び先を直すか、経路を足すか。設計の確認だけ
 *   C 表がある  DB に対応する表がある（= データモデルは決まっている）
 *               → 実装すれば動く。工数の判断
 *   D 何も無い  ハンドラも表も無い。**画面だけが存在する機能**
 *               → 作るか、画面を取り下げるか。ここが本当の製品判断
 *
 * **この仕分けも候補出しであって判定ではない。** 名前の付け方が揺れている
 * ものは取りこぼす（例: 画面の awareness-campaigns に対しサーバは
 * security-awareness）。D に入ったものは、消す前に必ず人が見ること。
 *
 * 使い方: node scripts/audit-api-triage.js
 */

const fs = require('fs')
const path = require('path')
const { execFileSync } = require('child_process')

const ROOT = path.resolve(__dirname, '..')
const HANDLERS = path.join(ROOT, 'server', 'internal', 'api', 'handlers')
const MIGRATIONS = path.join(ROOT, 'server', 'migrations')

// 突合スクリプトの出力から「Go にも見当たらない」宛先を取る。
// **数字を 2 か所で数えない。** 片方だけ直したときに食い違う。
function missingPaths() {
  const out = execFileSync(process.execPath, [path.join(__dirname, 'audit-api-contract.js')], {
    maxBuffer: 1e8, encoding: 'utf8',
  })
  const sec = out.split('go-none:')[1] || ''
  const lines = sec.split('\n')
  const items = []
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^ {2}(\w+)\s+(\/api\/v1\/\S+)/)
    if (!m) continue
    const loc = (lines[i + 1] || '').trim()
    items.push({ method: m[1], path: m[2], file: loc.split(':')[0], line: loc.split(':')[1] })
  }
  return items
}

// 宛先から「資源名」を取る。/api/v1/admin/ は接頭辞なので落とす。
function resourceOf(p) {
  const segs = p.replace(/^\/api\/v1\//, '').split('/').filter(s => s && s !== '{id}')
  if (segs[0] === 'admin') segs.shift()
  return segs[0] || ''
}

// 資源名の表記ゆれを吸収した候補（data-lake → data_lake / datalake）
function variants(res) {
  const a = res.replace(/-/g, '_')
  const b = res.replace(/-/g, '')
  return [...new Set([res, a, b])]
}

const handlerFiles = fs.readdirSync(HANDLERS).filter(f => f.endsWith('.go') && !f.endsWith('_test.go'))
const migrationText = fs.readdirSync(MIGRATIONS)
  .filter(f => f.endsWith('.sql'))
  .map(f => fs.readFileSync(path.join(MIGRATIONS, f), 'utf8'))
  .join('\n')

// 登録済みルート（接頭辞解決済み）。audit-api-contract.js と同じ解き方。
function goRoutes() {
  const dir = path.join(ROOT, 'server', 'internal', 'api')
  const src = fs.readdirSync(dir)
    .filter(f => /^(router|routes_).*\.go$/.test(f) && !f.endsWith('_test.go'))
    .map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n')
  const prefix = new Map([['s.router', ''], ['api', '/api/v1'], ['protected', '/api/v1']])
  const join = (a, b) => (a + (b === '/' ? '' : b)).replace(/\/{2,}/g, '/')
  for (let pass = 0; pass < 6; pass++) {
    let added = 0
    for (const m of src.matchAll(/(\w+)\s*:?=\s*([\w.]+)\.Group\(\s*"([^"]*)"/g)) {
      const [, name, parent, seg] = m
      if (!prefix.has(parent)) continue
      const full = join(prefix.get(parent), seg)
      if (prefix.get(name) !== full) { prefix.set(name, full); added++ }
    }
    if (added === 0) break
  }
  const routes = new Set()
  for (const m of src.matchAll(/((?:\w+\.)?\w+)\.(GET|POST|PUT|PATCH|DELETE)\(\s*"([^"]*)"/g)) {
    const [, v, , p] = m
    if (prefix.has(v)) routes.add(join(prefix.get(v), p))
  }
  return [...routes]
}

const routes = goRoutes()

// ハンドラの型名（レシーバ）と、routes から参照されている型名。
const handlerTypes = new Set()
for (const f of handlerFiles) {
  const src = fs.readFileSync(path.join(HANDLERS, f), 'utf8')
  for (const m of src.matchAll(/^func \(\w+ \*(\w+Handler)\)/gm)) handlerTypes.add(m[1].replace(/Handler$/, ''))
}
const routesSrc = (() => {
  const dir = path.join(ROOT, 'server', 'internal', 'api')
  return fs.readdirSync(dir)
    .filter(f => /^(router|routes_).*\.go$/.test(f) && !f.endsWith('_test.go'))
    .map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n')
})()
const wiredTypes = new Set()
for (const m of routesSrc.matchAll(/s\.handlers\.(\w+)/g)) {
  wiredTypes.add(m[1])
  wiredTypes.add(m[1].charAt(0).toUpperCase() + m[1].slice(1))
}

function classify(item) {
  const res = resourceOf(item.path)
  if (!res) return { bucket: 'D', why: '資源名を取れない' }
  const vs = variants(res)

  // B1: 資源名が違うだけで、残りのパスは一致する
  //
  //   画面 /api/v1/admin/supply-chain-risk/vendors
  //   実体 /api/v1/admin/supply-chain/vendors
  //
  // **これは製品判断ではなく綴りの取り違え。** B に混ぜると 112 本の山に
  // 埋もれて、機械的に直せる分が見えなくなる。
  const shape = item.path.replace(/\{[^}]*\}/g, '{}')
  const rest = shape.replace(/^\/api\/v1\/(admin\/)?[^/]+/, '')
  if (rest) {
    for (const r of routes) {
      const rs = r.replace(/:[^/]+/g, '{}')
      const rRest = rs.replace(/^\/api\/v1\/(admin\/)?[^/]+/, '')
      if (rRest !== rest) continue
      const rRes = (rs.replace(/^\/api\/v1\/(admin\/)?/, '').split('/')[0] || '')
      if (!rRes || rRes === res) continue
      // 片方がもう片方を含む（supply-chain ⊂ supply-chain-risk）ときだけ。
      // **無関係な資源が同じ末尾を持つだけで繋がないため。**
      const a = res.replace(/-/g, ''), b = rRes.replace(/-/g, '')
      if (a.includes(b) || b.includes(a)) {
        return { bucket: 'B1', why: '資源名の綴り違い', evidence: `→ ${r}` }
      }
    }
  }

  // B: 同じ資源の経路が既に登録されている（別の下位パス）
  const sameResource = routes.filter(r => vs.some(v => r.includes('/' + v)))
  if (sameResource.length > 0) {
    return { bucket: 'B', why: `同じ資源の経路あり`, evidence: sameResource.slice(0, 2).join(' , ') }
  }

  // A: ハンドラの型はあるのに routes から一度も参照されていない
  //
  // **ファイル名で探すと誤る。** 最初 `f.includes(v)` で見ていたので、
  // 資源 `pag` が `fim_page_handler.go` に当たり、実際には登録済みの
  // security_dw / supply_chain_risk なども「未登録」に落ちていた。
  // 判定は型名（`s.handlers.<Type>` が routes に出るか）で行う。
  const typeName = vs.map(v => v.split(/[-_]/).map(w => w[0].toUpperCase() + w.slice(1)).join(''))
  const unwired = typeName.find(t => handlerTypes.has(t) && !wiredTypes.has(t))
  if (unwired) return { bucket: 'A', why: 'ハンドラ型あり・routes から未参照', evidence: unwired }

  // C: DB に表がある
  const table = vs.map(v => v.replace(/-/g, '_')).find(v =>
    new RegExp(`CREATE TABLE (IF NOT EXISTS )?${v}\\b`, 'i').test(migrationText))
  if (table) return { bucket: 'C', why: 'DB に表あり', evidence: table }

  return { bucket: 'D', why: 'ハンドラも表も無い' }
}

const items = missingPaths().map(it => ({ ...it, ...classify(it) }))
const buckets = { A: [], B1: [], B: [], C: [], D: [] }
for (const it of items) buckets[it.bucket].push(it)

const LABEL = {
  A: 'A 結線漏れ（ハンドラ型あり・routes から未参照）── 製品判断は不要',
  B1: 'B1 資源名の綴り違い ── 画面の呼び先を直すだけ。製品判断は不要',
  B: '同じ資源の別経路が実在 ── 呼び先を直すか経路を足すか',
  C: 'C DB に表がある ── 実装すれば動く',
  D: 'D ハンドラも表も無い ── 作るか画面を取り下げるか（本当の製品判断）',
}

console.log(`仕分け対象: ${items.length} 本\n`)
for (const k of ['A', 'B1', 'B', 'C', 'D']) {
  console.log(`  ${k.padEnd(2)}: ${String(buckets[k].length).padStart(3)} 本  ${LABEL[k]}`)
}

for (const k of ['A', 'B1', 'C', 'B', 'D']) {
  const list = buckets[k]
  if (list.length === 0) continue
  console.log(`\n${'─'.repeat(74)}\n${LABEL[k]}  (${list.length} 本)\n${'─'.repeat(74)}`)
  // 画面ごとにまとめる。**1 本ずつ見るより、画面単位の方が判断しやすい。**
  const byFile = {}
  for (const it of list) (byFile[it.file] = byFile[it.file] || []).push(it)
  for (const [f, l] of Object.entries(byFile).sort((a, b) => b[1].length - a[1].length)) {
    console.log(`  ${f.replace(/^app\//, '')}  (${l.length} 本)`)
    for (const it of l) {
      console.log(`      ${it.method.padEnd(6)} ${it.path}`)
      if (it.evidence) console.log(`             → ${it.evidence}`)
    }
  }
}
