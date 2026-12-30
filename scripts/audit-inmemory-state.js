#!/usr/bin/env node
/**
 * プロセス内にしか残らない状態を洗い出す。
 *
 * ── なぜ要るか ──────────────────────────────────────────────────────
 *
 * 同じ形の欠陥が 3 件続けて出た。
 *
 *	ZeroTrust ポリシー  zero_trust_policies 表あり、Engine は pool を持つ、
 *	                    だが e.policies スライスしか触らない
 *	トークン失効        user_sessions 表あり（jti 列に「blocklist連携」と
 *	                    コメントまである）、だが map しか触らない
 *	自動対応ルール      remediation_rules 表あり、列もほぼ 1 対 1、
 *	                    だが e.rules スライスしか触らない
 *
 * **どれも「表があり、列も合っており、保存先への口も持っているのに、
 * 読み書きだけが無い」。** 運用者が登録した設定は再起動で消え、画面にも
 * ログにも出ない。自動対応ルールに至っては端末隔離を含むので、**検知が
 * 鳴っても隔離が走らない状態に誰も気づけない。**
 *
 * 1 件ずつ読むより、機械的に出したほうが早く、取りこぼさない。
 *
 * ── 判定 ────────────────────────────────────────────────────────────
 *
 * 保存先への口 (pool) と状態 (スライス / マップ) を両方持つ型について、
 * **状態を書き換えるメソッドを 1 つずつ**見る。
 *
 *	表に書く      … 永続化されている。対象外
 *	表から読む    … 反映役。書かないのが正しい。対象外
 *	どちらも無い  … **運用者の操作がメモリにしか残らない**。これを挙げる
 *
 * **「読む役」を分けないと、正常な型を欠陥として報告する。**
 * 実測: scheduler.RealtimeCorrelator.loadRules は correlation_rules を
 * SELECT して r.rules に入れるだけで、書き込みは無い。それが正しい形
 * （ルールの作成・編集は API ハンドラが表に対して行う）。前の版はこれを
 * 候補に挙げ、**「画面で作った相関ルールは一度も評価されない」と誤って
 * 報告した。**
 *
 * ── 候補出しであって判定ではない ────────────────────────────────────
 *
 * 実測 (2026-09-21): 候補 12 件を全部読んだところ、**本物は 0 件**だった。
 * 残っているのは重複抑止のキャッシュ、相関の時間窓、直近 N 件のリング
 * バッファ、起動時に環境変数から入る設定など、**消えてよい状態**か、
 * 別経路で表にも保存されているもの。
 *
 * この走査で見つかった本物は先に 3 件（ZeroTrust ポリシー / トークン失効 /
 * 自動対応ルール）あり、いずれも修正済み。**候補の件数を欠陥の件数として
 * 報告しないこと。** 必ず中身を読み、経路の登録まで確かめてから結論を出す。
 *
 * 使い方: node scripts/audit-inmemory-state.js [--list]
 */

const fs = require('fs')
const path = require('path')

const ROOT = process.env.AUDIT_ROOT || path.resolve(__dirname, '..')
const INTERNAL = path.join(ROOT, 'server', 'internal')
const MIGRATIONS = path.join(ROOT, 'server', 'migrations')

// SQL を直接書く形だけを「書き込み」とする。動詞の一覧は行き止まり
// （`time.Now().Add(...)` が Add に当たった前例がある）。
const WRITE = /(\.Exec\(|\bINSERT\s+INTO\b|\bUPDATE\s+\w|\bDELETE\s+FROM\b|ON CONFLICT|\.SendBatch\(|\.CopyFrom\()/i
// 表から読む形。**読んで反映するだけのメソッドは正常。**
const READ = /(SELECT[\s\S]{0,400}?FROM|\.Query\(|\.QueryRow\()/i
// 保存先への口
const POOL_FIELD = /^\s*(\w+)\s+\*?(?:pgxpool\.Pool|sql\.DB|pgx\.Conn|sqlx\.DB)\s*(?:\/\/.*)?$/
// 状態（スライス / マップ）
const STATE_FIELD = /^\s*(\w+)\s+(\[\]\*?[\w.]+|map\[[\w.\[\]]+\]\*?[\w.]+)\s*(?:\/\/.*)?$/

function goFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) goFiles(p, out)
    else if (e.name.endsWith('.go') && !e.name.endsWith('_test.go')) out.push(p)
  }
  return out
}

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
    out.push({ recvVar: m[1], recv: m[2], name: m[3], body: src.slice(brace, i) })
  }
  return out
}

// ── 1. 表の一覧 ─────────────────────────────────────────────────────
const tables = new Set()
if (fs.existsSync(MIGRATIONS)) {
  for (const f of fs.readdirSync(MIGRATIONS).filter(f => f.endsWith('.sql'))) {
    const src = fs.readFileSync(path.join(MIGRATIONS, f), 'utf8')
    for (const m of src.matchAll(/CREATE TABLE(?:\s+IF NOT EXISTS)?\s+(\w+)/gi)) {
      tables.add(m[1].toLowerCase())
    }
  }
}

// ── 2. 型ごとに、口・状態・書き込みを集める ─────────────────────────
const types = new Map()  // Type -> {file, pkg, poolField, stateFields:[], wrote, methods}

for (const f of goFiles(INTERNAL)) {
  const src = fs.readFileSync(f, 'utf8')
  const pkg = path.basename(path.dirname(f))
  for (const m of src.matchAll(/type\s+(\w+)\s+struct\s*\{([\s\S]*?)\n\}/g)) {
    const name = m[1]
    let poolField = null
    const stateFields = []
    for (const line of m[2].split('\n')) {
      const pm = line.match(POOL_FIELD)
      if (pm) { poolField = pm[1]; continue }
      const sm = line.match(STATE_FIELD)
      if (sm) stateFields.push(`${sm[1]} ${sm[2]}`)
    }
    if (!poolField || stateFields.length === 0) continue
    // **キーは pkg.Type。** 型名だけにすると同名が上書きし合う ——
    // `Engine` だけで 9 パッケージにあり、実測で 8 個が黙って捨てられて
    // いた（remediation.Engine の rules を見つけられなかった原因）。
    types.set(`${pkg}.${name}`, { name, file: path.relative(ROOT, f), pkg, poolField,
      stateFields, mutated: new Set(), persisted: new Set(),
      loaders: new Set(), offenders: {} })
  }
}

// **型の「どこか」が書いていれば無罪、では取りこぼす。**
//
// remediation.Engine は remediation_logs へ INSERT する。だが rules
// （運用者が登録する自動対応ルール）はスライスにしか無い。型単位で見ると
// 「書いている」ので候補から外れ、**端末隔離を含むルールが再起動で消える
// ことを見つけられなかった。**
//
// 状態のフィールドごとに見る。そのフィールドを書き換えるメソッドの中に
// 書き込みが 1 つも無ければ、**その状態はプロセス内にしか残らない。**
for (const f of goFiles(INTERNAL)) {
  const src = fs.readFileSync(f, 'utf8')
  const pkg = path.basename(path.dirname(f))
  for (const fn of functionsIn(src)) {
    const t = types.get(`${pkg}.${fn.recv}`)
    if (!t) continue
    for (const sf of t.stateFields) {
      const field = sf.split(' ')[0]
      // 代入・append・キー代入・delete のいずれかで触っているか。
      const v = fn.recvVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      const fl = field.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      const mutates = new RegExp(
        '\\b' + v + '\\.' + fl + '\\s*=' +
        '|append\\(\\s*' + v + '\\.' + fl +
        '|\\b' + v + '\\.' + fl + '\\[[^\\]]*\\]\\s*=' +
        '|delete\\(\\s*' + v + '\\.' + fl)
      if (!mutates.test(fn.body)) continue

      // **書き換えるメソッドを 3 つに分ける。**
      //
      // 前の版は「書き込みがあるか」だけを見て、無ければ候補に挙げていた。
      // それだと **表から読んで反映するだけのメソッドまで候補になる。**
      //
      // 実測: scheduler.RealtimeCorrelator.loadRules は correlation_rules を
      // SELECT して r.rules に入れる。書き込みは無いが、**それが正しい形**
      // （ルールの作成・編集は API ハンドラが表に対して行う）。これを
      // 「保存されない状態」として報告し、**誰も読んでいないと誤って
      // 結論した。**
      //
      //   writes  表に書く      … 永続化されている
      //   reads   表から読む    … 反映役。書かないのが正しい
      //   neither どちらも無い  … **運用者の操作がメモリにしか残らない**
      if (WRITE.test(fn.body)) {
        t.persisted.add(field)
      } else if (READ.test(fn.body)) {
        t.loaders.add(`${fn.recv}.${fn.name}`)
      } else {
        t.mutated.add(field)
        ;(t.offenders[field] = t.offenders[field] || []).push(fn.name)
      }
    }
  }
}

// ── 3. 表の当たりを付ける ───────────────────────────────────────────
// 型名を snake_case にして、その語を含む表を探す。判定ではなく手掛かり。
function guessTables(typeName, pkg) {
  const snake = typeName.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
  const words = [...new Set([...snake.split('_'), pkg].filter(w => w.length > 3 &&
    !['engine', 'store', 'handler', 'manager', 'cache', 'service'].includes(w)))]
  if (words.length === 0) return []
  return [...tables].filter(t => words.some(w => t.includes(w))).slice(0, 4)
}

const candidates = []
for (const [key, t] of types) {
  // 書き換えられているのに、そのメソッドが一度も書かないフィールド。
  const memoryOnly = [...t.mutated].filter(f => !t.persisted.has(f))
  if (memoryOnly.length === 0) continue
  candidates.push({ ...t, key, memoryOnly, tables: guessTables(t.name, t.pkg) })
}
candidates.sort((a, b) => b.tables.length - a.tables.length || a.key.localeCompare(b.key))

const withTable = candidates.filter(c => c.tables.length > 0)
const without = candidates.filter(c => c.tables.length === 0)

console.log(`保存先への口と状態を両方持つ型: ${types.size} 個`)
console.log(`  うち、書き換えても保存されない状態を持つ: ${candidates.length} 個`)
console.log(`      対応しそうな表がある            : ${withTable.length} 個`)
console.log(`      表の当たりが付かない            : ${without.length} 個（**無罪ではない**）`)
console.log(`\n**候補出しであって判定ではない。** 消えてよい状態を意図して持つ型（キャッシュ等）もある。`)
console.log(`表の当たりは型名からの推測なので、外れていることがある。必ず中身を読むこと。`)

function dump(title, list) {
  console.log(`\n${'─'.repeat(74)}\n${title}: ${list.length} 個\n${'─'.repeat(74)}`)
  for (const c of list) {
    console.log(`  ${c.key}  (${c.file})`)
    console.log(`      口: ${c.poolField}`)
    for (const f of c.memoryOnly) {
      console.log(`      **保存されない状態**: ${f}  ← ${(c.offenders[f] || []).join(', ')}`)
    }
    if (c.loaders.size) console.log(`      （表から読む役: ${[...c.loaders].join(', ')}）`)
    if (c.tables.length) console.log(`      表の当たり: ${c.tables.join(', ')}`)
  }
}

if (process.argv.includes('--list')) {
  dump('対応しそうな表がある', withTable)
  dump('表の当たりが付かない', without)
}
