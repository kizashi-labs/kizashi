#!/usr/bin/env node
/**
 * NEXT_PUBLIC_USE_MOCK=false にしたとき、どの画面が何を失うかを数える。
 *
 * ── なぜ要るか ────────────────────────────────────────────────────
 *
 * 配布イメージは NEXT_PUBLIC_USE_MOCK=true で焼かれている
 * (frontend/Dockerfile)。つまり `m(MOCK_*)` は**実運用の画面に見本の数字を
 * そのまま出している**。フラグを落とせば見本は消えるが、消えた後に何が
 * 残るかは画面ごとに違う。
 *
 *   - 実 API を読んでいて mock は保険 → 空表示になるだけ（安全）
 *   - mock が唯一のデータ源            → 画面が丸ごと空（機能が消える）
 *   - `m(MOCK_OBJECT)` が返す `{}` に  → **実行時クラッシュ**
 *     プロパティアクセスや .map() がある   （白画面。空表示より悪い）
 *
 * **フラグを落とす前にこの 3 つ目を全部潰す必要がある。** 落としてから
 * 画面を1枚ずつ開いて探すのでは、開かれなかった画面が本番で白くなる。
 *
 * 使い方: node scripts/audit-mock-fallback.js [--json]
 */

const fs = require('fs')
const path = require('path')

const ROOT = path.resolve(__dirname, '..', 'frontend')
const SCAN_DIRS = ['app', 'components', 'lib']

// ─── ファイル収集 ───────────────────────────────────────────────────

function walk(dir, out = []) {
  let entries
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true })
  } catch {
    return out
  }
  for (const e of entries) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) {
      if (e.name === 'node_modules' || e.name === '.next') continue
      walk(p, out)
    } else if (/\.tsx?$/.test(e.name)) {
      out.push(p)
    }
  }
  return out
}

// ─── 解析 ───────────────────────────────────────────────────────────

// `const MOCK_X: T[] = [` / `const MOCK_X = {` から、その定数が配列か
// オブジェクトかを判定する。m() は配列なら [] を、それ以外は {} を返すので、
// **オブジェクトの方だけがクラッシュ源になる。**
const DEF_RE = /(?:const|let)\s+(MOCK_[A-Z0-9_]+)\s*(?::\s*([^=]+?))?\s*=\s*(.)/g

// 定義の開き括弧から対応する閉じ括弧までの文字範囲を返す。
// **これを取らないと、`MOCK_MODEL` が `MOCK_COMPONENTS` を組み立てている
// 行を「ガードを通っていない参照」として数えてしまう。** 合成された定数は
// 使用側で m() を通っているので、それは誤判定。
function spanOf(src, openIdx) {
  const open = src[openIdx]
  const close = open === '[' ? ']' : '}'
  let depth = 0
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i]
    if (ch === open) depth++
    else if (ch === close) {
      depth--
      if (depth === 0) return [openIdx, i]
    }
  }
  return [openIdx, src.length]
}

function parseDefs(src) {
  const defs = new Map()
  const spans = []
  for (const m of src.matchAll(DEF_RE)) {
    const [, name, type, open] = m
    if (open !== '[' && open !== '{') {
      // 文字列や数値の定数。**mock データではない**（MOCK_STORAGE_KEY など）。
      defs.set(name, { kind: 'scalar', isArray: null, type: (type || '').trim() })
      continue
    }
    const isArray = type ? /\[\s*\]\s*$|^\s*Array</.test(type.trim()) : open === '['
    defs.set(name, { kind: 'data', isArray, type: (type || '').trim() })
    spans.push(spanOf(src, m.index + m[0].length - 1))
  }
  return { defs, spans }
}

// コメント行を除いた行を返す（経緯としての言及を数えないため）。
function codeLines(src) {
  return src.split('\n').map((line, i) => {
    const t = line.trim()
    if (t.startsWith('//') || t.startsWith('*') || t.startsWith('/*')) return { no: i + 1, text: '' }
    return { no: i + 1, text: line }
  })
}

function analyze(file) {
  const src = fs.readFileSync(file, 'utf8')
  if (!/MOCK_[A-Z0-9_]/.test(src) && !/USE_MOCK/.test(src)) return null

  const { defs, spans } = parseDefs(src)
  const lines = codeLines(src)
  const code = lines.map(l => l.text).join('\n')

  // 行頭の文字位置。定義の内側かどうかを判定するのに使う。
  const lineStart = []
  {
    let off = 0
    for (const raw of src.split('\n')) {
      lineStart.push(off)
      off += raw.length + 1
    }
  }
  const insideDef = idx => spans.some(([a, b]) => idx > a && idx < b)

  const usages = []          // { name, form, line, isArray }
  const unguarded = []       // ガードを通らない MOCK_ 参照

  for (const { no, text } of lines) {
    if (!text.includes('MOCK_')) continue
    for (const um of text.matchAll(/\b(MOCK_[A-Z0-9_]+)\b/g)) {
      const name = um[1]
      const def = defs.get(name)
      // 定義行そのものは使用ではない
      if (new RegExp(`(?:const|let)\\s+${name}\\b`).test(text)) continue
      // 文字列定数（MOCK_STORAGE_KEY など）は mock データではない
      if (def && def.kind === 'scalar') continue
      // 別の MOCK_ 定義の内側で組み立てているだけの参照は、使用ではない。
      // 合成された定数は使用側で m() を通っている。
      if (insideDef(lineStart[no - 1] + um.index)) continue
      // ガードは MOCK_ 名を直接包んでいるとは限らない。実例:
      //   mockOr(lang === 'ja' ? MOCK_BRIEFING_JA : MOCK_BRIEFING_EN, EMPTY)
      //   mockOr({ assessments: MOCK_ASSESSMENTS }, EMPTY)
      // **直包みだけを見ると、正しくガードされている 2 画面を「ガード無し」と
      // 報告する。** 誤検知は台帳を長くして本物を埋めるので、包む形は問わない。
      let form = 'bare'
      if (new RegExp(`\\bm\\(\\s*${name}\\b`).test(text)) form = 'm()'
      else if (new RegExp(`\\bmockOr\\(\\s*${name}\\b`).test(text)) form = 'mockOr()'
      else if (/\bmockOr\s*\(/.test(text)) form = 'mockOr()（間接）'
      else if (/(?:^|[^\w.])m\s*\(/.test(text)) form = 'm()（間接）'
      else if (/USE_MOCK/.test(text)) form = 'USE_MOCK三項'
      usages.push({ name, form, line: no, isArray: def ? def.isArray : null })
      if (form === 'bare') unguarded.push({ name, line: no })
    }
  }

  // USE_MOCK 三項の外側にある `initialData: MOCK_X` 等も拾えるよう、
  // 直前行に USE_MOCK があるものは bare から救済する。
  for (const u of unguarded.slice()) {
    const prev = lines[u.line - 2]
    if (prev && /USE_MOCK/.test(prev.text)) {
      u.rescued = true
    }
  }
  const reallyUnguarded = unguarded.filter(u => !u.rescued)

  const hasApi = /\bapiFetch(?:List)?\s*\(/.test(code)
  const hasQuery = /useQuery\s*[<(]/.test(code)

  // クラッシュ候補: オブジェクト型の mock を m() に通し、その戻り値に
  // プロパティアクセスまたは .map() をしている箇所。
  const crashRisk = []
  for (const u of usages) {
    if (u.form !== 'm()' || u.isArray !== false) continue
    const text = lines[u.line - 1].text
    // m(MOCK_OBJ).field / m(MOCK_OBJ).field.map(...) を直接書いている
    if (new RegExp(`m\\(\\s*${u.name}\\s*\\)\\s*\\.`).test(text)) {
      crashRisk.push({ ...u, why: 'm() の戻り値に直接プロパティアクセス' })
      continue
    }
    // const x = m(MOCK_OBJ) → 後段で x.something.map( を使っている
    const assign = text.match(/(?:const|let)\s+(\w+)[^=]*=\s*[^=]*m\(/)
    if (assign) {
      const v = assign[1]
      const deref = new RegExp(`\\b${v}\\.\\w+\\s*(?:\\.\\w+)*\\s*\\.\\s*(?:map|filter|forEach|reduce|slice|length)\\b`)
      const propAccess = new RegExp(`\\b${v}\\.\\w+`)
      if (deref.test(code)) crashRisk.push({ ...u, why: `${v}.… に配列メソッド` })
      else if (propAccess.test(code)) crashRisk.push({ ...u, why: `${v}.… にプロパティアクセス（undefined 描画）` })
    }
  }

  // 空状態の有無。**これがあるかどうかで「空表示」と「白い帯」が分かれる。**
  // 完全な判定ではない（画面を開いて見るのが本当の判定）。目安として数える。
  const hasEmptyState =
    /\.length\s*===?\s*0/.test(code) ||
    /\.length\s*>\s*0\s*\?/.test(code) ||
    /該当|見つかり|ありません|登録されていません|EmptyState/.test(code)

  const dataDefs = [...defs.values()].filter(d => d.kind === 'data')

  return {
    file: path.relative(ROOT, file).replace(/\\/g, '/'),
    defs: dataDefs.length,
    objectDefs: dataDefs.filter(d => !d.isArray).length,
    usages: usages.length,
    unguarded: reallyUnguarded,
    hasApi,
    hasQuery,
    hasEmptyState,
    crashRisk,
  }
}

// ─── 実行 ───────────────────────────────────────────────────────────

const files = SCAN_DIRS.flatMap(d => walk(path.join(ROOT, d)))
const results = files.map(analyze).filter(Boolean)

// 分類。**「実 API を読んでいるか」が空表示と機能喪失を分ける。**
const CLASS = {
  CRASH: 'A. クラッシュ懸念（m() の {} を参照）',
  NO_API: 'B. mock が唯一のデータ源（API 呼び出し無し）',
  UNGUARDED: 'C. ガード無しの MOCK_ 参照',
  FALLBACK: 'D. 実 API あり・mock は保険（空表示になる）',
}

function classify(r) {
  if (r.crashRisk.length > 0) return CLASS.CRASH
  if (r.unguarded.length > 0) return CLASS.UNGUARDED
  if (r.usages > 0 && !r.hasApi && !r.hasQuery) return CLASS.NO_API
  return CLASS.FALLBACK
}

const buckets = new Map(Object.values(CLASS).map(k => [k, []]))
for (const r of results) buckets.get(classify(r)).push(r)

if (process.argv.includes('--json')) {
  console.log(JSON.stringify({ results, buckets: Object.fromEntries(buckets) }, null, 2))
  process.exit(0)
}

console.log(`走査: ${files.length} ファイル / mock を含む: ${results.length} ファイル`)
console.log(`MOCK_ 定数: ${results.reduce((a, r) => a + r.defs, 0)} 本`)
console.log(`使用箇所:   ${results.reduce((a, r) => a + r.usages, 0)} 箇所\n`)

for (const [name, list] of buckets) {
  console.log(`\n${'─'.repeat(70)}\n${name}: ${list.length} ファイル\n${'─'.repeat(70)}`)
  list.sort((a, b) => b.usages - a.usages)
  for (const r of list) {
    const flags = [r.hasApi ? 'API' : '', r.hasQuery ? 'Query' : ''].filter(Boolean).join('+') || 'なし'
    const empty = r.hasEmptyState ? '' : ' 空状態なし'
    console.log(`  ${r.file}  [定数${r.defs} 使用${r.usages} 取得:${flags}${empty}]`)
    for (const c of r.crashRisk) console.log(`      ⚠ L${c.line} ${c.name}: ${c.why}`)
    for (const u of r.unguarded) console.log(`      ! L${u.line} ${u.name} がガードを通っていない`)
  }
}
