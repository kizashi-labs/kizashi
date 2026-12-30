#!/usr/bin/env node
/**
 * `MOCK_` を名乗らない作り物データを数える。
 *
 * ── なぜ別に要るか ──────────────────────────────────────────────────
 *
 * `NEXT_PUBLIC_USE_MOCK` が効くのは `m()` / `mockOr()` を通った
 * `MOCK_*` だけ。**名前が違えばフラグは何もしない。**
 *
 * 実例 (app/threat-map/page.tsx): `THREAT_SOURCES` に
 * 「中国 / 14,872件 / apt / critical」などが直書きされ、API の
 * `data?.sources` は一度も使われないまま、この定数が無条件で描画される。
 * フラグを false にしても**この画面の作り物は 1 つも消えない**。
 *
 * つまり「フラグを落とせば見本は消える」は成り立たない。落とす前に、
 * 名前を変えて residing している分を別に数える必要がある。
 *
 * 判定は候補出しまで。**本当の判定は画面を開くこと。**
 *
 * 使い方: node scripts/audit-unnamed-fixtures.js
 */

const fs = require('fs')
const path = require('path')

const ROOT = path.resolve(__dirname, '..', 'frontend')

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
    } else if (/\.tsx$/.test(e.name)) {
      out.push(p)
    }
  }
  return out
}

// モジュール直下（インデント無し）の const 配列だけを見る。関数の中の
// 定数は表示用のラベル表などが多く、作り物データとは別物。
const ARR_RE = /^const\s+([A-Z][A-Z0-9_]*)\s*(?::\s*[^=]+)?=\s*\[/gm

function spanOf(src, openIdx) {
  let depth = 0
  for (let i = openIdx; i < src.length; i++) {
    if (src[i] === '[') depth++
    else if (src[i] === ']') {
      depth--
      if (depth === 0) return [openIdx, i]
    }
  }
  return [openIdx, src.length]
}

// ラベル表・列定義・タブ定義は作り物データではない。名前で除く。
const BENIGN = /^(TABS?|COLUMNS?|NAV|MENU|LINKS?|ROUTES?|OPTIONS?|FILTERS?|LABELS?|COLORS?|ICONS?|STEPS?|SEVERITIES|STATUSES|TYPES?|FIELDS?|PRESETS?|SORT|SIZES?|LOCALES?|UNITS?)$/

// 作り物データらしさ: 実測値に見える数値・日時・固有名詞を含む。
function looksLikeFixture(body) {
  const signals = [
    /\b\d{3,}\b/,                                  // 3桁以上の数値
    /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/,               // ISO 日時
    /\b(?:19|20)\d{2}-\d{2}-\d{2}\b/,              // 日付
    /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/,      // IP
    /\b[0-9a-f]{32,64}\b/,                         // ハッシュ
    /\b\d+\.\d+\s*%|\bpercent|_rate\b/,            // 率
  ]
  // **閾値 2 は厳しすぎた。** きっかけになった当の `THREAT_SOURCES`
  // （threat-map の「中国 / 14,872件 / apt / critical」）が、合致する signal が
  // 3桁数値の 1 つだけで漏れていた。**自分の走査が、探すきっかけになった
  // 実例を取りこぼしていないかは必ず確かめること。**
  return signals.some(re => re.test(body))
}

const files = walk(path.join(ROOT, 'app'))
const hits = []

for (const file of files) {
  const src = fs.readFileSync(file, 'utf8')
  for (const m of src.matchAll(ARR_RE)) {
    const name = m[1]
    if (name.startsWith('MOCK_')) continue      // フラグが効く分は別台帳
    if (BENIGN.test(name)) continue
    const open = m.index + m[0].length - 1
    const [a, b] = spanOf(src, open)
    const body = src.slice(a, b)
    const elements = (body.match(/\{\s*\w+\s*:/g) || []).length
    if (elements < 3) continue
    if (!looksLikeFixture(body)) continue

    // その定数が描画で使われているか（定義の外での参照）。
    const outside = src.slice(0, a) + src.slice(b)
    const used = new RegExp(`\\b${name}\\b`).test(outside)
    if (!used) continue

    const line = src.slice(0, m.index).split('\n').length
    hits.push({
      file: path.relative(ROOT, file).replace(/\\/g, '/'),
      name,
      line,
      elements,
      guarded: /\bm\(|\bmockOr\(|USE_MOCK/.test(outside.match(new RegExp(`.*\\b${name}\\b.*`, 'g'))?.join('\n') || ''),
    })
  }
}

hits.sort((x, y) => y.elements - x.elements)
console.log(`MOCK_ を名乗らない作り物データの候補: ${hits.length} 箇所 / ${new Set(hits.map(h => h.file)).size} ファイル`)
console.log('（候補出しです。作り物かどうかの判定は画面とコードを読むこと）\n')
for (const h of hits) {
  console.log(`  ${h.file}:${h.line}  ${h.name}  [要素${h.elements}${h.guarded ? '' : ' ガード無し'}]`)
}
