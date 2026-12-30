import { describe, it, expect } from 'vitest'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

/**
 * **KPI タイルの数字が、ソースに書かれた文字列リテラルでないか。**
 *
 * 2026-10-20、`admin/patch-automation` のタイルはこうでした:
 *
 *     const STATS = [
 *       { label: 'コンプライアンス率', value: '87.3%' },
 *       { label: '高リスク未適用',     value: '8' },
 *       { label: '今月ジョブ',         value: '8' },
 *       { label: '成功率',             value: '97.5%' },
 *     ]
 *
 * 5 枚のうち 4 枚が固定値です。`/patch-automation/stats` は**最初から
 * 登録されていて `patch_jobs` を実際に数えていました** —— 画面が一度も
 * 呼んでいなかっただけです。パッチ適用状況の報告にそのまま使われる
 * 数字なので、これは未実装ではなく**嘘の報告**でした。
 *
 * ## 既にあるゲートは、どれもこの形を見ません
 *
 *     fabricated-constants   `mock` と自称するコメント付き定数
 *     fabricated-data        Math.random()
 *     fabricated-verdict     catch で「成功」と言う形
 *     scorecard-honesty      **dashboard と security-scorecard の 2 ファイル名指し**
 *
 * これは「mock とも書かず、乱数も使わず、ただ測った顔で literal を
 * 置く」形です。`MOCK_*` という名前でもないので、`scripts/` の codemod 群
 * （`apply-mock-guard.js` など）も全部素通りしました。
 *
 * ## 何を見るか
 *
 * `app/**` の `.tsx` から `label`/`title` と `value` を持つオブジェクト
 * リテラルを拾い、`value` が**数字を含む文字列リテラル**のものを数えます。
 *
 * 対象外（実測で偽陽性だと確かめたもの）:
 *
 *     `${...}` を含む     データを読んでいる
 *     `#` で始まる        色コード（`endpoints/tags` の色選択）
 *     `*` を含む          cron 式（`reports` の実行間隔）
 *     見出しと値が同じ    `<select>` の選択肢（`24h = '24h'`、`RFC 5424 = 'RFC5424'`）
 *
 * **台帳は両方向のラチェット。** 増えたら「新しく置いた」、減ったら
 * 「台帳からその行を消せ」。数ではなく行で突き合わせるので、
 * 1 枚直して 1 枚足す変更も捕まります。
 */

const APP_DIR = join(__dirname, '..', '..', 'app')
const LEDGER = join(__dirname, 'fabricated-kpi-tiles.txt')

/**
 * 固定値だが、**運用の数字として読まれない**もの。
 *
 * **理由を書けないものは、ここに入れないでください。** 免除の対象が
 * 消えたり動いたりしたら、黙って「何も免除していない」にはせず赤にします。
 */
const EXEMPT: Record<string, string> = {
  'frontend/app/landing/page.tsx':
    '製品紹介ページの作例。偽のブラウザ枠に kizashi.example.com/dashboard を' +
    '出した中の表示で、ソースにも Mock dashboard content と書かれている。' +
    '**この画面は運用担当が自組織の状態を読む場所ではない** —— ログイン前の' +
    '紹介ページなので、ここだけは作例で正しい',
}

function walk(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry)
    if (statSync(p).isDirectory()) out.push(...walk(p))
    else if (p.endsWith('.tsx')) out.push(p)
  }
  return out
}

const stripComments = (src: string): string =>
  src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1')

const TILE =
  /\{[^{}]*?\b(?:label|title)\s*:\s*['`]([^'`]*)['`][^{}]*?\bvalue\s*:\s*['`]([^'`]*)['`][^{}]*?\}/g

const norm = (s: string) => s.replace(/[\s()]/g, '').toLowerCase()

/** 走査が届いていることの床。**0 件を検査して緑を返すのがいちばん高くつく。** */
const MIN_FILES = 20
// 60 → 55（2026-12-27）: 書き込む側の無い同期履歴を数えていた TIP 統合のタイルを外して 59 になった。
const MIN_TILE_SITES = 3

function scan(): { files: number; sites: number; found: string[] } {
  const found: string[] = []
  let files = 0
  let sites = 0
  for (const file of walk(APP_DIR)) {
    files++
    const src = stripComments(readFileSync(file, 'utf-8'))
    const rel = 'frontend/app/' + relative(APP_DIR, file).split(sep).join('/')
    for (const m of src.matchAll(TILE)) {
      sites++
      const [, label, value] = m
      if (!/[0-9]/.test(value)) continue
      if (value.includes('${')) continue
      if (value.startsWith('#')) continue
      if (/[*]/.test(value)) continue
      if (norm(label).includes(norm(value))) continue
      if (rel in EXEMPT) continue
      found.push(`${rel}\t${label}\t${value}`)
    }
  }
  return { files, sites, found: found.sort() }
}

function ledger(): string[] {
  return readFileSync(LEDGER, 'utf-8')
    .split(/\r?\n/)
    .filter(l => l.trim() !== '' && !l.startsWith('#'))
    .sort()
}

describe('KPI タイルの固定値', () => {
  it('免除に書かれたファイルが実在する', () => {
    // **免除の対象が動いたり消えたりしたら、免除も書き直してください。**
    for (const rel of Object.keys(EXEMPT)) {
      const p = join(APP_DIR, '..', '..', rel)
      expect(
        existsSync(p),
        `免除に書かれた ${rel} がありません。動いたか消えたなら、免除も書き直してください`,
      ).toBe(true)
    }
  })

  it('走査が app 配下に届いている', () => {
    const { files, sites } = scan()
    // **探し方が壊れると、違反 0 件と同じ顔になります。**
    expect(files, `${files} file しか見えません`).toBeGreaterThanOrEqual(MIN_FILES)
    expect(sites, `タイルの形が ${sites} か所しか見えません`).toBeGreaterThanOrEqual(MIN_TILE_SITES)
  })

  it('台帳に載っていない固定値が無い（増えていない）', () => {
    const known = new Set(ledger())
    const added = scan().found.filter(f => !known.has(f))
    expect(
      added,
      '測った顔で固定値を置いています。サーバから取るか、測れないなら「—」を' +
        '出してください:\n  ' + added.join('\n  '),
    ).toEqual([])
  })

  it('台帳に、もう無い行が残っていない（減ったら消す）', () => {
    const found = new Set(scan().found)
    const stale = ledger().filter(l => !found.has(l))
    expect(
      stale,
      'もう固定値ではありません。**台帳からこの行を消してください**:\n  ' + stale.join('\n  '),
    ).toEqual([])
  })
})
