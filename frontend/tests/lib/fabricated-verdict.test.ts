import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'fs'
import { join } from 'path'
import { blankNoise, regexCanStartHere } from './blank-noise'
import { toPosix } from './route-scan'

// A `catch` that invents the answer.
//
// The previous gate stopped the dashboard from inventing ambient numbers. This
// is the sharper version of the same defect: the operator asks a question, the
// request fails, and the UI answers anyway.
//
//   admin/sigma-rules       matched: Math.random() > 0.4, and
//                           matched_fields: ['CommandLine', 'Image'] as evidence
//   admin/yara-rules        matched, with '$s1 at 0x10' as the offset it hit
//   admin/detection-studio  70% "マッチ!", with an encoded-PowerShell command
//                           line presented as the matching field
//   admin/threat-intelligence  60% "脅威インジケーター検出", confidence 60-99,
//                           severity picked from four, source 'MISP Community'
//   admin/siem-integration  a failed connection test toasting 接続成功 with a
//                           latency in ms
//   admin/log-forwarding    the same, for the SIEM forwarding destination
//   admin/observability     the same, returning { success: true }
//   admin/log-sources       a 404 on "create source" answered with a browser-
//                           generated ingest token, and "regenerate" the same
//   admin/saved-searches    "3,412件マッチ・210ms" for a search that never ran
//
// Five of those pages already render BackendPendingBanner, which says この画面の
// バックエンドは準備中です at the top. The page admitted the backend was missing
// in the header and reported a confident result in the body.
//
// The consequence is not a wrong number on a chart. A detection engineer ships
// a rule because the test said MATCHED. An analyst opens an incident because
// the lookup said the hash is known-malicious. An operator finishes configuring
// log forwarding because the test said 接続成功, and the logs go nowhere.

const ROOTS = ['app', 'components']

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) sourceFiles(p, out)
    else if (name.endsWith('.tsx') || name.endsWith('.ts')) out.push(p)
  }
  return out
}

// blankNoise と regexCanStartHere は tests/lib/blank-noise.ts に移しました。
// 7本のゲートがここから import していたので、どれを走らせてもこのファイルの
// テストが丸ごと一緒に走っていました（65秒かかるものを含めて）。
// 道具としての import が、テストの実行を連れてきていました。


// catch (e) { … }, onError: (e) => { … }, onError: e => { … }
const HANDLER =
  /\bcatch\s*(?:\([^)]*\))?\s*\{|\bonError\s*:\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{/g

// 失敗ハンドラの中で「うまくいった」と主張しているリテラル。
//
// `status: 2xx` を入れているのは /admin/webhook-schemas が `status: 200` と
// `{"status":"delivered"}` の両方で嘘をついていたためです。**片方だけ見ると
// 片方だけ直ります。**
const FABRICATION =
  /Math\.random\(\)|\b(?:valid|success|ok|verified|passed|delivered|healthy)\s*:\s*true\b|\bstatus\s*:\s*2\d\d\b|['"]delivered['"]/g

// mock の印。**コメントも見ます** —— 見つかった 7 件すべてが `// Mock…` を
// 自分で書いていました。作った本人は作り物だと知っていて、画面だけが
// 知りません。
// **コメントは「先頭が Mock」だけを見ます。** 本文のどこかに mock を含む
// コメント（「以前ここは mock を返していた」という説明など）まで拾うと、
// **直した記録を書いた側が落ちます** —— 実際それで自分の修正が引っかかりました。
// 見つかった 7 件はどれも `// Mock: …` / `// Mock response on error` の形でした。
const MOCK_MARKER = /\/\/\s*mock\b|\bmock[A-Z]\w*/gi

/**
 * 失敗ハンドラの中で「答えを作っている」箇所の行番号 (1-based)。
 *
 * ★ **もとは `Math.random()` だけを見ていました。7 件取りこぼしました。**
 *
 * 乱数は作り物の一形態でしかありません。**決め打ちで作った答えの方が
 * 気づきにくい** —— 毎回同じ値が返るので、それらしく見えます。
 * 2026-09-07 に見つかった 7 画面はどれも `Math.random()` を使っておらず、
 * この検査は全部を緑で通していました:
 *
 *   /admin/backups             valid: true と、ファイル名を XOR した偽 sha256
 *   /admin/webhook-schemas     status: 200 と {"status":"delivered"}
 *   /admin/compliance-evidence 監査証跡を組み立てて一覧に追加
 *   /admin/detection-studio    保存できなかったルールを保存済みとして追加
 *   /admin/scheduled-reports   {"report":"mock"} をダウンロードさせる
 *   /admin/watchlist           手元のキャッシュで「該当なし」と回答
 *   /admin/log-analysis        ブラウザの正規表現でサーバの答えを代替
 *
 * **ゲートがあることと、そのゲートが見ていることは別です。**
 *
 * 見る対象を 3 つに広げました —— 乱数 / 成功を主張するリテラル / mock の印。
 * 3 番目は生のソースを見ます（`blankNoise` はコメントを落とすため）。
 *
 * `.catch(() => ({ … }))` の形（`m(MOCK_…)` を使うガード付きの退避）は
 * `HANDLER` が波括弧を要求するので当たりません。**巻き添えにしないのは
 * 意図的です。**
 *
 * Separated out and driven directly below: with the tree clean the loop never
 * pushes, and a scan that finds nothing reads exactly like one that looks
 * nowhere.
 */
export function randomInHandlers(src: string): number[] {
  const clean = blankNoise(src)
  const found: number[] = []
  HANDLER.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = HANDLER.exec(clean)) !== null) {
    const start = m.index + m[0].length - 1 // the opening brace
    let depth = 0
    let i = start
    for (; i < clean.length; i++) {
      if (clean[i] === '{') depth++
      else if (clean[i] === '}' && --depth === 0) break
    }
    const body = clean.slice(start, i)
    // 生のソースの同じ範囲。コメント (`// Mock…`) は blankNoise が落とすので、
    // 印を見るにはこちらが要ります。
    const rawBody = src.slice(start, i)
    for (const hit of body.matchAll(FABRICATION)) {
      found.push(clean.slice(0, start + (hit.index ?? 0)).split('\n').length)
    }
    for (const hit of rawBody.matchAll(MOCK_MARKER)) {
      found.push(src.slice(0, start + (hit.index ?? 0)).split('\n').length)
    }
  }
  return found
}

/**
 * 失敗ハンドラの中で「手元の一覧を書き換えている」箇所の行番号 (1-based)。
 *
 * ★**この検査は `FABRICATION` では当たりません。** あちらは
 * `success: true` のような**値を作る**型を探しますが、こちらは
 * **既にある行を書き換えます** —— 語彙もリテラルも現れません。
 *
 * 実測 (2026-09-16): 4 画面。**もっとも重かったのは特権アクセスの承認**で、
 * サーバが断っても:
 *
 *	setLocalRequests(prev => prev.map(r => r.id === id
 *	  ? { ...r, status: 'approved',
 *	      approved_at: new Date().toISOString(),
 *	      approved_by: '管理者' }        // ← 承認者名まで作る
 *	  : r))
 *
 * **誰がいつ何を承認したかは、監査で最初に見られる記録です。**
 * 端末の登録承認では `agent-${id}-new` という**存在しない端末 ID**も
 * 作っていました。
 *
 * `setX(...)` を無条件に拾うと誤検出します —— `setLrOutput(prev => [...])`
 * はライブレスポンスの**エラー行を追記している**正しい実装で、
 * `setSaveStatus('error')` も失敗の表示です。**状態を進める語**
 * （approved / completed / ended …）と一緒に現れるものだけを数えます。
 *
 * ★**探す語は文字列リテラルの中にあるので、`clean` では見つかりません。**
 * `blankNoise` はコメントだけでなく**文字列も空白にする**ので、
 * `status: 'approved'` は `status:           ` になります。初版はこれで
 * **木の走査が 0 件**になり、「#1171 で直したから 0」と見分けが
 * つきませんでした（`検知器そのものの当たり外れ` が捕まえました）。
 *
 * `blankNoise` はオフセットを保つので、**ハンドラの範囲は `clean` で決め、
 * 中身は生のソースの同じ範囲で見ます。** 範囲決めに生を使うと、
 * コメント中の `}` で閉じ位置を誤ります。
 *
 * ★**ただしコメントは落とします。** 生に戻した初版が
 * `app/admin/onboarding/page.tsx` を拾いました。中身は
 *
 *	} catch {
 *	  // 送れていないのに 'success' にしていた。届いた確認にならない。
 *	  setTestStatus('error')
 *	}
 *
 * で、**直したときに残した説明**に当たっていました。この repo の
 * 直した箇所には何が在ったかを書いたコメントが必ず残ります。
 */

/**
 * `from`..`to` の生のソースから、コメントだけを空白にして返す。
 * 文字列は残します（探す語が文字列の中にあるため）。
 *
 * コメントかどうかは `blankNoise` の判定に合わせます（`clean` が
 * そこを落としているか）。`'https://…'` の `//` を誤らないためです。
 */
function dropComments(src: string, clean: string, from: number, to: number): string {
  let out = ''
  let i = from
  while (i < to) {
    if (clean[i] === ' ' && src[i] === '/' && (src[i + 1] === '/' || src[i + 1] === '*')) {
      let j: number
      if (src[i + 1] === '/') {
        j = src.indexOf('\n', i)
        if (j < 0 || j > to) j = to
      } else {
        j = src.indexOf('*/', i + 2)
        j = j < 0 || j + 2 > to ? to : j + 2
      }
      out += src.slice(i, j).replace(/[^\n]/g, ' ')
      i = j
      continue
    }
    out += src[i]
    i++
  }
  return out
}
export function stateRewritesInHandlers(src: string): number[] {
  const clean = blankNoise(src)
  const found: number[] = []

  // 失敗ハンドラの中で、状態を「進んだ側」に書き換えているもの。
  const ADVANCING =
    /['"](?:approved|denied|completed|ended|success|active|enrolled|added|deleted|resolved)['"]/

  HANDLER.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = HANDLER.exec(clean)) !== null) {
    const start = m.index + m[0].length - 1
    let depth = 0
    let i = start
    for (; i < clean.length; i++) {
      if (clean[i] === '{') depth++
      else if (clean[i] === '}' && --depth === 0) break
    }
    // 範囲は clean、中身は生（ただしコメントは落とす）。
    const body = dropComments(src, clean, start, i)
    if (!/\bset[A-Z]\w*\s*\(/.test(body)) continue
    if (!ADVANCING.test(body)) continue
    found.push(clean.slice(0, start).split('\n').length)
  }
  return found
}

/**
 * 読み取りの失敗を「空」に変えている箇所の行番号 (1-based)。
 *
 * ★**これも `FABRICATION` では当たりません。** 何も作らないからです。
 * しかし **「0 件」と「読めていない」が同じ顔になります。**
 *
 * 実測 (2026-09-16): `/admin/auto-remediation` の 4 本。`retry: false` も
 * 付いていたので、一度失敗したらそのまま空でした:
 *
 *	除外設定なし    → ★**除外したはずの端末に自動修復がかかる**
 *	承認待ち 0 件   → ★**承認待ちの処理が放置される**
 *
 * `.catch(() => {})` の握り潰し（clipboard など副作用の無いもの）は
 * 別の話なので、**値を返す形だけ**を見ます。
 *
 * ★**`res.json().catch(() => ({}))` は除きます。** 初版で 21 箇所を拾い、
 * **うち 8 箇所がこれでした。** いずれも
 *
 *	if (!res.ok) {
 *	  const data = await res.json().catch(() => ({}))
 *	  throw new Error(data.error || '登録に失敗しました')
 *	}
 *
 * という形で、**エラー本文が JSON でなかったときの保険**です。直後に
 * 必ず `throw` があり、失敗は握り潰されていません。`.json()` に
 * 続く `.catch` だけを外します —— 応答そのものの取得を握り潰す
 * `apiFetch(...).catch(() => [])` は残ります。
 */
export function emptyOnReadFailure(src: string): number[] {
  const clean = blankNoise(src)
  const found: number[] = []
  const EMPTY_FALLBACK =
    /(\.json\s*\(\s*\))?\.catch\s*\(\s*\(\s*\)\s*=>\s*(?:\[\s*\]|null|\(\s*\{\s*\}\s*\))\s*\)/g
  for (const hit of clean.matchAll(EMPTY_FALLBACK)) {
    if (hit[1]) continue // エラー本文の解析。直後に throw があるので握り潰しではない
    found.push(clean.slice(0, hit.index ?? 0).split('\n').length)
  }
  return found
}

/**
 * Handlers still allowed to invent an answer.
 *
 * Empty, and it stays empty. An entry here is a screen that answers a question
 * it could not answer — not a style preference.
 */
const KNOWN_FABRICATING_HANDLERS: Record<string, string> = {}

/**
 * Both halves of the rule, as one function over measurements.
 *
 * `counts` is file → how many fabricating handlers it has. Returns a complaint
 * for every unlisted file that has one, and for every listed file that no
 * longer does.
 *
 * Extracted because with the tree clean and the allowlist empty neither branch
 * is ever reached, and a rule that never fires reads exactly like one that was
 * deleted — deleting the staleness check outright changed nothing until this
 * existed.
 */
export function handlerProblems(
  counts: Record<string, number>,
  allow: Record<string, string>
): string[] {
  const problems: string[] = []
  for (const [file, n] of Object.entries(counts)) {
    if (n > 0 && !(file in allow)) {
      problems.push(`${file}: 失敗したときに答えを作っています（乱数 / 成功を主張するリテラル / mock の印）`)
    }
  }
  for (const [file, why] of Object.entries(allow)) {
    if (!counts[file]) {
      problems.push(`${file} はもう作り物を返していません (${why})。許可リストから消してください`)
    }
  }
  return problems.sort()
}

describe('blankNoise の下ごしらえ', () => {
  // 正規表現リテラルを文字列として読むと、そこから引用符の対応がずれます。
  // app/ioc/page.tsx の1行がそれで、9ファイル・1,668行が blankNoise を使う
  // すべての判定から見えなくなっていました。空白になった範囲は「そこに
  // 何も無い」と同じ形なので、どの判定も違反0件として通ります。
  it('正規表現の中の引用符で対応がずれない', () => {
    const src = [
      "const m = s.match(/\\[[\\w-]+:[\\w.]+\\s*=\\s*'([^']+)'\\]/)",
      'const found = <PageSaveFailed />',
    ].join('\n')
    expect(blankNoise(src)).toContain('PageSaveFailed')
  })

  // 逆方向。TSX の閉じタグ `</div>` の `/` を正規表現の開始と読むと、
  // 同じ行にもう1つ `/` があればその間が空白になります。JSX だらけの
  // ファイルでは走査そのものが崩れます。
  it('JSX の閉じタグを正規表現として読まない', () => {
    const src = '<div><span>x</span></div>\nconst y = useMutation({})'
    const clean = blankNoise(src)
    expect(clean).toContain('span')
    expect(clean).toContain('useMutation')
  })

  // 自己閉じタグ。閉じタグ (`</div>`) とは壊れ方が違います —— こちらは
  // 直前が `}` なので、`regexCanStartHere` だけでは止まりません。属性が
  // `{…}` で終わる JSX は木じゅうにあるので、これで 466 file 中 433 file
  // が壊れていました。同じ行に色の `/` を持つ文字列があると、そこまで
  // 飲み込んで引用符の対応が反転し、ファイルの残り全部が空白になります。
  it('JSX の自己閉じタグを正規表現として読まない', () => {
    const src = [
      "  ip: { icon: <Globe size={10} />, color: 'bg-blue-500/20 text-blue-300' },",
      'const y = useMutation({})',
    ].join('\n')
    const clean = blankNoise(src)
    expect(clean).toContain('Globe')
    expect(clean).toContain('useMutation')
  })

  it.each([
    { name: '行頭', before: '', want: true },
    { name: '代入の後', before: 'const r = ', want: true },
    { name: '開き括弧の後', before: 'foo(', want: true },
    { name: 'return の後', before: 'return ', want: true },
    { name: '値の後（除算）', before: 'const x = a ', want: false },
    { name: '閉じ括弧の後（除算）', before: 'f(a) ', want: false },
    { name: 'JSX の閉じタグ', before: '<div>x<', want: false },
    { name: '識別子の後', before: 'width', want: false },
  ])('regexCanStartHere: $name', ({ before, want }) => {
    expect(regexCanStartHere(before)).toBe(want)
  })

  // 1行で閉じない `/` は正規表現ではありません。ここを外すと、
  // 閉じタグ1つでファイルの残り全部が空白になります。
  it('閉じない正規表現がファイルの残りを飲み込まない', () => {
    const src = 'const a = (/unterminated\nconst b = useMutation({})'
    expect(blankNoise(src)).toContain('useMutation')
  })
})

// ──────────────────────────────────────────────────────────────────────
// 検知器そのものを、実物の固定文字列で確かめる
//
// ★**`stateRewritesInHandlers` は木を走査すると 0 件です。**
// #1171 でこの型を 4 画面から消したあとだからです。しかし
// **「直したから 0」と「そもそも当たらないから 0」は同じ顔をしています。**
// 木が 0 件であることは、この検知器が動いている証拠になりません。
//
// なので **#1171 で実際に消したコードをここに固定**して、検知できることを
// 確かめます。当たらなくなったら、木が何件でもこのテストが落ちます。
// ──────────────────────────────────────────────────────────────────────
describe('検知器そのものの当たり外れ', () => {
  // #1171 で app/admin/pam/page.tsx から消した実物。サーバが断っても
  // 承認済みに書き換え、**承認者名と時刻まで作って**いました。
  const REMOVED_IN_1171 = [
    "onError: () => {",
    "  setLocalRequests(prev => prev.map(r => r.id === id",
    "    ? { ...r, status: 'approved',",
    "        approved_at: new Date().toISOString(),",
    "        approved_by: '管理者' }",
    "    : r))",
    "},",
  ].join('\n')

  it('失敗ハンドラの状態書き換えを当てる', () => {
    expect(stateRewritesInHandlers(REMOVED_IN_1171)).toHaveLength(1)
  })

  // 誤検出の方向。`setLrOutput(prev => [...])` はライブレスポンスの
  // **エラー行を追記している正しい実装**で、`setSaveStatus('error')` は
  // 失敗の表示です。どちらも `setX(` を含みますが、状態を進めていません。
  it.each([
    { name: 'エラー行の追記', body: "setLrOutput(prev => [...prev, '失敗しました'])" },
    { name: '失敗の表示', body: "setSaveStatus('error')" },
  ])('正しい失敗表示を拾わない: $name', ({ body }) => {
    expect(stateRewritesInHandlers(`onError: () => {\n  ${body}\n}`)).toEqual([])
  })

  // ★生のソースに戻した版が実際に拾った形。`app/admin/onboarding/page.tsx`
  // の catch です。**直したときに残した説明**に当たっていました。
  // この repo では直した箇所に何が在ったかを必ず書き残すので、
  // コメントを読む検知器は**直した画面ほどよく当たります**。
  it('直したときに残したコメントを拾わない', () => {
    const src = [
      'onError: () => {',
      "  // 送れていないのに 'success' にしていた。届いた確認にならない。",
      "  setTestStatus('error')",
      '}',
    ].join('\n')
    expect(stateRewritesInHandlers(src)).toEqual([])
  })

  // 逆方向。コメントを落とすときに文字列まで落とすと、今度は
  // 本物が見えなくなります。`//` を含む文字列があっても当たること。
  it('URL の // でコメント落としが暴走しない', () => {
    const src = [
      'onError: () => {',
      "  const doc = 'https://example.com/runbook'",
      "  setRequests(prev => prev.map(r => ({ ...r, status: 'approved' })))",
      '}',
    ].join('\n')
    expect(stateRewritesInHandlers(src)).toHaveLength(1)
  })

  it('読み取りの握り潰しを当てる', () => {
    const src = "queryFn: () => apiFetch('/api/v1/x').then(r => r.rules).catch(() => []),"
    expect(emptyOnReadFailure(src)).toEqual([1])
  })

  // ★初版で 21 箇所中 8 箇所がこれでした。直後に `throw` があります。
  it('エラー本文の解析失敗を拾わない', () => {
    const src = [
      'if (!res.ok) {',
      '  const data = await res.json().catch(() => ({}))',
      "  throw new Error(data.error || '登録に失敗しました')",
      '}',
    ].join('\n')
    expect(emptyOnReadFailure(src)).toEqual([])
  })
})

describe('失敗したときに答えを作る', () => {
  const files = ROOTS.flatMap(r => sourceFiles(join(process.cwd(), r)))
  // パスは `/` 区切りに揃えてから相対化します。**Windows の `join` /
  // `readdirSync` は `\` を返す**ので、素の `replace(cwd + '/', '')` は
  // 空振りし、絶対パスが残ります。許可リストは相対パスを鍵にしている
  // ので 1 件も当たらなくなり、**直っている木で全件が違反として並びます**
  // —— 叫んでいるのは走査の壊れ方で、木の中身ではありません
  // （route-scan.ts の toPosix に同じ注記があります）。
  const rel = (p: string) =>
    toPosix(p).replace(toPosix(process.cwd()) + '/', '')

  it('走査がファイルを見つけている', () => {
    expect(files.length).toBeGreaterThan(20)
  })

  // ── 偽の待ち時間 ──────────────────────────────────────────────────
  //
  // `await new Promise(r => setTimeout(r, N))` は、**処理をしている印象だけ**
  // を作ります。見つかった 9 画面はどれも、待ったあとで固定の答えを出して
  // いました —— データレイクの検索が入力の SQL を見ずに 5 行と
  // `row_count: 1247` を返す、Wazuh の同期が「エージェント 24件」と出す、
  // AI ルール生成が API を呼ばずに `'suspicious_pattern'` を返す、など。
  //
  // ★**待ち時間そのものが加害的**です。即座に固定値が出れば嘘だと分かりますが、
  // 1〜2 秒待つと本物に見えます。`Math.random()` を混ぜた待ち
  // （orchestration / playbook-builder）は、1 件ずつ処理している見た目まで
  // 作っていました。
  //
  // 正当な用途は**ポーリングの間隔**だけです。許可リストはそれに限ります。
  // ここに足すときは、**同じ関数の中に実際の HTTP 呼び出しがある**ことを
  // 確かめてください。無いなら、それは待っているのではなく演じています。
  const KNOWN_POLLING_WAITS: Record<string, number> = {
    // live-response のコマンド実行結果を 2 秒間隔で取りに行く。
    // どちらも同じループの中で apiFetchList を呼んでいる。
  }

  const FAKE_WAIT = /await\s+new\s+Promise\s*\(\s*\w+\s*=>\s*setTimeout\b/g

  function fakeWaits(src: string): number {
    return (blankNoise(src).match(FAKE_WAIT) ?? []).length
  }

  it('偽の待ち時間が無い（ポーリング間隔だけが許される）', () => {
    const counts: Record<string, number> = {}
    for (const f of files) {
      const n = fakeWaits(readFileSync(f, 'utf8'))
      if (n > 0) counts[rel(f)] = n
    }
    for (const file of Object.keys(KNOWN_POLLING_WAITS)) {
      counts[file] ??= fakeWaits(readFileSync(join(process.cwd(), file), 'utf8'))
    }

    const problems: string[] = []
    for (const [file, n] of Object.entries(counts)) {
      const allowed = KNOWN_POLLING_WAITS[file] ?? 0
      if (n > allowed) {
        problems.push(
          `${file}: setTimeout で待っている箇所が ${n} 件（許可は ${allowed} 件）。` +
          '同じ関数の中で HTTP を呼んでいないなら、それは処理をしている演出です。'
        )
      } else if (n < allowed) {
        // 許可が実態より多いまま残ると、**あとから足された偽の待ちを隠します。**
        problems.push(
          `${file}: 許可 ${allowed} 件に対して実際は ${n} 件。許可リストが古いので減らしてください。`
        )
      }
    }

    expect(
      problems,
      '待っているだけで何もしていない箇所があります:\n  ' + problems.join('\n  ')
    ).toEqual([])
  })

  // ── 失敗ハンドラが手元の一覧を書き換える ────────────────────────
  //
  // ★**上の検査では当たりません。** あちらは `success: true` のような
  // **値を作る**型を探しますが、こちらは**既にある行を書き換えます** ——
  // 語彙もリテラルも現れないので、13 画面を一掃したゲートが
  // 2026-09-16 に見つかった 4 画面を 1 件も検出しませんでした。
  //
  // **ゲートがあることと、そのゲートが見ていることは別です。**
  const KNOWN_STATE_REWRITES: Record<string, string> = {}

  it('失敗ハンドラが手元の一覧を「成功した後」に書き換えない', () => {
    const problems: string[] = []
    for (const f of files) {
      const lines = stateRewritesInHandlers(readFileSync(f, 'utf8'))
      if (lines.length === 0) continue
      const file = rel(f)
      if (file in KNOWN_STATE_REWRITES) continue
      problems.push(
        `${file}:${lines.join(',')}: 失敗したのに一覧を「承認済み」「完了」に` +
        '書き換えています。**押した人には成功したようにしか見えません。**'
      )
    }
    expect(
      problems,
      '失敗が成功として表示されます:\n  ' + problems.join('\n  ')
    ).toEqual([])
  })

  // ── 読み取りの失敗を「空」に変える ──────────────────────────────
  //
  // ★**これも上では当たりません。** 何も作らないからです。しかし
  // **「0 件」と「読めていない」が同じ顔になります。**
  //
  // 2026-09-16 の実測では `/admin/auto-remediation` の 4 本。
  // 「除外設定なし」は**除外したはずの端末に自動修復がかかる**ことを、
  // 「承認待ち 0 件」は**承認待ちの処理が放置される**ことを意味します。
  //
  // 許可するなら、**空が正しい答えである根拠**を書くこと。
  // 2026-09-16 の実測で残っている 11 画面・13 箇所。**直すのはこの PR の
  // 範囲外**なので、いまある分だけ台帳に載せて、**これ以上増やさない**
  // ようにします。#1177 で `/admin/auto-remediation` を直したのと同じ手当てを
  // 画面ごとに入れていく先の一覧です。
  //
  // ★台帳は直したら短くなります。直した画面を消し忘れると、下の
  // 「もう空を返していません」でこのテストが落ちます。
  const KNOWN_EMPTY_FALLBACKS: Record<string, string> = {
    // **空です。6 画面 7 箇所すべて直しました。**
    //
    // どれも `.then(r => r.x).catch(() => [])` で読めなかったことを
    // 「0 件」に変えていました。6 画面すべてに PageDataUnavailable の帯が
    // あるので、catch を外すだけで失敗が画面に出ます（帯は「購読中かつ
    // error」のクエリを自動で拾うため、画面ごとの配線は要りません）。
    //
    // elastic と soar は #1476 で、残り 6 画面はこの変更で消えました。
    // **空のまま残します** —— ここに 1 行足せばこの検査は黙るので、
    // 足すときは「空が正しい答えである根拠」を書くこと。
  }

  it('読み取りの失敗を空配列・null に変えない', () => {
    const problems: string[] = []
    const hit: Record<string, number[]> = {}
    for (const f of files) {
      const lines = emptyOnReadFailure(readFileSync(f, 'utf8'))
      if (lines.length === 0) continue
      const file = rel(f)
      hit[file] = lines
      if (file in KNOWN_EMPTY_FALLBACKS) continue
      problems.push(
        `${file}:${lines.join(',')}: 読めなかったときに空を返しています。` +
        '**「無い」と「読めていない」が同じ顔になります。**'
      )
    }
    for (const [file, why] of Object.entries(KNOWN_EMPTY_FALLBACKS)) {
      if (!hit[file]) {
        problems.push(`${file} はもう空を返していません (${why})。台帳から消してください`)
      }
    }
    expect(
      problems.sort(),
      '読めなかったことが「無かった」として表示されます:\n  ' + problems.join('\n  ')
    ).toEqual([])
  })

  it('catch / onError の中に Math.random() が無い', () => {
    const counts: Record<string, number> = {}
    for (const f of files) {
      const lines = randomInHandlers(readFileSync(f, 'utf8'))
      if (lines.length > 0) counts[rel(f)] = lines.length
    }
    for (const file of Object.keys(KNOWN_FABRICATING_HANDLERS)) {
      counts[file] ??= randomInHandlers(readFileSync(join(process.cwd(), file), 'utf8')).length
    }

    const problems = handlerProblems(counts, KNOWN_FABRICATING_HANDLERS)
    expect(
      problems,
      '利用者は、これを自分が投げた質問の答えとして読みます:\n  ' + problems.join('\n  ')
    ).toEqual([])
  })

  // 通常状態では違反も陳腐化した許可も無いので、上のテストはどちらの分岐にも
  // 入りません。判定そのものを直接動かします。
  it.each<{ name: string; counts: Record<string, number>; allow: Record<string, string>; want: number }>([
    { name: '違反なし', counts: {}, allow: {}, want: 0 },
    { name: '未許可の違反', counts: { 'a.tsx': 1 }, allow: {}, want: 1 },
    { name: '許可済みの違反', counts: { 'a.tsx': 1 }, allow: { 'a.tsx': '理由' }, want: 0 },
    { name: '許可が古い（もう直っている）', counts: { 'a.tsx': 0 }, allow: { 'a.tsx': '理由' }, want: 1 },
    { name: '許可が古い（計測にも出ない）', counts: {}, allow: { 'a.tsx': '理由' }, want: 1 },
    { name: '2件', counts: { 'a.tsx': 1, 'b.tsx': 2 }, allow: {}, want: 2 },
  ])('判定: $name', ({ counts, allow, want }) => {
    expect(handlerProblems(counts, allow)).toHaveLength(want)
  })

  // 検出そのもの。正常なコードでは1件も見つからないので、
  // 「見つからない」と「探していない」が区別できません。
  it.each([
    {
      name: 'catch ブロック',
      src: 'try { f() } catch { const x = Math.random() }',
      want: 1,
    },
    {
      name: 'catch (e) ブロック',
      src: 'try { f() } catch (e) {\n  return Math.random()\n}',
      want: 1,
    },
    {
      name: 'onError の矢印関数',
      src: 'useMutation({ onError: (e) => { setR(Math.random()) } })',
      want: 1,
    },
    {
      name: 'onError の引数1つ省略形',
      src: 'useMutation({ onError: e => { setR(Math.random()) } })',
      want: 1,
    },
    {
      name: 'try の中は対象外',
      src: 'try { const x = Math.random() } catch { g() }',
      want: 0,
    },
    {
      name: 'catch の外は対象外',
      src: 'try { f() } catch { g() }\nconst x = Math.random()',
      want: 0,
    },
    {
      name: '入れ子のブロックも catch の内側',
      src: 'try { f() } catch {\n  if (a) { const x = Math.random() }\n}',
      want: 1,
    },
    {
      name: 'コメントの中の言及は数えない',
      src: 'try { f() } catch {\n  // ここは Math.random() でした\n  throw e\n}',
      want: 0,
    },
    {
      name: '文字列の中の言及も数えない',
      src: 'try { f() } catch {\n  throw new Error("Math.random() は使いません")\n}',
      want: 0,
    },
    {
      name: 'テンプレートリテラルの ${} の中は数える',
      src: 'try{f()}catch{ toast(`接続成功 — ${Math.floor(Math.random()*150)}ms`) }',
      want: 1,
    },
    {
      name: 'テンプレートリテラルの地の文は数えない',
      src: 'try{f()}catch{ toast(`以前は Math.random() でした`) }',
      want: 0,
    },
    {
      name: '入れ子のテンプレートリテラル',
      src: 'try{f()}catch{ toast(`a${`b${Math.random()}`}c`) }',
      want: 1,
    },
    {
      name: '2件',
      src: 'try{f()}catch{ a(Math.random()); b(Math.random()) }',
      want: 2,
    },
  ])('検出: $name', ({ src, want }) => {
    expect(randomInHandlers(src)).toHaveLength(want)
  })

  // blankNoise が消しすぎると、上の「数えない」ケースが全部通ってしまい、
  // 同時に本物も見えなくなります。位置を保つことがこの関数の仕事です。
  it('コメントと文字列を消しても位置がずれない', () => {
    const src = 'const a = 1 // Math.random()\nconst b = Math.random()'
    const blanked = blankNoise(src)
    expect(blanked).toHaveLength(src.length)
    expect(blanked.split('\n')).toHaveLength(2)
    expect(blanked).not.toContain('// Math.random()')
    expect(blanked.split('\n')[1]).toContain('Math.random()')
  })

  // 長さが1文字でもずれると、以降の位置がすべてずれます。落ちるのではなく、
  // 別の場所を見て「見つからない」と答えるので、静かに効かなくなります。
  it.each([
    "const c = { flag: '🇨🇳' }\nconst d = Math.random()",
    "const s = 'サロゲートペア: 𝕏 と 👨‍👩‍👧‍👦'\nconst d = Math.random()",
    'const t = `絵文字 ${"🎉"} つき`\nconst d = Math.random()',
    'const u = "改行なし"\nconst d = Math.random()',
  ])('長さが変わらない: %s', src => {
    const blanked = blankNoise(src)
    expect(blanked).toHaveLength(src.length)
    expect(blanked.indexOf('Math.random()')).toBe(src.indexOf('Math.random()'))
  })
})
