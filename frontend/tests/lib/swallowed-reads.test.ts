import { describe, it, expect } from 'vitest'
import { readFileSync } from 'fs'
import { join } from 'path'
import { toPosix } from './route-scan'

// 読み取りの失敗を、queryFn の中で答えにすり替えている箇所。
//
//   const { data: vulns } = useQuery({
//     queryFn: () => apiFetch('/api/v1/admin/vulnerabilities/stats')
//       .catch(() => ({ total: 0, critical: 0, high: 0, open: 0 })),
//   })
//
// The page-level band added to all 347 pages cannot see this one. `.catch`
// resolves the promise, so react-query reports status === 'success', the band
// finds no failing query, and the screen renders 重大な脆弱性 0件.
//
// That is the distinction this whole campaign started from, arriving one layer
// lower: 「まだ何も無い」 and 「取れていない」 are different sentences, and the
// second one had no way to be said. 161 reads across 81 files said the first.
//
// The sharpest were not the zeros. /executive — the board-facing dashboard —
// answered a failed /api/v1/security-posture with MOCK.posture: score 72,
// grade B, trend +3, last_updated 12分前. /reports/security-ops went further
// and had buildMockReport in initialData, so the report was fabricated before
// any request was made. /admin/compliance pre-filled NIST CSF with
// 'implemented' for 20 of 23 controls and stamped last_assessed with
// new Date(), so a tenant that had never run an assessment saw a fresh,
// mostly-compliant one.
//
// Two shapes are counted:
//   - `.catch(…)` chained onto the read whose handler ignores the error
//   - a read inside `try { … } catch {}`
//
// A handler that reads its error argument is not counted: it is doing
// something with the failure, and what it does is a separate question.
//
// The fix is not "delete the catch". Three集約クエリ (Promise.all in one
// queryFn) would have gone all-or-nothing, and a board dashboard blanking
// because one of four endpoints is down is not an improvement. Those use
// readInto/PartialDataNotice (lib/partial.ts), which keeps the parts that
// arrived and names the parts that did not.

// 道具は tests/lib/catch-scan.ts にあります。
//
// ★**ここには同じ実装の写しが丸ごと置いてありました。** 1バイトも違わ
// ない 7 関数と、台帳と上限の 2 定数です。catch-scan.ts は
// 「道具だけを describe の無いファイルに出す」ために作られたのに、
// **出したあと、こちらの写しが消されませんでした。**
//
// 害は「いつか食い違う」ではありません。2026-09-21 に入口の穴
// （型引数に `{` を含む呼び出しを落とす）を直したとき、**片方だけ直して
// 緑を見ました。** 写しは、同一であっても置いてあること自体が害です。
//
// silent-writes.test.ts は前から catch-scan.ts を借りています。
// こちらも借りる側に揃えます。
import {
  ROOTS,
  sourceFiles,
  chainedCatch,
  discardsError,
  catchAnswers,
  inEmptyCatchBlock,
  swallowedReads,
  skipTypeArgs,
  DELIBERATE_SWALLOWED_READS,
  NEWLY_VISIBLE_SWALLOWED_READS,
  expectedSwallowedReads,
  readProblems,
  brokenSwallowedReadExcuses,
} from './catch-scan'
import type { AllowedSwallowedRead } from './catch-scan'

// 借りたものを、この file から export し直します。他の検査が
// `swallowed-reads.test.ts` から取っているものがあるためです。
export { chainedCatch, discardsError, catchAnswers, inEmptyCatchBlock, swallowedReads }

describe('読み取りの失敗を答えにすり替える', () => {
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

  // ★**走査がファイルを見つけていることと、そのファイルの読み取りを
  // 見つけていることは別です。** 上の下限は 2026-09-21 まで緑のままで、
  // その間ずっと `apiFetch<{…}>(…)` の 176 箇所は入口で落ちていました。
  // ファイル数は範囲を測れません。**呼び出しの形ごとに固定します。**
  //
  // ★下の方に `型引数付きでも見つける` という検査が**前からありました**。
  // ただし試していたのは `apiFetch<Stats>(…)` で、**型引数に `{` を
  // 含まない形**です。入口が落としていたのは `{` を含む形だけなので、
  // その検査は壊れた入口でも緑でした。**「型引数を試した」と
  // 「型引数の書き方を試した」は別です。**
  describe('入口が読み取りの書き方を取りこぼさない', () => {
    // どれも「読めなかったら空を返す」同じ中身。形だけが違います。
    const swallowing = (call: string) =>
      `const q = useQuery({ queryFn: () => ${call}.catch(() => []) })`

    it.each([
      { name: '型引数なし', call: `apiFetch('/api/v1/x')` },
      { name: '型引数が単純', call: `apiFetch<Foo[]>('/api/v1/x')` },
      // ★これが落ちていた形。全 apiFetch の 11.6% がこれです。
      { name: '型引数がオブジェクト', call: `apiFetch<{ a?: number[] }>('/api/v1/x')` },
      { name: '型引数が入れ子', call: `apiFetch<{ a: Record<string, unknown>[] }>('/api/v1/x')` },
      { name: '型引数が関数型', call: `apiFetch<(x: A) => B>('/api/v1/x')` },
      { name: 'apiFetchList', call: `apiFetchList<{ a: number }>('/api/v1/x')` },
      { name: '素の fetch', call: `fetch('/api/v1/x')` },
    ])('$name の握り潰しを当てる', ({ call }) => {
      expect(swallowedReads(swallowing(call))).toHaveLength(1)
    })

    // 逆方向。`.catch` の中で失敗を扱っていれば拾いません。
    it('失敗を報告している読み取りは拾わない', () => {
      const src = `apiFetch<{ a: number }>('/api/v1/x').catch(e => setError(e))`
      expect(swallowedReads(src)).toEqual([])
    })

    // 型引数を飛ばしすぎると、今度は本物が見えなくなります。
    it('比較の < を型引数と読み違えない', () => {
      const src = [
        'const wide = a < b',
        `const q = apiFetch('/api/v1/y').catch(() => [])`,
      ].join('\n')
      expect(swallowedReads(src)).toEqual([2])
    })

    it.each([
      { name: '型引数でないので動かさない', src: "apiFetch('/x')", at: 8, want: 8 },
      { name: '単純な型引数を飛ばす', src: 'apiFetch<Foo>(', at: 8, want: 13 },
      { name: '入れ子を飛ばす', src: 'apiFetch<Map<A, B>>(', at: 8, want: 19 },
      { name: '関数型の => を閉じ括弧と数えない', src: 'apiFetch<(x: A) => B>(', at: 8, want: 21 },
      { name: '文をまたぐなら型引数ではない', src: 'a < b; c > d', at: 2, want: -1 },
    ])('skipTypeArgs: $name', ({ src, at, want }) => {
      expect(skipTypeArgs(src, at)).toBe(want)
    })
  })

  it('説明の無い箇所が残っていない', () => {
    const counts: Record<string, number> = {}
    for (const f of files) {
      const lines = swallowedReads(readFileSync(f, 'utf8'))
      if (lines.length > 0) counts[rel(f)] = lines.length
    }
    // 2つの台帳は意味が違うので別々に宣言し、判定のときだけ合併します。
    const allow = { ...DELIBERATE_SWALLOWED_READS, ...NEWLY_VISIBLE_SWALLOWED_READS }
    for (const file of Object.keys(allow)) {
      counts[file] ??= swallowedReads(readFileSync(join(process.cwd(), file), 'utf8')).length
    }

    // ★**画面ごとに突き合わせます。** 以前は「許可の無い違反」と
    // 「合計 1 本の上限」の 2 つを別々に見ていました。合計だと、許可済みの
    // 画面が 3 → 30 に増えても他が同じだけ減れば動かず、どちらも
    // 見えませんでした。いまは増えた画面が名指しされます。
    const problems = readProblems(counts, allow)
    expect(problems, problems.join('\n  ')).toEqual([])

    // 合計は**判定ではなく内訳**として出します（導出なので手で持ちません）。
    const total = Object.values(counts).reduce((a, b) => a + b, 0)
    expect(total, '画面ごとの期待値の合計と実測が合っていません')
      .toBe(expectedSwallowedReads(allow))
  })

  // ★**守りが実在することを固定します。**
  //
  // 走査は握り潰しを見つけるだけで、**なぜ許されるのか**は見ません。
  // 「読めなかったこと自体がこの画面の出力です」という理由を成り立たせて
  // いる行が消えても、握り潰しと理由は残るので走査は緑のままです。
  // そこで許可の `guards` が実際にそのファイルに残っていることを見ます。
  it('許可の守りが、まだそのファイルに残っている', () => {
    const allow = { ...DELIBERATE_SWALLOWED_READS, ...NEWLY_VISIBLE_SWALLOWED_READS }
    const sources: Record<string, string> = {}
    for (const file of Object.keys(allow)) {
      sources[file] = readFileSync(join(process.cwd(), file), 'utf8')
    }
    const problems = brokenSwallowedReadExcuses(sources, allow)
    expect(problems, problems.join('\n  ')).toEqual([])
  })

  // 木が健全なあいだ、上の判定はどちらの分岐にも入りません。直接動かします。
  it.each<{
    name: string
    sources: Record<string, string>
    allow: Record<string, AllowedSwallowedRead>
    want: number
  }>([
    {
      name: '守りが残っている',
      sources: { 'a.tsx': 'const x = 1\nstatus: "down"\n' },
      allow: { 'a.tsx': { count: 1, ceilingName: 'A', why: '理由', guards: ['status: "down"'] } },
      want: 0,
    },
    {
      name: '守りが消えた',
      sources: { 'a.tsx': 'const x = 1\n' },
      allow: { 'a.tsx': { count: 1, ceilingName: 'A', why: '理由', guards: ['status: "down"'] } },
      want: 1,
    },
    {
      name: '守りが 2 つで片方だけ消えた',
      sources: { 'a.tsx': 'keep-me\n' },
      allow: {
        'a.tsx': { count: 2, ceilingName: 'A', why: '理由', guards: ['keep-me', 'gone'] },
      },
      want: 1,
    },
    {
      // ★**理由だけの行を許さない。** 守りを書かせるための分岐。
      name: '守りが書かれていない',
      sources: { 'a.tsx': 'anything\n' },
      allow: { 'a.tsx': { count: 1, ceilingName: 'A', why: '理由', guards: [] } },
      want: 1,
    },
    {
      // ファイルを渡していないことと、守りが消えたことを混ぜない。
      name: '中身を渡していないファイルは黙る',
      sources: {},
      allow: { 'a.tsx': { count: 1, ceilingName: 'A', why: '理由', guards: ['x'] } },
      want: 0,
    },
  ])('守りの判定: $name', ({ sources, allow, want }) => {
    expect(brokenSwallowedReadExcuses(sources, allow)).toHaveLength(want)
  })

  // ★**名前が実在することを固定します。**
  //
  // `ceilingName` は飾りではありません。`scripts/recalibrate_ratchets.py` が
  // 「◯◯ を N に下げてください」から名前を取り、`const ◯◯ = <数字>` の
  // 宣言を書き換えます。**綴りを間違えると、あの道具は黙って手作業に
  // 回すだけ**になり、ラチェットが自動で下がらなくなったことに誰も
  // 気づきません。
  it('期待値の名前が実際に宣言されている', () => {
    const src = readFileSync(join(process.cwd(), 'tests/lib/catch-scan.ts'), 'utf8')
    const allow = { ...DELIBERATE_SWALLOWED_READS, ...NEWLY_VISIBLE_SWALLOWED_READS }
    for (const [file, e] of Object.entries(allow)) {
      const decl = new RegExp(`export const ${e.ceilingName}\\s*=\\s*\\d+`)
      expect(decl.test(src), `${file} の ceilingName (${e.ceilingName}) が ` +
        'catch-scan.ts に `export const 名前 = 数字` として宣言されていません。' +
        'recalibrate_ratchets.py がこの名前で宣言を探します').toBe(true)
    }
  })

  // 違反も陳腐化した許可も無い通常状態では、上の判定はどちらの分岐にも
  // 入りません。判定そのものを直接動かします。
  //
  // 型を明記するのは、注釈が無いと各行の literal 型の union になり、
  // `{ 'a.tsx'?: undefined }` が `Record<string, number>` に渡らないためです。
  const allowed = (count: number): AllowedSwallowedRead =>
    ({ count, ceilingName: 'A_TSX_SWALLOWED_READS', why: '理由', guards: ['守り'] })

  it.each<{
    name: string
    counts: Record<string, number>
    allow: Record<string, AllowedSwallowedRead>
    want: number
  }>([
    { name: '違反なし', counts: {}, allow: {}, want: 0 },
    { name: '未許可の違反', counts: { 'a.tsx': 1 }, allow: {}, want: 1 },
    { name: '許可済みで数も合う', counts: { 'a.tsx': 1 }, allow: { 'a.tsx': allowed(1) }, want: 0 },
    { name: '許可が古い（もう直っている）', counts: { 'a.tsx': 0 }, allow: { 'a.tsx': allowed(1) }, want: 1 },
    { name: '許可が古い（計測にも出ない）', counts: {}, allow: { 'a.tsx': allowed(1) }, want: 1 },
    { name: '2件', counts: { 'a.tsx': 1, 'b.tsx': 2 }, allow: {}, want: 2 },
    // ★ここが合計 1 本では見えなかった形。
    { name: '許可済みの画面が増えた', counts: { 'a.tsx': 5 }, allow: { 'a.tsx': allowed(3) }, want: 1 },
    { name: '許可済みの画面が減った', counts: { 'a.tsx': 2 }, allow: { 'a.tsx': allowed(3) }, want: 1 },
    // **合計は同じなのに、両方とも指摘される。** これが目的。
    {
      name: '合計は同じで中身が移った',
      counts: { 'a.tsx': 5, 'b.tsx': 1 },
      allow: { 'a.tsx': allowed(3), 'b.tsx': allowed(3) },
      want: 2,
    },
  ])('判定: $name', ({ counts, allow, want }) => {
    expect(readProblems(counts, allow)).toHaveLength(want)
  })

  // 文面も固定します。**recalibrate_ratchets.py が読む形**なので、
  // 言い回しを変えると自動の引き下げが静かに効かなくなります。
  it('減った側の文面に定数名が入っている', () => {
    const [msg] = readProblems({ 'a.tsx': 2 }, { 'a.tsx': allowed(3) })
    expect(msg).toContain('A_TSX_SWALLOWED_READS を 2 に下げてください')
  })

  it('増えた側は「N から M に増えています」', () => {
    const [msg] = readProblems({ 'a.tsx': 5 }, { 'a.tsx': allowed(3) })
    expect(msg).toMatch(/3 から 5 に増えています/)
  })

  // 実測が 0 の通常状態では、検出そのものが一度も肯定側に入りません。
  // 「見つからない」と「探していない」は同じ 0 件なので、直接動かします。
  it.each([
    { name: '空配列にすり替える', src: "apiFetch('/x').catch(() => [])", want: 1 },
    { name: '0 の入った物にすり替える', src: "apiFetch('/x').catch(() => ({ total: 0 }))", want: 1 },
    { name: '定数にすり替える', src: "apiFetch('/x').catch(() => EMPTY_STATS)", want: 1 },
    { name: '作り物にすり替える', src: "apiFetch('/x').catch(() => MOCK.posture)", want: 1 },
    { name: 'null にする', src: "apiFetch('/x').catch(() => null)", want: 1 },
    { name: '型引数付きでも見つける', src: "apiFetch<Stats>('/x').catch(() => null)", want: 1 },
    { name: 'apiFetchList も同じ', src: "apiFetchList<A>('/x').catch(() => [])", want: 1 },
    { name: '空の catch で囲う', src: "try { await apiFetch('/x') } catch {}", want: 1 },
    { name: 'catch (e) {} も空', src: "try { await apiFetch('/x') } catch (e) {}", want: 1 },
    {
      name: 'catch が作り物を返す',
      src: "try { return await apiFetch('/x') } catch { return { metrics: [] } }",
      want: 1,
    },
    {
      name: 'catch が定数を返す',
      src: "try { return await apiFetch('/x') } catch { return MOCK_AGENTS }",
      want: 1,
    },
    {
      name: 'catch が投げ直す',
      src: "try { return await apiFetch('/x') } catch (e) { throw e }",
      want: 0,
    },
    {
      name: 'catch が報告してから返す',
      src: "try { return await apiFetch('/x') } catch { setError('だめ'); return [] }",
      want: 0,
    },
    { name: '_ は無視と同じ', src: "apiFetch('/x').catch(_ => [])", want: 1 },
    {
      name: '失敗を扱っていれば対象外',
      src: "apiFetch('/x').catch(e => setError(e.message))",
      want: 0,
    },
    {
      name: '投げ直しは対象外',
      src: "apiFetch('/x').catch(err => { throw err })",
      want: 0,
    },
    {
      name: 'catch の中身があれば対象外',
      src: "try { await apiFetch('/x') } catch { setError('だめ') }",
      want: 0,
    },
    { name: '素の読み取りは対象外', src: "await apiFetch('/x')", want: 0 },
    {
      name: '書き込みは silent-writes の担当',
      src: "apiFetch('/x', { method: 'POST' }).catch(() => null)",
      want: 0,
    },
    {
      name: 'コメントの中の例は数えない',
      src: "// apiFetch('/x').catch(() => [])\nconst a = 1",
      want: 0,
    },
    {
      name: '文字列の中の例も数えない',
      src: "const doc = \"apiFetch('/x').catch(() => [])\"\nconst a = 1",
      want: 0,
    },
    {
      // 鎖でつながっていない近くの .catch を巻き込まないこと。
      name: '隣の catch を鎖と読み違えない',
      src: "apiFetch('/x')\nregisterSW().catch(() => null)",
      want: 0,
    },
  ])('検出: $name', ({ src, want }) => {
    expect(swallowedReads(src)).toHaveLength(want)
  })

  // 引数を名乗るかどうかだけで判定が変わるので、そこも直接動かします。
  // catch ブロックの側も、通常状態では肯定側に入りません。
  it.each([
    { name: '空', body: '{}', want: true },
    { name: '返すだけ', body: '{ return [] }', want: true },
    { name: '作った物を返すだけ', body: '{ return { a: MOCK } }', want: true },
    { name: '中に ; を含む物を返す', body: '{ return f({ a: 1 }) }', want: true },
    // 入れ子の中の ; で文を切ってはいけません。切ると後半が return で
    // 始まらなくなり、答えているだけのブロックが「何かしている」に見えます。
    { name: '入れ子の関数の中に ; がある', body: '{ return f(() => { g(); h() }) }', want: true },
    { name: '報告する', body: "{ setError('x') }", want: false },
    { name: '投げ直す', body: '{ throw e }', want: false },
    { name: '報告してから返す', body: "{ setError('x'); return [] }", want: false },
  ])('catch が答えているか: $name', ({ body, want }) => {
    expect(catchAnswers(body)).toBe(want)
  })

  it.each([
    { param: '', body: '[]', want: true },
    { param: '_', body: '[]', want: true },
    { param: 'e', body: '[]', want: true },
    { param: 'e', body: 'setError(e)', want: false },
    { param: 'err', body: '{ throw err }', want: false },
    { param: 'e', body: '{}', want: true },
    { param: 'e', body: '{ }', want: true },
    // `_` は「使わない」と書いた名前なので、本文に出てきても扱いではない。
    { param: '_', body: '_', want: true },
    // 引数が無ければ本文が何であれ扱いようがない。空の名前から作った
    // 正規表現が本文に当たってしまう形を防ぎます。
    { param: '', body: 'null', want: true },
    { param: '', body: '[]', want: true },
    // 別物の中に部分一致しても、扱ったことにはなりません。
    { param: 'e', body: 'setError(errors)', want: true },
  ])('失敗を捨てたか: ($param) => $body', ({ param, body, want }) => {
    expect(discardsError(param, body)).toBe(want)
  })

  // 合計 1 本の `ceilingProblem` は**消しました**。判定は画面ごとに
  // なったので、上の `判定:` の表と文面の 2 件がその役を引き継いでいます。
  it('合計は画面ごとの期待値から導かれる', () => {
    expect(expectedSwallowedReads({})).toBe(0)
    expect(expectedSwallowedReads({ 'a.tsx': allowed(3), 'b.tsx': allowed(2) })).toBe(5)
  })
})
