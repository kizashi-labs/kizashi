// `.catch` が読み取りの失敗を答えにすり替えている箇所の走査。
// **検査は入っていません。**
//
// もとは swallowed-reads.test.ts の中にありました。silent-writes.test.ts が
// `chainedCatch` / `discardsError` / `inEmptyCatchBlock` を借りるために
// test ファイルを import しており、**相手の describe が、借りた側の
// 収集時にもう一度走っていました。**
//
// 道具だけを describe の無いファイルに出せば、借りても走りません。
//
// 理由の一覧 (DELIBERATE_SWALLOWED_READS) も、それを読む readProblems と
// 一緒にここへ来ています。**上限は画面ごとの期待値になりました** ——
// 合計 1 本だと、ある画面が増えても他が同じだけ減れば気づけません。
// **検査 (describe/it) だけが向こうです。**

import { readFileSync, readdirSync, statSync } from 'fs'
import { join } from 'path'
import { blankNoise } from './blank-noise'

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

export const ROOTS = ['app', 'components', 'lib']

export function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) sourceFiles(p, out)
    else if (name.endsWith('.tsx') || name.endsWith('.ts')) out.push(p)
  }
  return out
}

// 素の fetch も見ます。以前は apiFetch だけで、素の fetch 40箇所は
// この判定に一度も映っていませんでした。握り潰しているものが今は無いと
// しても、無いことを確かめられる状態にしておきます。
//
// 読み取りの名前だけを拾い、型引数は skipTypeArgs で飛ばします。
//
// ★**以前はここに `(?:<[^;{]*?>)?` が入っていました。** 型引数の中の `{` を
// 除いていたので、
//
//	apiFetch<{ metrics?: Record<string, unknown>[] }>('/api/v1/…')
//
// という形が**入口で落ちていました**。実測 (2026-09-21): 全 1,512 箇所の
// `apiFetch` のうち **176 箇所・99 file**。走査の対象になったことが一度も
// ないので、**違反 0 件として通り続けていました。**
//
// ★**同じことを 2026-08-12 に route-scan.ts で学んでいます**（154 件 /
// 90 file、見えていた 1310 件の約1割）。あちらは `<[^()]*?>` に直りました
// が、**この写しと silent-writes.test.ts には伝わりませんでした。**
// 直した理由が1か所にしか残らないと、同じ穴が別の名前で生き続けます。
const FETCH_NAME = /(?:\bapiFetch(?:List)?|(?<![.\w])fetch)\s*/g

/**
 * `at` が `<` なら、釣り合う `>` の次まで飛ばす。`<` でなければ `at` のまま。
 * 型引数として読めないときは -1。
 *
 * `=>` の `>` は閉じ括弧ではありません。数えてしまうと
 * `apiFetch<(x: A) => B>(…)` で釣り合いが崩れ、**その読み取りだけが
 * 静かに走査から消えます**。
 */
export function skipTypeArgs(src: string, at: number): number {
  if (src[at] !== '<') return at
  let depth = 0
  for (let i = at; i < src.length; i++) {
    if (src[i] === '=' && src[i + 1] === '>') {
      i++
      continue
    }
    if (src[i] === '<') depth++
    else if (src[i] === '>') {
      depth--
      if (depth === 0) return i + 1
    } else if (src[i] === ';') {
      // 型引数が1つの文をまたぐことはありません。ここで打ち切らないと、
      // 比較の `<` を型引数の開始と読んでファイルの残りを飲み込みます。
      return -1
    }
  }
  return -1
}

/**
 * 読み取りの呼び出しの、開き括弧の位置を順に返す。
 *
 * 入口はここ1か所です。**ここが見落とすものは、この走査を使うどの検査
 * からも見えません。**
 */
export function readCallSites(clean: string): number[] {
  const sites: number[] = []
  FETCH_NAME.lastIndex = 0
  let m: RegExpExecArray | null
  while ((m = FETCH_NAME.exec(clean)) !== null) {
    const open = skipTypeArgs(clean, m.index + m[0].length)
    if (open < 0 || clean[open] !== '(') continue
    sites.push(open)
  }
  return sites
}

/** Index just past the matching close of the bracket opening at `open`. */
function balanced(src: string, open: number, o = '(', c = ')'): number {
  let depth = 0
  for (let i = open; i < src.length; i++) {
    if (src[i] === o) depth++
    else if (src[i] === c) {
      depth--
      if (depth === 0) return i + 1
    }
  }
  return -1
}

/**
 * The `.catch(handler)` chained directly onto a call ending at `end`.
 *
 * Returns the handler split into its parameter and body, or null when the
 * call is not followed by a catch. Only arrow handlers are recognised;
 * `.catch(console.error)` and `.catch(this.onFail)` are doing something with
 * the failure by definition, so they are not this rule's business.
 */
export function chainedCatch(clean: string, end: number): { param: string; body: string } | null {
  // 先頭に固定します。40文字先まで探してしまうと、この読み取りとは無関係な
  // 隣の `.catch` を「鎖でつながっている」と読み違えます。
  //
  // 固定してあるので m.index は必ず 0 ですが、足したままにしてあります。
  // 抜くと、固定を外す変更が「位置がずれて何も見つからない」という形で
  // 静かに通ってしまい、隣の catch を巻き込まない検査が効かなくなります。
  const m = /^\s*\.catch\(/.exec(clean.slice(end, end + 40))
  if (!m) return null
  const open = end + m.index + m[0].length - 1
  const close = balanced(clean, open)
  if (close < 0) return null
  const inner = clean.slice(open + 1, close - 1)
  const arrow = inner.indexOf('=>')
  if (arrow < 0) return null
  return { param: inner.slice(0, arrow).replace(/[()\s]/g, ''), body: inner.slice(arrow + 2).trim() }
}

/**
 * Does this handler throw the failure away?
 *
 * A handler that names its error and uses it is reporting; one that ignores
 * it and returns a value is answering. `_` counts as ignoring, and an empty
 * block counts as ignoring however the parameter is named — `catch (e) {}`
 * mentions the error and does nothing with it.
 */
export function discardsError(param: string, body: string): boolean {
  // 引数を名乗っていなければ、扱いようがありません。ここを外すと空の
  // 名前から `\b\b` という正規表現ができて、本文次第で当たったり当たら
  // なかったりします。
  if (!param) return true
  // `_` は「使わない」と書いた名前です。`.catch(_ => _)` のように本文に
  // 出てきても、失敗を扱ったことにはなりません。
  if (param === '_') return true
  return !new RegExp(`\\b${param.replace(/[^\w$]/g, '')}\\b`).test(body)
}

/**
 * Does this catch block answer instead of report?
 *
 * A block whose every statement is a `return` produces a value and does
 * nothing else — it cannot have told anyone. An empty block is that same
 * thing with the value left implicit.
 *
 * This started as "is the block empty", which missed the commoner shape:
 *
 *   queryFn: async () => {
 *     try { return await apiFetch(`/api/v1/agents/${id}/performance`) }
 *     catch { return { metrics: generateMockMetrics(range), processes: … } }
 *   }
 *
 * Not empty, so it did not count, and /endpoints/[id]/performance drew a CPU
 * and memory chart for an endpoint it had never reached.
 *
 * A block that calls something — setError, a toast, console — is doing
 * something with the failure, and what it does is a separate question.
 */
export function catchAnswers(body: string): boolean {
  // 波括弧も数えます。実際には、入れ子の `;` は丸括弧の中にも入っている
  // ことがほとんどで、波括弧を数えるのをやめても答えは変わりません
  // （変異させても落ちません）。それでも数えているのは、丸括弧を伴わない
  // 入れ子ブロック — オブジェクトリテラルの中の getter など — でだけ
  // 差が出るからです。落とせない検査を1つ残す代わりに、理由をここに
  // 書いておきます。
  const inner = body.replace(/^\{/, '').replace(/\}$/, '')
  let depth = 0
  const parts: string[] = []
  let cur = ''
  for (const c of inner) {
    if ('({['.includes(c)) depth++
    else if (')}]'.includes(c)) depth--
    if (c === ';' && depth === 0) {
      parts.push(cur)
      cur = ''
    } else cur += c
  }
  parts.push(cur)
  return parts.every(p => p.trim() === '' || /^return\b/.test(p.trim()))
}

/**
 * Is the block immediately containing this position a `try` whose `catch`
 * only returns?
 *
 * Same walk as silent-writes.test.ts: forward to the `}` that closes the
 * enclosing block, rather than a fixed window, which would match an unrelated
 * `try {} catch {}` further down the file.
 */
export function inEmptyCatchBlock(clean: string, from: number): boolean {
  let depth = 0
  for (let i = from; i < clean.length; i++) {
    const c = clean[i]
    if (c === '{') depth++
    else if (c === '}') {
      if (depth === 0) {
        const m = /^\}\s*catch\s*(?:\([^)]*\))?\s*\{/.exec(clean.slice(i))
        if (!m) return false
        const open = i + m[0].length - 1
        const close = balanced(clean, open, '{', '}')
        if (close < 0) return false
        return catchAnswers(clean.slice(open, close))
      }
      depth--
    }
  }
  return false
}

/**
 * Lines (1-based) where a read's failure is turned into data.
 *
 * Writes are excluded — silent-writes.test.ts pins those at zero with its own
 * named exceptions, and the two rules want different remedies. The method is
 * read off the original source rather than the blanked copy for the same
 * reason as there: `method: 'POST'` IS a string literal, so reading it from
 * the blanked copy finds nothing and every write looks like a read.
 */
export function swallowedReads(src: string): number[] {
  const clean = blankNoise(src)
  const found: number[] = []
  for (const open of readCallSites(clean)) {
    const end = balanced(clean, open)
    if (end < 0) continue
    if (/method:\s*['"](POST|PUT|PATCH|DELETE)['"]/.test(src.slice(open, end))) continue

    const h = chainedCatch(clean, end)
    if ((h && discardsError(h.param, h.body)) || inEmptyCatchBlock(clean, end)) {
      found.push(clean.slice(0, open).split('\n').length)
    }
  }
  return found
}

/**
 * Reads that may still answer their own failure, each with the reason.
 *
 * Empty, and it stays empty unless something earns a line here. The bar is the
 * same as DELIBERATE_SILENT_WRITES: "there is nowhere to report to", not "the
 * failure does not matter". 集約クエリ do not belong here — readInto in
 * lib/partial.ts reports them without losing the parts that arrived.
 */
export interface AllowedSwallowedRead {
  /**
   * その画面に残っている箇所数。**画面ごとに持ちます。**
   *
   * 合計 1 本だと、この画面が 3 → 30 に増えても他が同じだけ減れば
   * 気づけません。画面ごとなら増えたその画面が名指しされます。
   */
  count: number
  /**
   * `count` を宣言している const の名前。
   *
   * ★**飾りではありません。** `scripts/recalibrate_ratchets.py` が
   * 「◯◯ を N に下げてください」から名前を取り、`const ◯◯ = <数字>` の
   * 宣言を書き換えます。名前が実在しないと、あの道具は「宣言が
   * 見つかりません」と言って手作業に回します（黙って壊しはしません）。
   * 実在することは `期待値の名前が実際に宣言されている` で固定しています。
   */
  ceilingName: string
  /** 許していい理由。「報告する先がそもそも無い」であること。 */
  why: string
  /**
   * 理由を成り立たせている**コード**。箇所ごとに 1 つ。
   *
   * ★**理由だけでは足りません。** 「読めなかったこと自体がこの画面の
   * 出力です」と書いてあっても、その出力を作っている行を 1 行消せば
   * **許可だけが残ります**。走査は「握り潰している」としか言えないので、
   * 握り潰しは残り、理由も残り、画面は静かに嘘をつき始めます。
   *
   * 守りそのものを文字列で持ち、消えたら落ちるようにします
   * （`fabricated-data.test.ts` の RANDOM_NOT_A_MEASUREMENT が先に
   * やっていた形です。あちらは 1 画面 1 つなので `guard`、こちらは
   * 1 画面に複数あるので箇所ごとの配列にしてあります）。
   *
   * **コードを書くこと。** コメントを守りにすると、コメントだけ残して
   * 中身を変えられます —— 文書は設計意図の証拠になりません。
   */
  guards: string[]
}

/**
 * `app/status/page.tsx` に残っている箇所数。
 *
 * **画面ごとに 1 つ宣言します。** 合計 1 本を共有していたときは、
 * 別々の画面を直す PR が必ずこの行で競合しました。
 */
export const STATUS_SWALLOWED_READS = 3

export const DELIBERATE_SWALLOWED_READS: Record<string, AllowedSwallowedRead> = {
  'app/status/page.tsx': {
    count: STATUS_SWALLOWED_READS,
    ceilingName: 'STATUS_SWALLOWED_READS',
    // 3 箇所それぞれの守り。**どれも「失敗が、そのまま画面の出力になる」
    // ことを作っている行**で、消えたら許可は成り立ちません。
    guards: [
      // uptime: 測れていなければ数字を出さない（`?? 0` なら緑の 0.00% になる）
      'uptime30d: measured ? data.uptime_30d : null,',
      // エージェント数: 読めなければ checking のまま（0 台とは言わない）
      "let agentsStatus: ServiceStatus = apiStatus === 'ok' ? 'ok' : 'checking'",
      // 遅延: 繋がらなければ down。catch が返す値そのものが出力
      "return { ...ep, status: 'down' as ServiceStatus }",
    ],
    why:
      'サービス状態ページ。読めなかったこと自体がこの画面の出力です — ' +
      'health が返らなければ API を down、uptime が返らなければ「未測定」の' +
      'まま、エージェント数が返らなければ checking。catch が黙っているのでは' +
      'なく、catch の後の状態がそのまま画面に出ます。素の fetch も見るように' +
      '判定を広げたときに出てきました',
  },
}

/**
 * 入口を広げたときに初めて見えた箇所。**直す先の一覧であって、
 * 許していい理由の一覧ではありません。**
 *
 * `DELIBERATE_SWALLOWED_READS` の基準は「報告する先がそもそも無い」です。
 * ここに並ぶ 45 箇所はどれもその基準を満たしません —— **報告できるのに
 * していない**だけです。意味が違うので、同じリストに混ぜません。
 *
 * 2026-09-21、`apiFetch<{…}>(…)` を走査できるようにしたら、総数が
 * 3 から **48** になりました。**増えたのは中身ではなく、見える範囲です。**
 * 45 箇所は前からそこにあり、一度も走査されていませんでした。
 *
 * 重い順に並べていた 3 画面（privacy・alerts/rules・email/dns）は
 * #1226・#1230・#1243 で直した。
 *
 * 直すと台帳が短くなります（消し忘れると readProblems が落とします）。
 * `app/admin/metrics-explorer/page.tsx` の行は **#1199 が入った時点で
 * 消しました**（あちらが `.catch(() => null)` を外したので、握り潰しは
 * 0 件になります）。**残りはありません —— この一覧は空です。**
 */
export const NEWLY_VISIBLE_SWALLOWED_READS: Record<string, AllowedSwallowedRead> = {
  // **空です。16 画面 22 箇所すべて直しました。**
  //
  // 残っているのは app/status/page.tsx の 3 箇所だけで、あちらは
  // DELIBERATE_SWALLOWED_READS にあります（読めなかったこと自体が
  // あの画面の出力なので、基準を満たします）。
  //
  // ここを空のまま残すのは、**この一覧の基準が
  // DELIBERATE_SWALLOWED_READS とは違う**ことを残すためです。
  // 「報告する先がそもそも無い」のが許可の基準で、ここに並んでいたのは
  // 「報告できるのにしていない」だけでした。混ぜると、次に同じものが
  // 増えたときに許可として積まれます。
}

/**
 * 総数。**手で持ちません —— 画面ごとの期待値から導きます。**
 *
 * 以前は手で書いた 1 本の数字でした。2 つの問題がありました。
 *
 *   1. 許可済みの画面が 3 → 30 に増えても、他の画面が同じだけ減れば
 *      合計は動かず、**どちらも見えません**
 *   2. 別々の画面を直す PR が、必ずこの 1 行で競合します
 *
 * いまは `readProblems` が画面ごとに期待値と突き合わせるので、この値は
 * **報告のための内訳**でしかありません（判定には使っていません）。
 *
 * 途中の値と、それを下げた PR:
 *   48 → 47  metrics-explorer (#1199)
 *   47 → 42  admin/rbac 5 箇所 (#1202)
 *   42 → 25  admin/privacy 3 (#1226)、alerts/rules 4 (#1230)、
 *            email-security 4 + dns-security 3 (#1243)、経営報告 2 画面 (#1260)
 *   25 →  3  残り 16 画面 22 箇所 (#1476)
 *
 * ★経緯を残すのは、次に増えたときに **「中身が増えたのか、見える範囲が
 * 広がったのか」** を分ける材料になるからです。素の fetch を数え始めた
 * ときに 0 → 3 になったのと同じことが、型引数でもう一度起きました
 * （3 → 48）。**走査範囲は「見た数」ではなく「見られる数」で決まります。**
 */
export function expectedSwallowedReads(
  allow: Record<string, AllowedSwallowedRead>
): number {
  return Object.values(allow).reduce((a, e) => a + e.count, 0)
}

/**
 * Both halves of the rule, as one function over measurements.
 *
 * `counts` is file → how many swallowed reads it has. Returns a complaint for
 * every unlisted file that has one, and for every listed file that no longer
 * does.
 *
 * One function rather than two checks because with the tree clean and the
 * allowlist empty neither loop is ever reached from the scan, so each could be
 * deleted without anything noticing. The table below drives both directly.
 */
/**
 * 許可の「守り」が、まだそのファイルに残っているか。
 *
 * 走査は握り潰しを見つけるだけで、**なぜ許されるのか**は見ません。
 * 理由を成り立たせている行が消えても、握り潰しと理由は残るので
 * 走査は緑のままです。そこを埋めます。
 *
 * `sources` は ファイル名 → 中身。読めなかったファイルは渡しません
 * （渡されていないことと、守りが消えたことを混ぜない）。
 */
export function brokenSwallowedReadExcuses(
  sources: Record<string, string>,
  allow: Record<string, AllowedSwallowedRead>
): string[] {
  const problems: string[] = []
  for (const [file, e] of Object.entries(allow)) {
    if (e.guards.length === 0) {
      problems.push(
        `${file} の許可に守り (guards) がありません。` +
          `**理由だけでは足りません** —— その理由を成り立たせている` +
          `コードを書いてください`
      )
      continue
    }
    const src = sources[file]
    if (src === undefined) continue
    for (const guard of e.guards) {
      if (!src.includes(guard)) {
        problems.push(
          `${file} の許可は「${e.why}」ですが、その守り (${guard}) が` +
            `見当たりません`
        )
      }
    }
  }
  return problems.sort()
}

export function readProblems(
  counts: Record<string, number>,
  allow: Record<string, AllowedSwallowedRead>
): string[] {
  const problems: string[] = []
  for (const [file, n] of Object.entries(counts)) {
    if (n > 0 && !(file in allow)) {
      problems.push(
        `${file}: ${n}箇所で読み取りの失敗を答えにすり替えています。` +
          `queryFn の中で .catch すると status は success になるので、` +
          `画面の「取得できませんでした」の帯はこれを見つけられません`
      )
    }
  }
  for (const [file, e] of Object.entries(allow)) {
    const n = counts[file] ?? 0
    if (n === 0) {
      problems.push(`${file} はもう読み取りの失敗を捨てていません (${e.why})。リストから消してください`)
      continue
    }
    // ★**画面ごとに突き合わせます。** 合計 1 本だったときは、この画面が
    // 増えても他が同じだけ減れば気づけませんでした。
    if (n > e.count) {
      problems.push(
        `${file} の握り潰しが ${e.count} から ${n} に増えています。` +
          `queryFn の中で .catch すると status は success になるので、` +
          `画面の「取得できませんでした」の帯はこれを見つけられません`
      )
    } else if (n < e.count) {
      // ★文面を変えないこと。`scripts/recalibrate_ratchets.py` が
      // 「◯◯ を N に下げてください」から名前を取って宣言を書き換えます。
      problems.push(
        `${file} の握り潰しが ${n} 箇所まで減りました。` +
          `${e.ceilingName} を ${n} に下げてください`
      )
    }
  }
  return problems.sort()
}

