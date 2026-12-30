import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync, existsSync } from 'fs'
import { join } from 'path'
import { serverRoutes, frontendCalls, isUnrouted, ceilingProblem } from './route-scan'

// A screen every one of whose API calls has no route must say so.
//
// BackendPendingBanner already carries 67 routes and renders
// 「この画面のバックエンドは準備中です」at the top of each. Eight screens in
// the same state were missing from it — reachable from the sidebar, no notice,
// and 100% of their apiFetch calls naming endpoints with no route anywhere in
// server/internal/api:
//
//   /admin/custom-fields     8/8   カスタム項目の作成・並べ替え・削除
//   /admin/security-budget   5/5
//   /admin/mfa-management    3/3   MFAのリセット・無効化
//   /admin/agent-performance 1/1
//   /admin/dark-web          1/1
//   /admin/maturity-model    1/1
//   /admin/webhook-tester    1/1
//   /reports/builder         1/1
//
// Not partly broken — nothing on any of them reaches the server. To a user
// they were finished features.
//
// This is not the decision about whether those features should exist; that is
// in docs/判断待ちの一覧.md and belongs to the owner. This is the part that
// holds under every possible answer: a screen that cannot do anything must not
// look like it can.

const APP = join(process.cwd(), 'app')
const API_DIR = join(process.cwd(), '..', 'server', 'internal', 'api')
// **一覧はここ1つです。** 元は `BackendPendingBanner.tsx` の中にあり、
// 画面を開いて初めて「準備中」と分かる形でした。サイドバーからも読める
// ように `lib/backend-pending.ts` に移してあります —— 写しを持つと、
// 片方だけ増えて「バナーは出るのにサイドバーは普通の顔をしている」画面が
// できます。下の検査が、写しが生まれていないことを留めます。
const BANNER = join(process.cwd(), 'lib/backend-pending.ts')
const SIDEBAR = join(process.cwd(), 'components/layout/Sidebar.tsx')

function filesUnder(dir: string, exts: string[], out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) filesUnder(p, exts, out)
    else if (exts.some(e => name.endsWith(e))) out.push(p)
  }
  return out
}

/** The route a page.tsx serves, as the app router sees it.
 *
 * **区切りを `/` に揃えます。** `join` は Windows で `\` を返すので、
 * 揃えないと経路が `\admin\group-policies` になり、告知リストの
 * `'/admin/group-policies'` と**一件も当たりません** —— 判定は
 * 「全部が未告知」に見え、CI（Linux）と手元で違う数が出ます。
 */
export function routeOf(pageFile: string): string {
  const rel = pageFile.replace(APP, '').replace(/\\/g, '/').replace(/\/page\.tsx$/, '')
  // Route groups — (marketing)/foo — are not part of the URL.
  return rel.replace(/\/\([^)]*\)/g, '') || '/'
}

/**
 * Which routes the banner announces, both the full and the partial list.
 *
 * Read out of the source rather than imported: the component is a client
 * component that calls usePathname, and the lists are the contract here, not
 * the rendering.
 */
export function announcedRoutes(src: string): { full: Set<string>; partial: Set<string> } {
  const listOf = (name: string) => {
    const at = src.indexOf(`${name} = new Set`)
    if (at < 0) return new Set<string>()
    const end = src.indexOf('])', at)
    return new Set(
      [...src.slice(at, end).matchAll(/'([^']+)'/g)].map(m => m[1])
    )
  }
  return { full: listOf('BACKEND_PENDING_ROUTES'), partial: listOf('PARTIAL_PENDING_ROUTES') }
}

/**
 * Screens that must be announced, and stale announcements.
 *
 * Separated out because on the passing path both loops fall through: no screen
 * is silently dead and no entry is stale, so neither branch is ever reached and
 * a rule that never fires reads the same as one that was deleted.
 */
export function bannerProblems(
  deadScreens: string[],
  announced: { full: Set<string>; partial: Set<string> }
): string[] {
  const problems: string[] = []
  for (const route of deadScreens) {
    if (!announced.full.has(route) && !announced.partial.has(route)) {
      problems.push(
        `${route}: この画面の API 呼び出しはすべてサーバにルートがありません。` +
          'BackendPendingBanner に登録していないと、完成した機能に見えます'
      )
    }
  }
  return problems.sort()
}

/**
 * Announced-as-pending pages that have at least one call the server answers.
 *
 * **「まだ無い」の告知は、無いあいだだけ正しい**ものです。実装された
 * あとも出し続けると、動いている機能を利用者が避けます —— 空の画面と
 * 同じくらい、使われないという結果は同じです。
 */
export function aliveAnnouncedScreens(full: Set<string>, routes: Set<string>): string[] {
  const out: string[] = []
  for (const f of filesUnder(APP, ['page.tsx'])) {
    const route = routeOf(f)
    if (!full.has(route)) continue
    const calls = frontendCalls(readFileSync(f, 'utf8'))
    const routed = calls.filter(c => !isUnrouted(c, routes))
    if (routed.length > 0) {
      out.push(`${route}: ${routed.length}/${calls.length} 本が届きます (${routed[0].method} ${routed[0].path})`)
    }
  }
  return out.sort()
}

/**
 * How much of a screen reaches the server.
 *
 * **切り出してあるのは、`全部死んでいる` を数から外す条件が「通る木では
 * 何も変えない」からです。** 全部死んでいる画面はどれも告知済みなので、
 * その条件を外しても 43 のままでした —— 見本を食わせて直接殺します。
 *
 * 3つを分けるのは、**読まれ方が違う**からです:
 *
 *	clean   全部届く
 *	partly  動く区画と動かない区画が混ざる（いちばん見分けにくい）
 *	dead    全部届かない（`BackendPendingBanner` が出ます）
 */
export function screenVerdict(total: number, bad: number): 'clean' | 'partly' | 'dead' {
  if (bad === 0) return 'clean'
  if (bad === total) return 'dead'
  return 'partly'
}

describe('バックエンドの無い画面の告知', () => {
  const goFiles = existsSync(API_DIR)
    ? filesUnder(API_DIR, ['.go']).filter(f => !f.endsWith('_test.go'))
    : []
  const routes = serverRoutes(goFiles.map(f => readFileSync(f, 'utf8')))
  const announced = announcedRoutes(readFileSync(BANNER, 'utf8'))

  /** Pages where every apiFetch call is unrouted. One call is enough to count. */
  const pageCalls = filesUnder(APP, ['page.tsx']).map(f => ({
    file: f,
    calls: frontendCalls(readFileSync(f, 'utf8')),
  }))
  const deadScreens = pageCalls
    .filter(({ calls }) => calls.length > 0 && calls.every(c => isUnrouted(c, routes)))
    .map(({ file }) => routeOf(file))

  it('走査が両側に届いている', () => {
    expect(goFiles.length, 'server/internal/api が見つかりません').toBeGreaterThan(10)
    expect(routes.size).toBeGreaterThan(250)
    // 2026-12-07 に 20 画面を畳んで 32 になった（P3-1）。読めていないときは 0 なので下限は粗くてよい
    // 2026-12-09 に運用系 9 画面を畳んで 14 になった（P3-1）ので、下限を 20 → 10 に下げた
    // 2026-12-10 に判断待ちの画面を片づけて 10 になった（P3-1）ので、下限を 10 → 5 に下げた
    expect(announced.full.size, '告知リストが読めていません').toBeGreaterThan(5)
    // 以前は deadScreens.length > 0 を「走査が届いている」の目安にしていたが、2026-12-10（P3-1）に
    // 呼び先が全部届かない画面が 0 になり、正しい 0 で落ちるようになった。目安は
    // 「API を呼ぶ画面を見つけられているか」に替える（読めていなければ 0 になる）。
    expect(pageCalls.filter(p => p.calls.length > 0).length, 'API を呼ぶ画面を 1 つも見つけていません').toBeGreaterThan(10)
  })

  it('API がすべて届かない画面は「準備中」と告知している', () => {
    const problems = bannerProblems(deadScreens, announced)
    expect(problems, problems.join('\n  ')).toEqual([])
  })

  // **逆向きの嘘は、これまで誰も見ていませんでした。**
  //
  // 上の検査は「届かない画面が告知されているか」しか見ません。
  // 告知したまま backend が実装された画面は、**動いているのに
  // 「準備中」と言い続けます** —— 利用者はその機能を使いません。
  //
  // 実測 (2026-08-12): **15 画面**。`/admin/group-policies` は 10 本中
  // 9 本、`/yara` は 8/10、`/admin/oncall` は 7/8 が届きます。
  // `/admin/asset-criticality` は 3/3 届くようになったので外しました。
  //
  // **14 と数えていた時期があります。** 呼び出しの判定が
  // `apiFetch<{ … }>(…)` の形を見ていなかったためで、`/alerts/rules` を
  // 「1/1 届く」と読んでいました（実際は 4/5）。**全部届く画面は
  // 1つもありません** —— 外せるものが在るように見えていただけです。
  //
  // 上限で留めているのは、**どれを消して、どれを「一部準備中」に
  // 移すかが product の判断**だからです（`docs/判断待ちの一覧.md`）。
  // 増えないこと・減ったら下げることだけを見ます。
  //
  // **16 件目は意図したものです (2026-08-12)。** `/admin/itdr` は経路が
  // ありますが、サーバは 501（未実装）を返します —— この判定が見るのは
  // 「経路が在るか」だけなので、**501 を返す経路も「届く」に数えます。**
  // 告知は正しく、経路も正しく、それでもここに出ます。
  // 17 件目も同じです: `/admin/drp` も経路はあり、501 を返します。
  // 18・19 件目も同じ（`/admin/alert-routing`・`/admin/security-assessment`）。
  //
  // **この5つは「経路が在って 501」です。** 判定が見るのは経路の有無
  // だけなので「届く」に数えられますが、告知は正しく、経路も正しい。
  //
  // **19 → 17 (2026-08-17)。** 9割以上届く2画面
  // （group-policies 9/10・yara 8/10）を「一部準備中」へ移しました ——
  // 「全部無い」と「ほぼ在る」を同じ告知で出していたのが元の形です。
  // 残る 17 は「使えるとは言えない」ままなので、告知も上限も据え置きです。
  // **17 → 20 (2026-09-07)。** 接頭辞の取り違えを直したぶん、届く本数が
  // 増えました。増えたのは告知が甘くなったからではなく、**呼び先が
  // 正しくなったから**です。内訳:
  //
  //   /admin/quarantine          3/4（残るのは /stats。ルートが無い）
  //   /admin/nta                 3/4（残るのは /detections/:id/investigate）
  //   /admin/training-mgmt       2/3（残るのは個別更新の PATCH）
  //   /admin/compliance-remediation 2/2（経路は在って 501。itdr・drp と同じ形）
  //
  // 全部届くようになった4画面（`/admin/custom-alert-rules` 5/5・
  // `/admin/playbook-builder` 3/3・`/reports/builder` 1/1・
  // `/alerts/rules` 5/5）は告知そのものを外しました。6/7 届く
  // `/admin/auto-response` は「一部準備中」へ移しました。
  //
  // ★**20 → 21 (2026-09-08)。`/admin/detection-studio` が 1/5 届くように
  // なった分です。** AI ルール生成が **API を一切呼ばず**、1.2 秒待って
  // ハードコードした Sigma を返していたのを、実在する
  // `POST /api/v1/rules/ai-generate`（`routes_commercial.go:422`）に
  // 繋ぎ直しました。
  //
  // **この画面が「全部届かない」と数えられていたのは、呼んでいなかった
  // からです。** 残り 4/5 は本当に宛先が無いので、告知は「全部準備中」の
  // まま据え置きです。**上限が上がったのは退行ではなく開示です。**
  // **19 → 18 (2026-09-12)。研修の 2 画面を告知から外した分です。**
  // `/admin/training-mgmt` はルートも登録も在りながら、ハンドラ本体が
  // 501 を返す殻でした —— **404 を数える走査には映らない形**です。
  // 実装したので両画面とも全部届きます。告知そのものを外したため、
  // この集合からも抜けました。
  //
  // **18 → 19 (2026-09-14)。`/admin/alert-routing` が 1/1 届くようになった分
  // です (#1125)。** 上限が上がったのは退行ではなく開示です —— 画面が呼ぶ
  // 宛先が実在するようになったので「告知したまま届く」に数えられました。
  // 告知を外すかどうかは、その画面を持っているセッションの判断です。
  // **19 → 17 (#1107)。** 自分が持っている 3 画面の告知を外した分です。
  //
  //   /forensics/memory          5/5 届く。この PR で forensics_jobs に繋いだ
  //   /admin/encryption-mgmt     5/5 届く。#1121 で encryption_policies に繋いだ
  //   /admin/supply-chain-risk   3/3 届く。#1125 で呼び先の綴りを直した
  //
  // 直前の 18 → 19 は「告知を外すかどうかは、その画面を持っている
  // セッションの判断です」として上限だけ上げたものでした。**この 3 画面は
  // こちらの持ち物なので、上限ではなく告知の方を外します。** 動いている
  // 画面を「準備中」と案内し続ける理由がありません。
  //
  // 後ろ 2 つは #1121 / #1125 をマージした時点で外すべきでした。各 PR は
  // 単体では緑で、**マージ後の合成状態を測っていなかった**ため main の
  // ci.yml を赤くしました。
  //
  // **特権セッションの分はここを増やしません。** 足したルートは
  // `POST /pam/sessions/:id/flag` 1本だけで、それを呼ぶ画面は
  // `/admin/privileged-sessions`（告知から外した）と `/admin/pam`
  // （そもそも告知されていない）だけです。
  // **17 → 16 (2026-09-28)。** `/admin/quarantine` を quarantine-actions に
  // 繋ぎ直し（4/4 届く）、告知から外した分。
  // **16 → 18 (2026-11-10)。** 自動ハント（`/threat-hunting/automated`）と
  // ノートブック（`/threat-hunting/notebook`）を「全部準備中」にした分です。
  // どちらも経路は在りますが、**中身は作り物でした**（実行せずに
  // `"queued"`、消さずに 204、一覧は常に `[]`）。サーバを 501 にしたので、
  // itdr・drp と同じ「経路が在って 501」の形になり、ここに数えられます。
  // 上限が上がったのは退行ではなく開示です。
  // **18 → 12 (2026-12-05、P3-1 の棚卸し)。** 掲示が古かった画面を外した分
  // （全面から外した 7 件のうち、ここに数えられていたもの）。
  // **12 → 11 (2026-12-07、#2293)。** `/admin/alert-routing` を実装し、告知から外した分。
  // **11 → 10 (2026-12-08、P3-1)。** `/admin/log-forwarding` を畳んだ分。届いていたのは
  // `POST /admin/siem-connector/test` だけで、設定の読み書きは 3 本ともサーバに無かった。
  // **10 → 9 (2026-12-10、P3-1)。** `/container-monitoring` を畳んだ分（経路は 4/4 届くが、表に入れる側が無かった）。
  // **9 → 8 (2026-12-11、P3-1)。** `/wireless-security` を畳んだ分（経路は届くが、無線センサが製品に無かった）。
  const ANNOUNCED_BUT_ALIVE_CEILING = 0

  it('「準備中」と告知した画面に、届く呼び出しが増えていない', () => {
    const alive = aliveAnnouncedScreens(announced.full, routes)
    expect(
      ceilingProblem('告知したまま届く画面', alive.length, ANNOUNCED_BUT_ALIVE_CEILING,
        'ANNOUNCED_BUT_ALIVE_CEILING'),
      alive.join('\n  ')
    ).toBeNull()
  })

  // 通常状態では上の判定は肯定側の分岐に入りません。直接動かします。
  it.each([
    { name: '告知済み', dead: ['/a'], full: ['/a'], partial: [], want: 0 },
    { name: '一部準備中として告知済み', dead: ['/a'], full: [], partial: ['/a'], want: 0 },
    { name: '未告知', dead: ['/a'], full: [], partial: [], want: 1 },
    { name: '別の画面が告知済み', dead: ['/a'], full: ['/b'], partial: [], want: 1 },
    { name: '死んだ画面が無い', dead: [], full: [], partial: [], want: 0 },
    { name: '2件未告知', dead: ['/a', '/b'], full: [], partial: [], want: 2 },
  ])('判定: $name', ({ dead, full, partial, want }) => {
    expect(
      bannerProblems(dead, { full: new Set(full), partial: new Set(partial) })
    ).toHaveLength(want)
  })

  it.each([
    { file: join(APP, 'admin/custom-fields/page.tsx'), want: '/admin/custom-fields' },
    { file: join(APP, 'agents/[id]/config/page.tsx'), want: '/agents/[id]/config' },
    { file: join(APP, 'page.tsx'), want: '/' },
  ])('経路の導出: $want', ({ file, want }) => {
    expect(routeOf(file)).toBe(want)
  })

  /**
   * Screens where some calls work and some go nowhere, announced as neither.
   *
   * **これまで見ていたのは「全部死んでいる画面」だけでした。**
   * 一部だけ死んでいる画面は、動く区画があるぶん**見分けにくい**形です
   * —— 押しても何も起きないボタンが1つ混ざっていても、画面全体は
   * 動いて見えます。
   *
   * 実測 (2026-08-12): **43 画面 / 61 本**。告知は
   * `PARTIAL_PENDING_ROUTES` に4件しかありません。
   */
  function partlyDeadScreens(): string[] {
    const out: string[] = []
    for (const f of filesUnder(APP, ['page.tsx'])) {
      const route = routeOf(f)
      if (announced.full.has(route) || announced.partial.has(route)) continue
      const calls = frontendCalls(readFileSync(f, 'utf8'))
      if (calls.length === 0) continue
      const bad = calls.filter(c => isUnrouted(c, routes))
      if (screenVerdict(calls.length, bad.length) !== 'partly') continue
      out.push(`${route}: ${bad.length}/${calls.length} 本が届きません (${bad[0].method} ${bad[0].path})`)
    }
    return out.sort()
  }

  // 実測 (2026-08-12): 43 画面 → **入れ子のテンプレートで切れていた
  // literal を直して 39**（4件は動いていました）。
  // → `/incidents/[id]` を告知して **38**。
  //
  // **2026-08-17: 残る 38 画面すべてを告知して 0。上限ではなく規則です。**
  // 告知しない選択肢は「押しても何も起きないボタンを黙って置く」ことと
  // 同じでした。宛先を作ったら、その画面を `PARTIAL_PENDING_ROUTES`
  // から外してください —— **0 なので、外し忘れも足し忘れも落ちます。**
  const PARTLY_DEAD_CEILING = 0

  it('一部だけ届かない画面が、告知されずに残っていない', () => {
    const partly = partlyDeadScreens()
    expect(
      ceilingProblem('一部だけ届かない画面', partly.length, PARTLY_DEAD_CEILING,
        'PARTLY_DEAD_CEILING'),
      partly.slice(0, 20).join('\n  ')
    ).toBeNull()
  })

  // **サイドバーが、同じ一覧を読んでいること。**
  //
  // 実測 (2026-08-12): サイドバーの 292 項目のうち **60 が準備中**です。
  // 印が無ければ、動く 232 と見分けがつきません —— 開いて、戻って、
  // また別のを開くことになります。
  //
  // **60 → 59 (2026-08-17)。** `/admin/group-policies` を「一部準備中」
  // へ移したぶんです（`/yara` はサイドバーに導線がありません）。数えて
  // いるのは**全部準備中の印**だけなので、一部準備中に移した画面は
  // ここから外れます。
  // **59 → 55 (2026-09-07)。** 全部届くようになった4画面を告知から外した分
  // です（`/admin/custom-alert-rules`・`/admin/playbook-builder`・
  // `/reports/builder`・`/alerts/rules`）。減ったのは告知を諦めたからでは
  // なく、**動くようになったから**です。
  // **55 → 54 (2026-09-08)。** セキュリティ予算を実装して 5/5 全部届く
  // ようになったので、告知そのものを外した分です。減ったのは告知を諦めた
  // からではなく、**動くようになったから**です。
  //
  // **54 → 53 (2026-09-09)。** /admin/orchestration も同じ理由です。
  // 一覧 (`GET /api/v1/admin/integrations`) と NATS 統計を実装しました。
  // **どちらの PR も「準備中」を 1 つずつ減らしたので、合わせると 2 減ります**
  // —— 片方の数字をそのまま使うとずれるので、マージ後に測り直しています。
  // **レートリミット画面の GET を実装し、「準備中」の告知から外した分も
  // 入っています (2026-09-10)。減ったのは告知を諦めたからではなく、
  // 動くようになったから**です。並行 PR も同じ数字を動かしているので、
  // **値はマージ後に測り直しています。**
  // **49 → 48 (2026-09-12)。** 上と同じ 2 画面のうち、導線に出ている
  // 1 つぶん。**「準備中から外せば必ず減る」ではありません** ——
  // サイドバーに無い画面は外しても動きません（実際に 3 回外しました）。
  // 48 → 47。#1107 が 3 画面を告知の一覧から外した分です。
  // **同じ事実が 2 つの台帳に出ます** —— バナーもサイドバーも同じ一覧を
  // 読むので、外すとここも減ります。main 側で既に 1 件減っていたので、
  // ここでの差は 1 です。
  // **48 → 47 (2026-09-14)。** 特権セッションを告知から外した分。
  // **48 → 47 (2026-09-15)。** SIEM クエリビルダを「全部準備中」から
  // 「一部準備中」へ移した分。**告知そのものは外していない** ——
  // 4本中3本は本物だが、実行が 503 なので「問い合わせを作って保存は
  // できるのに走らせられない」状態のため。
  // **45 → 44 (2026-09-28)。** `/admin/quarantine` を告知から外した分。
  // **44 → 46 (2026-11-10)。** 自動ハント（「一部準備中」から移した）と
  // ノートブックを「全部準備中」にした分。どちらも中身が作り物だった
  // （実行せずに "queued"、消さずに 204）ので、サーバを 501 にして告知した。
  // **46 → 39 (2026-12-05、P3-1 の棚卸し)。** 掲示が古かった 7 画面を
  // 「全部準備中」から外した（5 つは「一部準備中」へ移した）分。
  // **39 → 22 (2026-12-07、P3-1)。** ガバナンス・事業系の 20 画面を畳んだ分
  // （うちサイドバーにあったのは 17）。
  // **22 → 21 (2026-12-07、P3-1)。** /admin/geo-blocking のサーバを作り、告知から外した分。
  // **20 → 19 (2026-12-08、P3-1)。** /admin/log-forwarding を畳んだ分（/settings/siem と重複）。
  // **19 → 18 (2026-12-08、P3-1)。** /admin/custom-fields のサーバを作り、告知から外した分。
  // **18 → 17 (2026-12-08、P3-1)。** /forensics/network のサーバを作り、告知から外した分。
  // **17 → 16 (2026-12-08、P3-1)。** /malware-analysis/families のサーバを作り、告知から外した分。
  // **16 → 15 (2026-12-08、P3-1)。** /admin/audit-export を畳んだ分（/admin/audit と重複）。
  // **15 → 6 (2026-12-09、P3-1)。** 運用・EDR 寄りの 9 画面を畳んだ分（呼び先も元の表も無い）。
  // 6 → 5 (2026-12-10、P3-1): /admin/migrations をサーバへ繋いだ分。
  // 5 → 4 (2026-12-10、P3-1): /admin/agent-performance を畳んだ分（/agent-health へ）。
  // 4 → 3 (2026-12-10、P3-1): /container-monitoring を畳んだ分。
  // 3 → 2 (2026-12-11、P3-1): /wireless-security を畳んだ分。
  const NAV_PENDING = 0

  it('サイドバーの「準備中」が、同じ一覧から来ている', () => {
    const nav = readFileSync(SIDEBAR, 'utf8')
    expect(
      nav.includes("from '@/lib/backend-pending'"),
      '**サイドバーが一覧を読んでいません。**'
    ).toBe(true)
    expect(
      nav.includes('isBackendPending(href)'),
      '**項目ごとに判定していません。**'
    ).toBe(true)
    // 写しを持っていないこと。
    expect(
      nav.includes('BACKEND_PENDING_ROUTES = new Set'),
      '**サイドバーが一覧の写しを持っています。** 片方だけ増えます'
    ).toBe(false)

    const hrefs = new Set([...nav.matchAll(/href:\s*'([^']+)'/g)].map(m => m[1]))
    const pending = [...hrefs].filter(h => announced.full.has(h))
    expect(
      ceilingProblem('サイドバーに出ている準備中', pending.length, NAV_PENDING, 'NAV_PENDING'),
      pending.slice(0, 20).join('\n  ')
    ).toBeNull()
  })

  it.each([
    { total: 5, bad: 0, want: 'clean' },
    { total: 5, bad: 1, want: 'partly' },
    { total: 5, bad: 4, want: 'partly' },
    { total: 5, bad: 5, want: 'dead' },
    { total: 1, bad: 1, want: 'dead' },
  ])('画面の見立て: $total 本中 $bad 本が届かない → $want', ({ total, bad, want }) => {
    expect(screenVerdict(total, bad)).toBe(want)
  })

  it('告知リストを両方とも読めている', () => {
    const src = readFileSync(BANNER, 'utf8')
    const { full, partial } = announcedRoutes(src)
    // /admin/custom-fields を使っていたが、サーバを作って一覧から外れた（P3-1）。
    // 次に使った /admin/migrations も、サーバを作って一覧から外れた（P3-1）。
    expect(full.has('/admin/compliance-remediation')).toBe(true)
    // /admin/geo-blocking を使っていたが、サーバを作って一覧から外れた（P3-1）。
    // 次に使った /admin/control-testing も同じ日に畳まれた。
    // 次に使った /admin/file-hashes も、サーバを作って一覧から外れた（P3-1）。
    // 次に使った /admin/behavioral-baseline は畳まれた（P3-1、/endpoints/behavioral-baseline へ）。
    expect(full.has('/admin/deception-technology')).toBe(true)
    // partial 側の見本。**`/profile/notifications` を使っていたが、
    // 全部届くようになって partial から外れたため差し替えた。** 見本に
    // 使う経路は、いつか直って一覧から消える —— 消えたときにこの検査が
    // 落ちるのは正しい動きで、そのとき別の見本に替える。
    expect(partial.has('/incidents/[id]')).toBe(true)
    // 片方のリストをもう片方として読んでいないこと。
    expect(full.has('/incidents/[id]')).toBe(false)
  })
})
