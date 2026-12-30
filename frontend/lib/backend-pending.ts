// **「まだ無い」を1箇所で決めます。**
//
// 元はこの一覧が `BackendPendingBanner.tsx` の中だけにあり、**画面を
// 開いて初めて「準備中」と分かる**形でした。サイドバーには 292 項目が
// 並び、そのうち **60 がこの一覧に入っています**（実測 2026-08-12）——
// 動く 232 と見分けがつきません。担当者は開いて、戻って、また別のを
// 開きます。
//
// 一覧はここにあり、**バナーもサイドバーも同じものを読みます。**
// 写しを持つと、片方だけ増えて「バナーは出るのにサイドバーは普通の
// 顔をしている」画面ができます。

export function matchesRoute(pattern: string, pathname: string): boolean {
  if (!pattern.includes('[')) return pattern === pathname
  const a = pattern.split('/').filter(Boolean)
  const b = pathname.split('/').filter(Boolean)
  const catchAll = a.findIndex(s => s.startsWith('[...'))
  if (catchAll >= 0) {
    return b.length >= catchAll && a.slice(0, catchAll).every((s, i) => s === b[i] || s.startsWith('['))
  }
  if (a.length !== b.length) return false
  return a.every((s, i) => s === b[i] || s.startsWith('['))
}

// Routes whose primary data APIs are not implemented on the server yet
// (verified by probing every static endpoint the frontend references).
// Listed pages show an honest "backend pending" notice instead of silently
// rendering empty or mock data. Remove a route here once its backend ships.
// The nine added last are the ones this comment used to be silent about:
// every apiFetch call on each of those pages names an endpoint with no route
// in server/internal/api at all — 8/8 on /admin/custom-fields, 5/5 on
// /admin/security-budget, and so on. They were reachable from the sidebar with
// nothing to say they were incomplete, so they read as finished features.
//
// /admin/asset-criticality はここから外しました (2026-08-12)。3本とも
// サーバに届きます —— 一覧の `GET /endpoints/criticality` が無かったのを
// 足したためです。**告知は「まだ無い」ことを伝えるためのもので、
// 動いている画面に出し続けると、逆向きの嘘になります。**
//
// /forensics/artifacts も外しました (2026-09-12)。4本とも届きます ——
// **サーバに無かったのは機能ではなく綴りでした。** 画面は
// `/api/v1/forensics/artifacts` と `/forensics/collect` を呼んでいて、
// 実物は `/api/v1/forensics/jobs`（表 `forensics_jobs`・ハンドラ・登録
// すべて既存）です。`/forensics/network` は残しました。
//
// /forensics/network も外しました (2026-12-08、P3-1)。端末が送っている接続と DNS の
// 問い合わせ（events の network・dns）を読む 2 本（/forensics/network/flows・dns）を作った。
// 通信量・パケットの再構成は端末が集めていないので、画面から外した。
//
// /forensics/memory も外しました (#1107)。**上の「残しました」の理由は
// もう当てはまりません。** 当時の画面は `memory_artifacts`（インジェクション
// 検知の記録で、メモリダンプではない）を指していましたが、#1107 で
// `forensics_jobs` の memory_dump に繋ぎ直したので、5 本とも届きます。
// 別の概念を同じ名前で埋めないこと、という趣旨はそのまま生きています ——
// 埋めるのをやめて、正しい方に繋いだ、というのが今の状態です。
//
// /admin/training-analytics と /admin/training-mgmt も外しました (2026-09-12)。
// **サーバに無かったのは機能ではなく、ハンドラの中身でした。** ルートは
// `/admin/training-mgmt` に登録済みで、本体が 501 を返す殻でした ——
// 表 (`training_programs` / `training_enrollments`) は migration 155 で
// 最初から在り、読む側も書く側もいませんでした。★**この形は 404 を
// 数える走査に映りません。** 実装したので、いま両画面とも全部届きます。
//
// /admin/privileged-sessions も外しました (2026-09-14)。4本とも届きます。
// **サーバに無かったのは機能ではなく綴りでした。** 実物は
// `/api/v1/pam/sessions` で、表 (`pam_sessions`、migration 093)・
// ハンドラ・登録が揃い、**本体も本物**でした（DB を実際に引き、501 は
// ゼロ）。つまり **記録はあるのに、画面からは一度も見えていません
// でした。** 旗を残す列だけが無かったので migration 482 で足しています。
//
// 同じ形（告知しているのに届く呼び出しがある）が **15 画面**残って
// います。`/admin/group-policies` は 9/10、`/yara` は 8/10、
// `/admin/oncall` は 7/8 でした（2026-12-16 に再送信を作って 8/8。告知から外した）。
// 下の検査が上限として留めています。
//
// **一度「`/alerts/rules` と `/admin/onboarding` は 1/1 届く」と
// 書きました。間違いでした。** 判定が `apiFetch<{ … }>(…)` の形を
// 1件も見ていなかったので、5本のうち1本しか数えていませんでした
// （実際は 4/5 と 2/3）。**全部届く画面は、いま1つもありません。**
//
// /admin/audit-export was the one a by-prefix scan missed and the per-page
// check in the test caught: /admin/audit does have routes — signed-export,
// events, stats, export — just not the two this page calls
// (/audit/export-history and /admin/audit/archive-config). A prefix with
// routes is not a page with routes.
// tests/lib/backend-pending-coverage.test.ts keeps that from recurring.
// （/admin/audit-export は 2026-12-08 に畳んで /admin/audit へ送った。P3-1）
// （運用・EDR 寄りの 9 画面は 2026-12-09 に畳んだ。呼び先がサーバに 1 本も無く、元になる
//  データも無い。行き先は next.config.js の redirects。P3-1）
export const BACKEND_PENDING_ROUTES = new Set<string>([
  // /admin/agent-performance は P3-1（2026-12-10）で畳み、/agent-health へ送る。端末ごとの CPU・メモリは
  // そちらが /agents と /agents/:id/resources から出している。畳んだ側が足していた毎秒のイベント数・
  // 遅延・CPU の推移・重い処理の一覧は、元になる表がサーバに無かった。
  // ガバナンス・事業系の 20 画面は画面ごと畳んだ (2026-12-07、P3-1)。呼び先がサーバに
  // 1 本も無く（security-dw・security-governance は 501）、EDR の本筋から遠い:
  // arch-review・awareness-campaigns・control-testing・controls-monitoring・cyber-insurance・
  // data-lake・data-viz・marketplace・maturity-model・pag・privacy-assessment・red-team・
  // security-champions・security-dw・security-governance・security-roi・supply-chain・
  // tooling-inventory と compliance の calendar・regulatory-mapping。
  // 古い URL は next.config.js の redirects で近い画面へ送る。
  // /admin/users/[id]/activity は P3-1（2026-12-09）で外した。利用者 1 人を引く口（GET /users/:id、
  // 別テナントは 404）を足し、監査ログ（GET /audit）を user_id で絞れるようにして繋いだ。
  // /admin/behavioral-baseline は P3-1（2026-12-09）で畳んだ。同じ agent_behavioral_baselines を
  // /endpoints/behavioral-baseline が登録済みの経路（/endpoints/baselines）で読み書きしている。
  // 畳んだ側は元データに無い「ユーザー」単位で組まれ、呼び先もサーバに無かった。
  '/admin/compliance-remediation',
  '/admin/deception-technology',
  // /admin/encryption-mgmt は #1121 で外した。5 本とも届く。
  // 以前は covered_endpoints 210 / compliance_rate 96.2 を画面が直書きして
  // いたが、encryption_policies 表から読むようにした。
  // /admin/file-hashes は P3-1 で外した。3 本ともサーバに無く、追加も削除も毎回
  // 失敗していた。拒否は IOC のハッシュ、許可は抑制ルールの file_hash に書く口
  // （ioc/file-hashes）を作った。
  // /admin/custom-fields は P3-1 で外した。8 本ともサーバに無く、保存は毎回失敗して
  // いた。定義と値の表（migration 583）と、アラート詳細・端末詳細の入力欄を作った。
  // /admin/log-forwarding は P3-1 で畳んだ（/settings/siem へ送る）。同じ転送先を
  // 別の形で持つ重複で、サーバの口も無かった。
  // /admin/geo-blocking は P3-1 で外した。サーバに経路が 1 本も無く、保存は毎回
  // 失敗していた。internal/geoblock と /admin/geo-blocking/*（運用者のみ）を作った。
  // `/admin/group-policies` は「一部準備中」へ移しました (2026-08-17)。
  // 10 本中 9 本が届きます —— **「全部無い」と「ほぼ在る」を同じ告知で
  // 出していました。** （この註に経路を引用符で書かないこと ——
  // 判定はこの Set の範囲にある引用符付きの文字列を全部拾います）
  // /admin/migrations は P3-1（2026-12-10）で外した。GET /admin/migrations（運用者のみ）を作り、
  // schema_migrations と api の移行ファイルの置き場を突き合わせて未適用を出す。
  // /admin/supply-chain-risk は #1125 で外した。3 本とも届く。
  // 画面は /supply-chain-risk/* を呼んでいたが、サーバは /supply-chain/* で、
  // 綴りが違うので全部 404 だった。呼び先を直した。
  // 2026-08-12: `GET/PUT /compliance/regulatory` はサーバに handler が
  // ありません。**幻の経路（`cr` が4つの path に束ねられていた）に
  // 隠れて、「API はある」と判定されていました。**
  // 2026-08-12: 唯一の呼び出しが `POST /webhooks/test` で、サーバに
  // あるのは `POST /webhooks/:id/test` です。**型引数を見るように
  // 直すまで、この画面の呼び出しは1本も数えられていませんでした。**
  // 2026-08-12: 4本とも `/api/nta/…` で、サーバにその prefix はありません
  // （ITDR と違って、対応するハンドラ自体がありません）。**`/api/v1` で
  // 始まる宛先しか見ていなかったので、1本も数えられていませんでした。**
  // 2026-08-12: 宛先を直したら、その先が**作り物**でした（DB を1度も
  // 見ずに、実在しないインシデントを 200 で返していました）。サーバを
  // 501 にしたので、画面はここで「準備中」と言います。
  // **あの書き間違いだけが、作り物を画面に出さずに済ませていました。**
  '/admin/itdr',
  // 2026-08-12: ITDR と同じです。DB も外部の購読も見ずに
  // 「2時間前に認証情報の漏洩を検出、調査中」を返していました ——
  // **漏れていない認証情報の失効作業が走ります。** サーバを 501 に
  // したので、画面はここで「準備中」と言います。
  '/admin/drp',
  // 2026-08-12: 作り物を返していた9つを 501 にしました。画面から
  // 呼んでいるのはこの2つだけです（残り7つは呼び出し元がありません）。
  // `/admin/alert-routing` は「234件がこのルートで流れた」を、
  // `/admin/security-assessment` は「外部監査法人Aの診断が完了」を
  // 出していました —— **どちらも報告に使われる形です。**
  // `/admin/alert-routing` は外した (2026-12-07)。ルールの保存・振り分け・
  // ドライランを実装し、8 本とも実体がある（notification/routing.go）。
  '/admin/security-assessment',
  '/admin/nta',
  // /api-docs・/soc/knowledge-base・/soc/shift-manager は画面ごと畳んだ (2026-12-07、P3-1)。
  // 呼び先がサーバに無く、動く同名の画面（/admin/api-docs・/knowledge-base・/soc/shifts）が
  // 別にあった。古い URL は next.config.js の redirects で動く方へ送る。
  // /container-monitoring は畳んだ (2026-12-10、P3-1)。経路は 4/4 届いたが、k8s の収集器が製品に無く表は空だった。
  // /malware-analysis/families も外した (2026-12-08、P3-1)。脅威情報の IOC を ThreatFox の
  // ファミリー名でまとめる 2 本（/malware/families・/malware/families/iocs）を作った。
  // /wireless-security は畳んだ (2026-12-11、P3-1)。無線センサが製品に無く、警報の口（/wireless/alerts）も
  // 表も無かった。ネットワーク・IoT は API の手入力でしか入らない。行き先は next.config.js の redirects。
  // 2026-11-10: 自動ハントとノートブック。**経路は在るが、中身は作り物
  // でした** —— 実行の `POST /threat-hunting/rules/:id/run` は何も走らせずに
  // `{"status":"queued"}`、ノートブックの DELETE は何も消さずに 204、一覧は
  // 常に `[]`。サーバを 501 にしたので、画面はここで「準備中」と言います。
  // 自動ハントは「一部準備中 3/6」から移しました —— 届いていた 3 本も
  // 作り物だったので、**実際に動くものは 0 本**です。ノートブックは
  // このブラウザの中だけにあり、保存も実行もされません。
  '/threat-hunting/automated',
  '/threat-hunting/notebook',
  // `/yara` も「一部準備中」へ (2026-08-17)。8/10 届きます。
])

// Pages that work overall but contain sections whose APIs are pending.
export const PARTIAL_PENDING_ROUTES = new Set<string>([
  '/agents/[id]/processes',  // 1/3 (GET /api/v1/process-rules/agent/:p)
  '/alerts/[id]',  // 3/10 (GET /api/v1/alerts/:p/timeline など)
  '/dashboard',  // 11/19 (soc-metrics / incidents / compliance などの集計タイル)
  '/endpoints/[id]',  // 3/22 (GET /api/v1/agents/:p/process-tree など)
  '/profile',  // 3/12 (GET /api/v1/api-keys など)
  '/login',  // SSO の一覧のみ (GET /api/v1/auth/sso/providers)
  // 2026-08-12: 25 本中 9 本が届きません。**4つのタブが丸ごと**です ——
  // 連絡記録（comms）・エスカレーション・対応者・事後検証。どれも
  // サーバに handler がありません（`incidents` にあるのは notes・
  // comments・timeline・alerts だけです）。
  //
  // **13 ある mutation のうち 11 は、失敗を出す手段を持ちません。**
  // 対応者が連絡記録を書いて保存を押すと、**何も起きません** ——
  // 見えるのは「反応が無い」だけなので、もう一度押します。
  // 2026-12-14 (P3-1): 対応者（レスポンダー）のタブはサーバを作って繋いだ
  // （GET・POST・DELETE /incidents/:id/responders、migration 598）。残るのは
  // 連絡記録・エスカレーション・事後検証の 3 タブ。
  // 2026-12-14 (P3-1): 連絡記録（comms）のタブも繋いだ（GET・POST /incidents/:id/comms、
  // migration 599）。
  // 2026-12-14 (P3-1): エスカレーションのタブも繋いだ（GET・POST /incidents/:id/escalations、
  // migration 600）。相手への通知はしない（記録だけ。画面にもそう書いた）。
  // 2026-12-14 (P3-1): 事後検証（ポストモーテム）のタブも繋いだ（GET・PUT /incidents/:id/post-mortem、
  // migration 601。保存は PUT 1 本の upsert）。
  '/incidents/[id]',
  // '/admin/incidents' は #673 で一覧・詳細・ステータス遷移・相関ルールを
  // すべて実在するルートに結線したため外した。この取り込みでその結線
  // （PATCH /api/v1/incidents/:id/status と相関ルール表）を採ったので、もう
  // 「準備中」ではない。相関ルール表は #674 で correlation_rules テーブル
  // （/api/v1/correlation-engine、発火しないルール）から、実際に評価される
  // 組み込みルール（/api/v1/admin/correlation/builtin-rules）に付け替えた。
  '/admin/cloud-siem',        // クエリ実行タブは実ログ検索エンジン準備中
  // /admin/siem-query-builder も「全部準備中」からここへ移しました (2026-09-15)。
  // **4本中3本は本物です** —— 保存した問い合わせの一覧・保存・削除は
  // 表 `siem_queries` (migration 125) を実際に読み書きします。画面が
  // `/admin/siem-queries` という**存在しない綴り**を呼んでいたので、
  // 残っていた問い合わせが一度も見えていませんでした。
  //
  // ★**実行だけは 503 です。** 上の `/admin/cloud-siem` と同じ理由で、
  // 実ログ検索エンジンがありません。**問い合わせを作って保存はできる
  // のに、走らせられない**ので「全部届く」ではありません。
  '/admin/siem-query-builder',
  '/admin/incident-patterns', // 分析実行(相関エンジン)は準備中

  // ── 2026-08-17: 9割以上届く2画面を「全部準備中」から移しました ──
  //
  // **「全部無い」と「ほぼ在る」を同じ告知で出していました。** 告知は
  // 正しくても、利用者は動く機能を避けます —— 空の画面と結果は同じです。
  // 2026-12-07（P3-1）: 2 つとも全部届くようになったので外した。
  //   /admin/group-policies  残っていた 1 本はグループ一覧の綴り違い（/agent-groups → /groups）
  //   /yara                  10/10。別名 /yara に本体と同じ門（プラン・admin）を張った

  // /admin/auto-response は P3-1（2026-12-10）で畳み、/admin/auto-remediation へ送る。保存したルール
  // （auto_response_rules）を実行する処理がどこにも無く（ListEnabled・CreateExecution はストアの外から
  // 呼ばれていない）、届かない 1 本はテスト実行（/:id/test）だった。警報で動くのは自動修復（remediation.Engine）。

  // ── 2026-08-17: 一部だけ届かない 38 画面 ──
  //
  // **これまで見ていたのは「全部死んでいる画面」だけでした。** 一部
  // だけ死んでいる画面は、動く区画があるぶん見分けにくい形です ——
  // 押しても何も起きないボタンが1つ混ざっていても、画面全体は動いて
  // 見えます。目的は**どのボタンが何も起こさないか**を見せることです。
  //
  // 宛先を作る判断とは別です（`docs/判断待ちの一覧.md`）。作った画面は
  // ここから外してください —— `backend-pending-coverage.test.ts` が
  // 「一部だけ届かない画面」を **0 で留めています**。
  // /admin/ai-triage は 2/11 → 1/11 (2026-12-17、P3-1)。承認・却下（PATCH …/results/:id）を作った。
  // 残る 1 本は再訓練（POST …/train）—— 規則エンジンで動いていて、訓練するモデルが無い。
  '/admin/ai-triage',                 // 1/11
  // /admin/bas は外した (2026-12-10、P3-1)。届かなかった 1 本は有効/無効の切り替え（POST …/:id/toggle）で、
  // 既にある更新（PUT /admin/bas/scenarios/:id の is_active）へ向け直した。実行（/runs）は 501 のままで、
  // 画面は「未提供」と出す（実行の仕組みが無いことはサーバの 501 が言う）。
  // /admin/compliance-auto は外した (2026-12-14、P3-1)。端末の一覧（GET /compliance/auto/agents）をサーバに足した。
  // 報告の項目名（controls）と評価済みの台数（agent_count）も、サーバの名前に合わせた（どちらも以前は読めていなかった）。
  // /admin/container-security は畳んだ (2026-12-10、P3-1)。イメージ・実行時イベントの表に書く処理が無く、
  // スキャンは状態を scanning にするだけ、ポリシーは誰も読んでいなかった。
  '/admin/deception',                 // 経路は 6/6。罠の発火はシミュレートでしか記録されない
  // /admin/edr-policies は P3-1（2026-12-10）で畳み、/admin/policies へ送る。保存したポリシー（edr_policies）を
  // 読むのは画面の API だけで、端末へ配る処理は agent_policies を読む。割り当ての一覧は GET /:id に吸われて
  // 404、解除は経路が無かった。
  // /admin/enrollment は畳んだ（P3-1、2026-12-10。REST の登録申請をサーバで閉じたので、
  // 承認待ちの一覧も承認ルールも元が無い）。next.config.js で /agents/deploy へ送る。
  '/admin/integrations/elastic',      // 経路は 5/5。転送は SIEM 転送の設定で行う（この画面の設定は使われない）
  '/admin/integrations/sentinel',     // 経路は 4/4。転送は SIEM 転送の設定で行う（この画面の設定は使われない）
  // /admin/integrations/soar は外した (2026-12-11、P3-1)。履歴は GET /soar/tickets（incidents の起票記録）から読む。
  // ★**この画面は今まで一覧に出ていませんでした。API を 1 本も呼んで
  // いなかったからです** —— 接続テストも同期も、待って固定値を返すだけの
  // 実装で、`同期完了: エージェント 24件, アラート 156件` の 24 と 156 は
  // 固定値でした。捏造をやめて実際に呼ぶようにしたところ、
  // `GET /ingest/wazuh/status` は在り `POST /ingest/wazuh/sync` は無い、
  // という実態が出ました。**告知の一覧も、捏造によって短く保たれていました。**
  // 端末一覧は作り物の 5 台（「EDRに追加」は画面の中で印を変えるだけ）だったので
  // 外し、`wazuh_agents` の実数と端末一覧へのリンクに替えました。残りは接続設定。
  '/admin/integrations/wazuh',        // 経路は 2/2 届く。接続設定（URL・認証情報）が画面の中だけ
  // ★**この画面は直前に「全部届く」として告知から外されたばかりです** (3/3)。
  // テスト実行が**1 ステップも実行せず**「全Nステップが正常に実行されました」
  // と出していたので、呼び出しが 3 本しか無かったためです。実際に呼ぶように
  // したところ `POST /admin/playbooks/:id/test` が無いと分かり、4 本中 1 本が
  // 届かなくなりました。**外した判断が間違っていたのではなく、外した時点の
  // 3/3 が捏造込みの数字でした。**
  '/admin/playbook-builder',          // テスト実行と手順の編集が NotImplementedNote
  // /admin/log-sources は外した (2026-12-14、P3-1)。届かなかった有効/無効（PATCH /admin/log-sources/:id）と
  // トークンの再発行（POST /:id/regenerate-token）をサーバに足した。
  // /admin/network-analysis は外した (2026-12-10、P3-1)。届かなかった 1 本はポート集計の綴り違い（/ports → /port-analysis）。
  // ついでに、届いていた上位接続・ビーコンも包み（connections / candidates）を開けずに黙って 0 件だったのを直した。
  '/admin/network-topology',          // 1/3
  '/admin/patch-management',          // 1/7
  '/admin/playbooks',                 // 1/6
  // /admin/siem-integration は外した (2026-12-14、P3-1)。届かなかった有効/無効の切り替え
  // （PUT /admin/siem/configs/:id/toggle）をサーバに足した。全置き換えの PUT /configs/:id へは向けない（API キーが消える）。
  // その後 2026-12-18 に画面ごと /settings/siem へ畳んだ（P3）。siem_configs を読んで送る処理が無かった。
  // /admin/users は外した (2026-12-14、P3-1)。ロックとパスワード変更の強制に続き、詳細パネルの
  // GET /admin/users/:id/detail をサーバに足した（セッション・API キー・監査の実在する表から数える）。
  // /admin/version は畳んだ (2026-12-10、P3-1)。/admin/system-updates へ送る。
  // /agent-health・/agents/[id]/config は外した (2026-12-11、P3-1)。CPU・メモリは一覧（GET /agents）から、
  // 設定は GET /agents/:id/effective-config から読む（設定の画面は読み取りのみ）。
  '/dark-web',                        // 経路は 7/7。検出結果を書き込む収集元が無く、常に空
  '/endpoints/batch',                 // 1/3
  '/endpoints/bulk',                  // 1/4
  // /endpoints/tags は 2026-12-07（P3-1）に外した。7/7 届く（タグ定義の表は migration 524）
  '/fim',                             // 1/10
  // /endpoints/[id]/performance・/groups/[id]/policy・/threat-modeling/advanced は畳んだ (2026-12-11、P3-1)。
  // 性能の推移は保存する経路が無く、グループの割り当ては /admin/policies と重複し、高度な脅威モデルは
  // 保存先（表・API）が無かった。どれもサイドバーにもリンクにも無い孤立した画面だった（advanced を除く）。
  '/playbooks/[id]',                  // 1/3
  // /reports/security-ops は畳んだ (2026-12-11、P3-1)。/reports/ops-report へ送る。
  '/soc/tickets',                     // 1/8
  // /vulnerabilities は外した (2026-12-16、P3-1)。チケット作成の POST /soar/tickets を作った
  // （設定済みの連携先で起票する。連携先が無ければ 409 で、起票したふりをしない）。

  // ── 2026-12-05: 照合で「告知が実態と合わない」と分かった分（P3-1）──
  //
  // 108 件を 1 件ずつ、呼び出し → 経路 → ハンドラの中身まで読んで突き合わせた。
  // 「全部準備中」にあったが**大半が動いている** 5 画面をここへ移した:
  //
  //   /admin/webhooks               届かないのは統計（GET /admin/webhooks/stats）だけ
  //   /admin/mfa-management         届かないのはポリシーの保存（PUT /admin/mfa-settings）だけ
  //   /admin/oncall                 横断の履歴は統合ごとの /:id/events から集めるよう直した。
  //                                 再送信（/events/:id/resend）だけが無い
  //   /soc/shifts                   シフトごとの統計の経路が無い（開始時の数だけ出す）
  //   /admin/user-behavior-analytics  利用者一覧の綴りを /ueba/users に直した。
  //                                 傾向・ヒートマップはサーバが返さない
  //
  // 同じ照合で、**すでに全部が動いている**画面を告知から外した:
  //   全部準備中から  /admin/onboarding（7/7 届く）・/admin/dark-web（/dark-web への案内だけの頁）
  //   一部準備中から  /admin/backups・/admin/feature-flags・/admin/identity・
  //                   /software/diff・/suppressions（どれも全経路が実装済み）
  // /admin/webhooks は外した (2026-12-11、P3-1)。集計の GET /admin/webhooks/stats を作った。
  // /admin/oncall は外した (2026-12-16、P3-1)。再送信 POST /admin/oncall/events/:eventId/resend を作った。
  // 送信の失敗を一度も記録していなかった（必ず status='sent'）ので、再送のボタン自体が出ていなかった。
  '/admin/mfa-management',
  '/soc/shifts',
  '/admin/user-behavior-analytics',
])

/**
 * 動的セグメントを含む経路も照合できるようにします。
 *
 * usePathname() が返すのは /admin/users/abc123/activity のような実際の
 * パスなので、Set の完全一致では [id] を含むページには一生当たりません。
 * このリストは長らく静的な経路だけで、当たらないことに気づく機会が
 * ありませんでした。[id] は1区間、[...slug] は残り全部に対応します。
 */


/** その path が「バックエンドまるごと準備中」か。 */
export function isBackendPending(pathname: string): boolean {
  return announcesPending(BACKEND_PENDING_ROUTES, pathname)
}

/** その path が「一部の機能だけ準備中」か。 */
export function isPartiallyPending(pathname: string): boolean {
  return !isBackendPending(pathname) && announcesPending(PARTIAL_PENDING_ROUTES, pathname)
}

export function announcesPending(routes: Set<string>, pathname: string): boolean {
  if (routes.has(pathname)) return true
  for (const r of routes) if (matchesRoute(r, pathname)) return true
  return false
}
