// **サーバが「未実装」と答える機能を、画面の側でも1箇所で決めます。**
//
// サーバの 16 のハンドラは、以前は乱数や作り物を本物として返していました。
// それを 501（一部は 503）で「未実装」と答えるように直しましたが、
// **画面からは普通の機能として入れてしまう**状態が残っていました（2026-12-05）:
//
//   - SOAR の「成功率 0%」「今日の実行 0」—— 実行履歴は 501 なので、
//     数えているのは「取れなかった」です。0 は事実ではありません
//   - BAS の「平均検知率 0%」と「シミュレーションは安全な隔離環境で
//     実行されます」—— 実行する仕組みがサーバにありません
//   - パターン分析の結果を緑のチェックで出す —— 中身は 503 の文言です
//   - リスクスコアの「全エンティティのスコアを更新しています」—— 3 秒の
//     演出で、サーバは何もしていません
//
// ここに載っている機能は、**入口（サイドバー・コマンドパレット・
// ダッシュボードの部品一覧）に出さず**、画面に残る操作は「未提供」と書いて
// 押させません。USE_MOCK やデモでも同じです —— この一覧は USE_MOCK を
// 見ません。**作り物で埋めた画面を見せるのが、ここで止めたいことだからです。**
//
// ★**ページもコードも消していません。** 実装が入ったら、その機能の項目を
// ここから消してください。`<Unoffered>` は元の操作をそのまま出すようになり、
// 画面全体の機能はレイアウトのゲートを素通りします。
// `tests/lib/unavailable-features.test.ts` が次の 3 つを留めます:
//
//   1. サーバで 501 / 503「未実装・準備中」を返す経路が、ここに載っていること
//      （載っていない未実装は、画面が普通の機能として呼んでしまう）
//   2. ここに載せた経路が、まだ未実装であること（直ったのに「未提供」と
//      言い続けるのは、逆向きの嘘です）
//   3. 載せた経路を呼ぶ画面が、入口に出ていない／操作を「未提供」と書いていること

export interface UnavailableFeature {
  /** 画面に出す機能名。 */
  label: string
  /** 何が足りないか。サーバの 501 の文言と同じことを、画面の言葉で。 */
  missing: string
  /**
   * `page`   画面まるごと中身が無い。入口から外し、直接来たら案内だけを出す。
   * `action` 画面の他の部分は動く。この操作・区画だけを「未提供」と書いて出さない。
   */
  scope: 'page' | 'action'
  /**
   * サーバでこの機能を受け持ち、未実装と答える経路（gin の綴り、`/api/v1` 抜き）。
   * 呼ぶ画面の綴りがサーバと違って 404 になっているものは、ここではなく
   * `pages` に載せ、`lib/backend-pending.ts` 側で数えています。
   */
  endpoints: string[]
  /**
   * 経路が種類（`:type` など）によって動いたり動かなかったりするとき、未提供に
   * なる呼び方だけ（`METHOD /具体的なパス`）。省くと `endpoints` の全部が未提供。
   */
  calledAs?: string[]
  /** この機能を出していた画面（app router の綴り）。呼ぶ画面が無ければ空。 */
  pages: string[]
}

export const UNAVAILABLE_FEATURES = {
  // ── 画面まるごと中身が無いもの ──────────────────────────────────────
  itdr: {
    label: 'ID 脅威検知（ITDR）',
    missing: 'ID プロバイダのログを取り込む経路と、それを検知する仕組みがありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/itdr/incidents', 'GET /admin/itdr/risky-users', 'GET /admin/itdr/rules',
      'POST /admin/itdr/rules', 'GET /admin/itdr/stats',
    ],
    pages: ['/admin/itdr'],
  },
  drp: {
    label: 'デジタルリスク保護（DRP）',
    missing: '外部の漏洩情報・なりすましドメインを集める購読先がありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/drp', 'POST /admin/drp', 'GET /admin/drp/findings',
      'PUT /admin/drp/findings/:id', 'GET /admin/drp/stats',
    ],
    pages: ['/admin/drp'],
  },
  'security-assessment': {
    label: 'セキュリティ診断',
    missing: '診断を記録する表と、診断を実施する仕組みがありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/security-assessment', 'POST /admin/security-assessment',
      'GET /admin/security-assessment/:id', 'PUT /admin/security-assessment/:id',
      'GET /admin/security-assessment/stats',
    ],
    pages: ['/admin/security-assessment'],
  },
  'security-dw': {
    label: 'セキュリティデータウェアハウス',
    missing: '集計用のデータセットと、それに問い合わせる実行系がありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/security-dw', 'POST /admin/security-dw/query',
      'GET /admin/security-dw/query/:id', 'GET /admin/security-dw/stats',
    ],
    pages: [], // 画面は畳んだ (2026-12-07、P3-1)。経路はサーバに残り 501 を返す
  },
  'security-governance': {
    label: 'セキュリティガバナンス',
    missing: 'ポリシーと例外承認を保存する表がありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/governance', 'POST /admin/governance', 'PUT /admin/governance/:id',
      'GET /admin/governance/exceptions', 'POST /admin/governance/exceptions/:id/approve',
      'GET /admin/governance/dashboard',
    ],
    pages: [], // 画面は畳んだ (2026-12-07、P3-1)。経路はサーバに残り 501 を返す
  },
  'compliance-remediation': {
    label: 'コンプライアンスの自動是正',
    missing: '是正ルールを実行して設定を直す仕組みがありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/compliance-remediation/rules', 'POST /admin/compliance-remediation/rules',
      'GET /admin/compliance-remediation/executions',
      'POST /admin/compliance-remediation/executions/:id/approve',
      'GET /admin/compliance-remediation/dashboard',
    ],
    pages: ['/admin/compliance-remediation'],
  },
  // 台帳 P3-5（2026-12-07）。同期は取りに行かずに更新時刻だけを書き換えていたので 501 にした。
  // 画面（/admin/feed-analytics）はデータを入れる側が無く常に空なので畳んだ。
  'feed-sync': {
    label: '脅威フィードの同期',
    missing: 'フィードを取りに行って品質を集計する仕組みがありません。',
    scope: 'action',
    endpoints: ['POST /admin/feed-analytics/:id/sync', 'POST /admin/feed-analytics/sync-all'],
    pages: [],
  },
  'automation-triggers': {
    label: '自動化トリガー',
    missing: 'トリガーを保存して発火させる仕組みがありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/automation-enhanced', 'POST /admin/automation-enhanced',
      'GET /admin/automation-enhanced/runs', 'GET /admin/automation-enhanced/stats',
    ],
    pages: [],
  },
  'workflow-orchestration': {
    label: 'ワークフローのオーケストレーション',
    missing: 'ワークフローを実行するエンジンがありません。',
    scope: 'page',
    endpoints: [
      'GET /admin/orchestration/workflows', 'POST /admin/orchestration/workflows/:id/execute',
      'GET /admin/orchestration/executions/:id', 'GET /admin/orchestration/stats',
    ],
    pages: [],
  },

  // ── 画面は動き、操作・区画だけ中身が無いもの ───────────────────────
  // AWS はスキャンできる（POST /cloud/scan は provider=aws で 202）。
  // 同じ経路が provider=azure|gcp では 501 なので、経路はこちらに載せ、
  // 画面は Azure・GCP の区画でだけ包む。
  'cspm-scan-non-aws': {
    label: 'CSPM スキャン（AWS 以外）',
    missing: 'Azure・GCP のスキャナがありません（AWS だけ実装されています）。',
    scope: 'action',
    endpoints: ['POST /admin/cspm-enhanced/accounts/:id/scan', 'POST /cloud/scan'],
    pages: ['/cloud-security'],
  },
  'cloud-connection-test': {
    label: 'クラウド接続テスト',
    missing: 'クラウド SDK の呼び出しが組み込まれていないため、接続できるかを確かめられません。',
    scope: 'action',
    endpoints: ['POST /cloud/integrations/:id/test'],
    pages: ['/settings/cloud'],
  },
  'yara-match': {
    label: 'YARA ルールの照合テスト',
    missing: 'このビルドには照合エンジン（libyara）が入っていません。',
    scope: 'action',
    endpoints: ['POST /yara-rules/:id/test', 'POST /yara/:id/test'],
    pages: ['/yara', '/admin/yara-rules'],
  },
  // 2026-12-08: scan-request は yara_scan_jobs に行を書いて 201 を返すだけで、
  // その表を処理するワーカーが無かった（頼んだスキャンは永遠に pending）。
  // 結果表 yara_scan_results へ書く経路も無く、ルールごとの検出件数は常に 0 だった。
  // 端末ごとのスキャン（POST /agents/:id/scan）は動くので、そちらを案内する。
  // 2026-12-21: 作成は packet_captures に pending の行を書いて 201 を返すだけで、
  // その行を拾う者が無かった（agent に収集器も、取得を指示するコマンドも、pcap を
  // 上げる口も無い）。いまサーバは作成を 501 で断る（負債台帳 P5-53）。
  // 一覧・キャンセル・削除は動くので、画面は残して開始だけを未提供にする。
  'packet-capture': {
    label: 'パケットキャプチャの取得',
    missing: '端末でパケットを取る収集器、取得を指示するコマンド、取ったファイルをサーバへ上げる口がありません。' +
      '以前に作られた要求は取得されないまま残っているので、キャンセルか削除してください。',
    scope: 'action',
    endpoints: ['POST /packet-captures'],
    pages: ['/network-captures'],
  },
  'yara-scan-job': {
    label: 'YARA スキャンジョブ（全エージェント）',
    missing: 'スキャンジョブを処理してエージェントへ届ける仕組みと、結果を記録する経路がありません。' +
      '端末ごとのスキャンは、エンドポイントの詳細画面から実行できます。',
    scope: 'action',
    endpoints: ['POST /yara-rules/scan-request', 'GET /yara-rules/:id/results'],
    pages: ['/yara'],
  },
  'siem-query': {
    label: 'SIEM クエリの実行',
    missing: '実ログを検索するバックエンドがありません。クエリの作成・保存はできます。',
    scope: 'action',
    endpoints: ['POST /admin/cloud-siem/queries/execute'],
    pages: ['/admin/siem-query-builder', '/admin/cloud-siem'],
  },
  'incident-pattern-analysis': {
    label: 'パターン分析の実行',
    missing: 'パターンの条件をインシデントに突き合わせる相関エンジンがありません。パターンの登録はできます。',
    scope: 'action',
    endpoints: ['POST /admin/incident-patterns/analyze'],
    pages: ['/admin/incident-patterns'],
  },
  'risk-recalc': {
    label: 'リスクスコアの再計算',
    missing: 'スコアを算出し直す処理がありません。表示しているのは保存済みのスコアです。',
    scope: 'action',
    endpoints: ['POST /admin/risk-scoring/recalculate'],
    pages: ['/admin/risk-scoring'],
  },
  'alert-geoip': {
    label: '攻撃元の国別分布',
    missing: 'アラートに国コードを付ける GeoIP の付与がありません。',
    scope: 'action',
    endpoints: ['GET /alerts/geo-stats'],
    pages: ['/dashboard'],
  },
  'soar-execution': {
    label: 'SOAR ワークフローの実行',
    missing: 'ワークフローを実際に走らせる実行系がありません。ワークフローの作成・有効化はできます。',
    scope: 'action',
    endpoints: [
      'POST /soar/workflows/:id/trigger', 'GET /soar/executions',
      'GET /soar/executions/:id', 'GET /soar/stats',
    ],
    pages: ['/admin/soar'],
  },
  // 2026-12-22: 実行は run_count を 1 増やして 200「Workflow triggered」と答えるだけで、
  // アクションを行う者がいなかった。画面のテスト実行も通信せずに成功と出していた。
  'automation-workflow-run': {
    label: '自動化ワークフローの実行',
    missing: 'ワークフローを実際に走らせる実行系がありません。ワークフローの作成・編集はできます。',
    scope: 'action',
    endpoints: ['POST /admin/automation/workflows/:id/run'],
    pages: ['/admin/automation'],
  },
  'bas-run': {
    label: 'BAS シミュレーションの実行',
    missing: '攻撃シナリオを実行する仕組みがありません。シナリオの登録はできます。',
    scope: 'action',
    endpoints: [
      'GET /admin/bas/runs', 'POST /admin/bas/runs', 'GET /admin/bas/runs/:id',
      'POST /admin/bas/runs/:id/cancel', 'GET /admin/bas/stats',
    ],
    pages: ['/admin/bas'],
  },
  'forensics-automation-run': {
    label: 'フォレンジック自動収集の実行',
    missing: '収集ジョブを端末で走らせる仕組みがありません。ジョブの一覧は読めます。',
    scope: 'action',
    endpoints: [
      'POST /admin/forensics-automation/jobs/:id/start',
      'GET /admin/forensics-automation/jobs/:id/evidence',
    ],
    pages: [],
  },

  'attack-surface-scan': {
    label: '攻撃対象領域のスキャン',
    missing: '対象に接続して資産を探す仕組みがありません。',
    scope: 'action',
    endpoints: ['POST /admin/attack-surface/scans'],
    pages: ['/admin/attack-surface'],
  },
  // ── サーバに経路そのものが無いもの（endpoints は空） ─────────────────
  // 501 を返す経路すら無く、画面が処理をしたふり・作り物の値で区画を埋めていた（2026-12-08）。
  'dns-domain-enrichment': {
    label: 'ドメインの WHOIS・関連 IOC',
    missing: 'ドメインの登録情報（WHOIS）と、そのドメインに関連する IOC を引く仕組みがありません。',
    scope: 'action',
    endpoints: [],
    pages: ['/dns-security'],
  },
  'dns-domain-block': {
    label: 'DNS のブロック・除外の登録',
    missing: 'ドメインを登録する・脅威フィードから取り込む・除外する受け口がなく、登録済みのドメインも' +
      '端末の通信の遮断には使われていません。この一覧に載せても通信は止まりません。',
    scope: 'action',
    endpoints: [],
    pages: ['/dns-security'],
  },
  'war-room-collaboration': {
    label: '作戦室のチャット・タスク・証拠の保管',
    missing: '書いた内容を保存して他の担当者に見せる仕組みがありません。判断や対応の記録は、' +
      '「経過」のノートに残すと、インシデントの詳細画面からも見られます。',
    scope: 'action',
    endpoints: [],
    pages: ['/incidents/war-room'],
  },
  'tip-platform-connection': {
    label: 'MISP・OpenCTI などのプラットフォームとの接続',
    missing: 'プラットフォームに繋いで双方向に同期する仕組みがなく、接続テスト・同期の設定・' +
      '競合したときの優先順位も選べません。取り込めるのは脅威フィードの IOC だけです。',
    scope: 'action',
    endpoints: ['POST /admin/tip-integrations/:id/sync'],
    pages: ['/admin/tip-integration'],
  },
  'url-sandbox-detonation': {
    label: 'URL のサンドボックス解析',
    missing: 'URL を実際に開いて、リダイレクトの経路・スクリーンショット・証明書・外部レピュテーションを' +
      '取る仕組みがありません。記録しているのは URL と判定だけです。',
    scope: 'action',
    endpoints: [],
    pages: ['/email-security'],
  },
  'ztna-policy-enforcement': {
    label: 'ZTNA ポリシーの作成・編集',
    missing: 'ポリシーに照らして接続を許可・拒否する仕組みがありません。ポリシーを作っても通信は変わりません。',
    scope: 'action',
    endpoints: [],
    pages: ['/admin/ztna'],
  },
  'nta-rule-evaluation': {
    label: 'NTA ルールの作成',
    missing: '通信をこのルールと照合する仕組みがありません。ルールを作っても検知は増えません。',
    scope: 'action',
    endpoints: [],
    pages: ['/admin/nta'],
  },
  'scorecard-comparison': {
    label: 'セキュリティスコアカードの期間比較',
    missing: '月ごとのスコアを保存して比べる仕組みがありません。',
    scope: 'page',
    // サーバに経路が無い。`GET /reports/:id` に当たって 404 になる。
    endpoints: [],
    pages: ['/reports/security-scorecard'],
  },
} as const satisfies Record<string, UnavailableFeature>

export type UnavailableFeatureKey = keyof typeof UNAVAILABLE_FEATURES

/**
 * その機能が未提供なら中身を、提供されていれば undefined を返します。
 *
 * 引数が `string` なのはわざとです。実装が入って項目を消したとき、呼んでいる
 * 画面は型エラーにならず、**元の操作をそのまま出す**側に倒れます。消し忘れた
 * 呼び出しは `unavailable-features.test.ts` が「載っていない名前」として出します。
 */
export function unavailableFeature(key: string): UnavailableFeature | undefined {
  return (UNAVAILABLE_FEATURES as Record<string, UnavailableFeature>)[key]
}

/** 画面まるごと中身が無い機能の、その画面（入口から外すもの）。 */
export function hiddenFeatureFor(pathname: string): UnavailableFeature | undefined {
  const p = pathname.replace(/\/+$/, '') || '/'
  for (const f of Object.values(UNAVAILABLE_FEATURES) as UnavailableFeature[]) {
    if (f.scope === 'page' && f.pages.includes(p)) return f
  }
  return undefined
}

/** サイドバー・コマンドパレットなどの入口に出してよいか。 */
export function isHiddenFromNav(href: string): boolean {
  return hiddenFeatureFor(href.split(/[?#]/)[0]) !== undefined
}
