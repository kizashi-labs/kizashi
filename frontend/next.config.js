/** @type {import('next').NextConfig} */

// Content-Security-Policy はここでは出さない。要求ごとの nonce が要るので
// proxy.ts が出す（script-src から 'unsafe-inline' を外すため）。ここで固定の
// CSP も出すと、ブラウザは 2 つの CSP を両方満たすものだけを通す ——
// next.config の headers() は proxy より先に付くので、両方が応答に載る。

const securityHeaders = [
  { key: 'X-DNS-Prefetch-Control', value: 'on' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains; preload' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=(), payment=()' },
]

const nextConfig = {
  output: 'standalone',
  compress: true,
  poweredByHeader: false,
  reactStrictMode: true,
  // 下の rewrites が Go の API へ中継するときの上限。リバースプロキシを置かず
  // フロントへ直接つなぐ構成だけが通る（Caddy / nginx は /api/ を API へ直接渡す）。
  // 既定の 10MB・30 秒だと、設定バックアップの復元（同梱の YARA ルールを含めて
  // 13.5MB・約 16 秒）が途中で切られて必ず失敗していた（実測 2026-12-29）。
  experimental: {
    // サーバの上限（handlers.MaxConfigBackupBytes の 50MB）より少し上。ここで切ると
    // サーバには欠けた本文が届き、「大きすぎる」と答えられない。
    proxyClientMaxBodySize: '51mb',
    // nginx の /api/ の proxy_read_timeout と同じ 60 秒（全経路に効く）。
    proxyTimeout: 60_000,
  },
  // CI だけ、next build の中の型検査を飛ばす。CI は同じジョブでビルドの**前**に
  // `npx next typegen && npx tsc --noEmit` を回しているので（.github/workflows/
  // ci.yml frontend-build の Type check）、同じ tsconfig を 2 回検査していた
  // （ビルド内 75 秒 + tsc 68 秒、2026-10-14 実測）。typegen がビルドと同じ
  // .next/types（ページの型を検める validator.ts を含む）を作るので、tsc の
  // 検査範囲はビルド内の検査以上。
  // **この変数は CI の Build ステップ以外で立てないこと** —— 本番の Docker
  // ビルド（frontend/Dockerfile）では型検査が働く。
  typescript: {
    ignoreBuildErrors: process.env.EDR_CI_TYPECHECKED === '1',
  },
  // optimizeFonts は Next.js 15 で廃止された（自動フォント最適化そのものが
  // 組み込みになり、無効化オプションが無くなった）。このプロジェクトは
  // next/font を使わず globals.css の --font-inter でシステムフォント
  // スタックを指定しているので、いずれにせよ最適化対象が無い。
  images: {
    // 画像最適化を切っている。理由はライセンスにある。
    //
    // Next の画像最適化は sharp を使い、sharp のネイティブビルド
    // (@img/sharp-*) は "Apache-2.0 AND LGPL-3.0-or-later" —— libvips が
    // LGPL であるため。LGPL は自社ソースの開示までは求めないが、本文の同梱と
    // 「利用者が差し替え・再リンクできること」を要求する。出荷物にコピーレフトを
    // 一切入れないという方針（scripts/gen_notice.py のゲート）と両立しない。
    //
    // このアプリは next/image を 1 箇所も使っていないので、最適化は
    // 実際には一度も動いていない。使っていないもののために継続的な義務を
    // 負う理由が無いため、明示的に切って sharp ごと外す。
    // 実際の除去は frontend/Dockerfile の deps 段で行う。
    //
    // next/image を使いたくなったら、ここと Dockerfile と
    // scripts/gen_notice.py の NOT_SHIPPED を三点セットで見直すこと。
    unoptimized: true,
    // unoptimized: true のもとでは参照されないが、最適化を戻したときに
    // 必要になるので残す。
    remotePatterns: [
      { protocol: 'https', hostname: 'avatars.githubusercontent.com' },
      { protocol: 'https', hostname: 'lh3.googleusercontent.com' },
      { protocol: 'https', hostname: 'cdn.jsdelivr.net' },
    ],
  },
  async headers() {
    return [
      {
        source: '/(.*)',
        headers: securityHeaders,
      },
    ]
  },
  // 畳んだ重複画面（台帳 P3-1、2026-12-07）。どれも呼び先がサーバに無く、
  // 動く同名の画面が別にあった。古い URL は動く方へ送る。
  async redirects() {
    return [
      { source: '/api-docs', destination: '/admin/api-docs', permanent: true },
      { source: '/soc/knowledge-base', destination: '/knowledge-base', permanent: true },
      { source: '/soc/shift-manager', destination: '/soc/shifts', permanent: true },
      // 脅威フィード分析（台帳 P3-5）。データを入れる側が無く常に空なので畳んだ。
      { source: '/admin/feed-analytics', destination: '/threat-intel', permanent: true },
      // ガバナンス・事業系の 20 画面（P3-1）。呼び先がサーバに 1 本も無かった。
      // 動く近い画面があればそこへ、無ければコンプライアンスかダッシュボードへ送る。
      { source: '/admin/supply-chain', destination: '/admin/supply-chain-risk', permanent: true },
      { source: '/admin/pag', destination: '/admin/privileged-sessions', permanent: true },
      { source: '/compliance/calendar', destination: '/compliance', permanent: true },
      { source: '/compliance/regulatory-mapping', destination: '/compliance', permanent: true },
      { source: '/admin/maturity-model', destination: '/compliance', permanent: true },
      { source: '/admin/control-testing', destination: '/compliance', permanent: true },
      { source: '/admin/controls-monitoring', destination: '/compliance', permanent: true },
      { source: '/admin/privacy-assessment', destination: '/compliance', permanent: true },
      { source: '/admin/security-governance', destination: '/compliance', permanent: true },
      { source: '/admin/arch-review', destination: '/dashboard', permanent: true },
      { source: '/admin/awareness-campaigns', destination: '/dashboard', permanent: true },
      { source: '/admin/cyber-insurance', destination: '/dashboard', permanent: true },
      { source: '/admin/data-lake', destination: '/dashboard', permanent: true },
      { source: '/admin/data-viz', destination: '/dashboard', permanent: true },
      { source: '/admin/marketplace', destination: '/dashboard', permanent: true },
      { source: '/admin/red-team', destination: '/dashboard', permanent: true },
      { source: '/admin/security-champions', destination: '/dashboard', permanent: true },
      { source: '/admin/security-dw', destination: '/dashboard', permanent: true },
      { source: '/admin/security-roi', destination: '/dashboard', permanent: true },
      { source: '/admin/tooling-inventory', destination: '/dashboard', permanent: true },
      // ログ転送設定（P3-1）。/settings/siem と同じ転送先を別の形で持ち、転送が読まない項目
      // （イベント種別・バッチ・Elastic の pipeline・Sentinel の旧 Data Collector の鍵）を
      // 並べていた。サーバの口も無かった。実際に転送する siem_targets を扱う画面へ送る。
      { source: '/admin/log-forwarding', destination: '/settings/siem', permanent: true },
      // /admin/audit-export は /admin/audit の書き出しと重複していた（呼び先 3 本はサーバに無い）。P3-1、2026-12-08
      { source: '/admin/audit-export', destination: '/admin/audit', permanent: true },
      // 運用・EDR 寄りの 9 画面（P3-1、2026-12-09）。呼び先がサーバに 1 本も無く、元になる表も無い。
      // 同じ目的で動いている画面へ送る。
      { source: '/soc/analytics', destination: '/soc/metrics', permanent: true },
      { source: '/alerts/correlation-v2', destination: '/admin/correlation-rules', permanent: true },
      { source: '/admin/zero-day', destination: '/vulnerabilities/intelligence', permanent: true },
      { source: '/admin/behavioral-baseline', destination: '/endpoints/behavioral-baseline', permanent: true },
      { source: '/admin/agent-performance', destination: '/agent-health', permanent: true },
      // 自動対応ルール（P3-1、2026-12-10）。保存したルールを実行する処理がどこにも無かった。
      // 警報で動くのは自動修復（remediation.Engine）で、それを扱うのが /admin/auto-remediation。
      { source: '/admin/auto-response', destination: '/admin/auto-remediation', permanent: true },
      // コンテナの 2 画面（P3-1、2026-12-10）。どちらもデータを入れる側が無く、代わりに動く画面も無い。
      // 端末のコンテナ文脈（container_id・特権・ホストネットワーク）は agent → cloudruntime の経路で別に動いている。
      { source: '/admin/container-security', destination: '/dashboard', permanent: true },
      { source: '/container-monitoring', destination: '/dashboard', permanent: true },
      // バージョン管理（P3-1、2026-12-10）。部品の版の表は画面に書いた固定値で、更新の確認はサーバに無い口へ送り、
      // 失敗しても「最新です」と出していた。現在の版と更新の確認・承認はシステム更新の画面が実物で行う。
      { source: '/admin/version', destination: '/admin/system-updates', permanent: true },
      // EDR ポリシー管理（P3-1、2026-12-10）。edr_policies を読むのは画面の API だけで、端末へは届いていなかった。
      // 端末へ届くのは agent_policies（/admin/policies）。
      { source: '/admin/edr-policies', destination: '/admin/policies', permanent: true },
      { source: '/admin/runbook', destination: '/knowledge-base', permanent: true },
      // 呼び先がサーバに無かった 6 画面（P3-1、2026-12-11、利用者の判断）。データを入れる側か保存先が無い。
      // 無線（センサが製品に無い）・業界比較（外部の比較値が無い）・インシデント費用（入力源が無い）は
      // 代わりの画面が無いので一覧へ。残りは同じ目的で動く画面へ送る。
      { source: '/wireless-security', destination: '/dashboard', permanent: true },
      { source: '/reports/benchmark', destination: '/reports', permanent: true },
      { source: '/reports/incident-cost', destination: '/reports', permanent: true },
      { source: '/threat-modeling/advanced', destination: '/threat-modeling', permanent: true },
      { source: '/endpoints/:id/performance', destination: '/endpoints/:id', permanent: true },
      { source: '/groups/:id/policy', destination: '/admin/policies', permanent: true },
      // セキュリティ運用レポート（P3-1、2026-12-11）。読む口（GET /reports/security-ops）も配信予約の口も
      // サーバに無く、同じ目的の /reports/ops-report（GET /reports/ops-report）と /reports/schedules が動いている。
      { source: '/reports/security-ops', destination: '/reports/ops-report', permanent: true },
      { source: '/admin/observability', destination: '/admin/system-status', permanent: true },
      // SIEM 統合（P3、2026-12-18）。保存先の siem_configs を読んで送る処理が無く、送るのは接続テストだけだった。
      // アラートを実際に送るのは /settings/siem（siem_targets → siem.Forwarder）。
      { source: '/admin/siem-integration', destination: '/settings/siem', permanent: true },
      { source: '/assets/dependencies', destination: '/asset-discovery', permanent: true },
      { source: '/assets/lifecycle', destination: '/asset-discovery', permanent: true },
      { source: '/admin/webhook-tester', destination: '/settings/notifications', permanent: true },
      { source: '/admin/webhook-schemas', destination: '/settings/notifications', permanent: true },
      // 登録承認の画面（P3-1、2026-12-10）。承認待ちの一覧も承認ルールも、元になる REST の登録申請を
      // サーバで閉じた（テナントを跨いで自動承認していた。#2377 とその続き）。端末は登録トークンで
      // 登録され、承認は要らないので、トークンを発行する配布画面へ送る。
      { source: '/admin/enrollment', destination: '/agents/deploy', permanent: true },
    ]
  },
  async rewrites() {
    const apiUrl = process.env.API_URL || 'http://localhost:8080'
    return [
      {
        source: '/api/v1/:path*',
        destination: `${apiUrl}/api/v1/:path*`,
      },
      {
        source: '/ws/:path*',
        destination: `${apiUrl}/ws/:path*`,
      },
      {
        source: '/health',
        destination: `${apiUrl}/health`,
      },
      // TAXII 2.1（/admin/taxii が呼ぶ /taxii2/・/taxii2/api1/collections/）。
      // /api/ の外にあるので、これが無いと Next の 404 になっていた。
      // ★サーバの経路は末尾の / つき（TAXII 2.1 の仕様）。Next は末尾の / を 308 で
      // 外してから rewrites を読むので、転送先で / を付け直す。付けないと gin の 301
      // （/ を付ける）と Next の 308（/ を外す）が往復する。
      {
        source: '/taxii2',
        destination: `${apiUrl}/taxii2/`,
      },
      {
        source: '/taxii2/:path+',
        destination: `${apiUrl}/taxii2/:path+/`,
      },
    ]
  },
}

module.exports = nextConfig
