'use client'

import { useRouter } from 'next/navigation'
import { SIGNUP_PATH, SIGNUP_TRIAL_DAYS } from '@/lib/signup'
import { useContact } from '@/lib/useContact'
import { Shield, Activity, Eye, Lock, Zap, Globe, Check, ArrowRight, Server, Users, BarChart3, AlertTriangle } from 'lucide-react'

// ── Feature cards data ──────────────────────────────────────────
const FEATURES = [
  {
    icon: Eye,
    title: 'リアルタイム脅威検知',
    description: 'Sigma / YARA ルールと、プロセス・ネットワーク・ファイルの行動ルールでエンドポイントのイベントを評価し、アラートにします。',
  },
  {
    icon: Activity,
    title: 'UEBA & 異常検知',
    description: 'ユーザー・エンドポイントの普段の振る舞いを記録し、そこから外れた動きに点数を付けて知らせます。',
  },
  {
    icon: Zap,
    title: 'AI によるアラート調査',
    description: 'Claude によるアラートの分析と調査メモの作成で、調査の手間を減らします（Professional 以上。管理者が外部送信に同意した場合のみ動作します）。',
  },
  {
    icon: Lock,
    title: 'エンドポイントの対応',
    description: '端末のネットワーク隔離、プロセスの強制終了、ファイルの検疫、リモートでのコマンド実行（ライブレスポンス）を管理画面から行えます。',
  },
  {
    icon: Globe,
    title: '脅威インテリジェンス',
    description: 'アラートへの MITRE ATT&CK の技術 ID の付与と、公開の脅威情報フィードからの IOC の自動取り込みを行います。',
  },
  {
    icon: BarChart3,
    title: 'コンプライアンスの簡易スコア',
    description: 'SOC 2・PCI DSS・NIST CSF・ISO 27001 の一部の管理策を、本製品の稼働状況から点数化して表示します（Enterprise。監査の証跡として使えるレポートではありません）。',
  },
]

// ── Stats ───────────────────────────────────────────────────────
// 製品の事実だけを並べる。検知精度・処理能力・レイテンシのような数字は、
// 第三者の評価か公開した測定方法が無い限り出さない（以前は「検知精度 99.9%」
// 「<1ms」「10M+ イベント/日」を根拠なく載せていた。2026-12-14 に削除）。
const STATS = [
  { value: 'Windows / Linux / macOS', label: '対応 OS' },
  { value: 'Sigma / YARA', label: '検知ルールの形式' },
  { value: 'MITRE ATT&CK', label: '検知の対応付け' },
  { value: '日本語', label: '画面・ドキュメント・サポート' },
]

// ── Pricing plans ───────────────────────────────────────────────
// 価格・台数は docs/料金プラン.md の表に合わせる（以前はどの資料とも合わない
// 固定額と台数を載せ、Enterprise に「SLA 99.99%保証」「専任セキュリティ
// エンジニア」を並べていた）。サポートと稼働率の約束は docs/legal/SLA.md が正。
const PLANS = [
  {
    name: 'Starter',
    price: '¥1,000',
    period: '/台・月',
    description: '30〜199台の組織向けの基本的なEDR機能',
    features: [
      'エンドポイント 30〜199台（10台刻み）',
      'Windows / Linux / macOS エージェント',
      '脅威検知・アラート管理・UEBA',
      '隔離・強制終了・検疫・ライブレスポンス',
      'MDM（モバイル管理）',
      'メールサポート（平日 9:00〜17:00）',
    ],
    cta: 'trial',
    highlighted: false,
  },
  {
    name: 'Professional',
    price: '¥2,800',
    period: '/台・月',
    description: '本格的なセキュリティ運用に必要な機能',
    features: [
      'エンドポイント 200〜999台',
      'Starter の全機能',
      'AI によるアラート調査',
      '脅威ハンティング・カスタム YARA ルール',
      '自動対応プレイブック',
      'SIEM への送出（Syslog・Splunk HEC 等）',
      'メールサポート（平日 9:00〜17:00・優先応答）',
    ],
    cta: 'trial',
    highlighted: false,
  },
  {
    name: 'Enterprise',
    price: '個別見積',
    period: '',
    description: '1,000台以上の組織向け',
    features: [
      'エンドポイント 1,000台以上',
      'Professional の全機能',
      'オンプレミス展開',
      'API キー・チケット起票（Jira / ServiceNow）',
      'コンプライアンスの簡易スコア',
      'メールサポート（平日 9:00〜17:00・優先応答）',
    ],
    cta: 'contact',
    highlighted: false,
  },
]

const CTA_CLASS = 'block w-full py-3 rounded-xl font-semibold text-sm text-center text-white transition-colors'

export default function LandingPage() {
  const router = useRouter()
  const { salesEmail } = useContact()
  // 公開版に申し込みの画面は無い。その場合は無料トライアルの案内ごと出さない。
  const startTrial = SIGNUP_PATH ? () => router.push(SIGNUP_PATH!) : null

  return (
    <div className="min-h-screen bg-[#060d1a] text-white overflow-x-hidden">
      {/* ── Navigation ─────────────────────────────────────────── */}
      <nav className="sticky top-0 z-50 border-b border-[#1e2d42]/80 backdrop-blur-md bg-[#060d1a]/90">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 bg-[#e8002d] rounded-lg flex items-center justify-center shrink-0">
              <span className="text-white font-bold text-sm">N</span>
            </div>
            <span className="text-lg font-bold text-white tracking-tight">Kizashi</span>
          </div>
          <div className="hidden md:flex items-center gap-8 text-sm text-[#7d92b0]">
            <a href="#features" className="hover:text-white transition-colors">機能</a>
            <a href="#stats" className="hover:text-white transition-colors">概要</a>
            <a href="#pricing" className="hover:text-white transition-colors">料金</a>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={() => router.push('/login')}
              className="text-sm text-[#7d92b0] hover:text-white transition-colors px-4 py-2"
            >
              ログイン
            </button>
            {startTrial && (
              <button
                onClick={startTrial}
                className="text-sm bg-[#e8002d] hover:bg-[#c4001f] text-white px-4 py-2 rounded-lg font-semibold transition-colors"
              >
                無料トライアル
              </button>
            )}
          </div>
        </div>
      </nav>

      {/* ── Hero ───────────────────────────────────────────────── */}
      <section className="relative pt-24 pb-32 px-6 overflow-hidden">
        {/* Background glow */}
        <div className="absolute inset-0 pointer-events-none">
          <div className="absolute top-0 left-1/2 -translate-x-1/2 w-[800px] h-[600px] bg-[#e8002d]/5 rounded-full blur-[120px]" />
          <div className="absolute top-20 left-1/4 w-[400px] h-[400px] bg-blue-500/5 rounded-full blur-[100px]" />
        </div>

        <div className="relative max-w-5xl mx-auto text-center">
          {/* Badge */}
          <div className="inline-flex items-center gap-2 bg-[#e8002d]/10 border border-[#e8002d]/30 text-[#e8002d] text-xs font-semibold px-3 py-1.5 rounded-full mb-8">
            <span className="w-1.5 h-1.5 bg-[#e8002d] rounded-full animate-pulse" />
            エンドポイント検知・対応（EDR）プラットフォーム
          </div>

          <h1 className="text-5xl md:text-7xl font-bold text-white leading-tight mb-6 tracking-tight">
            脅威を<span className="text-[#e8002d]">検知</span>し、<br />
            即座に<span className="text-[#e8002d]">対応</span>する
          </h1>

          <p className="text-xl text-[#7d92b0] max-w-2xl mx-auto mb-10 leading-relaxed">
            Kizashiは、検知ルールと AI による分析を組み合わせたEDRプラットフォームです。
            リアルタイムの脅威検知からインシデント対応まで、
            ひとつの画面で行えます。
          </p>

          <div className="flex flex-col sm:flex-row gap-4 justify-center">
            <button
              onClick={startTrial ?? (() => router.push('/login'))}
              className="inline-flex items-center justify-center gap-2 bg-[#e8002d] hover:bg-[#c4001f] text-white px-8 py-4 rounded-xl font-bold text-base transition-all hover:scale-105 shadow-lg shadow-[#e8002d]/20"
            >
              {startTrial ? `${SIGNUP_TRIAL_DAYS}日間無料トライアル` : 'ログイン'}
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>

          {startTrial && (
            <p className="text-xs text-[#7d92b0] mt-6">
              カードの登録が必要です。{SIGNUP_TRIAL_DAYS}日間の無料期間が終わると、自動で課金が始まります。
            </p>
          )}
        </div>

        {/* Dashboard preview */}
        <div className="relative max-w-5xl mx-auto mt-16">
          <div className="bg-[#0a1628] border border-[#1e2d42] rounded-2xl overflow-hidden shadow-2xl">
            {/* Mock browser bar */}
            <div className="flex items-center gap-2 px-4 py-3 bg-[#060d1a] border-b border-[#1e2d42]">
              <div className="flex gap-1.5">
                <div className="w-3 h-3 bg-[#ff5f57] rounded-full" />
                <div className="w-3 h-3 bg-[#ffbd2e] rounded-full" />
                <div className="w-3 h-3 bg-[#28c840] rounded-full" />
              </div>
              <div className="flex-1 bg-[#0d1829] rounded-md px-3 py-1 text-xs text-[#3d5068] text-center">
                kizashi.example.com/dashboard
              </div>
            </div>
            {/* Mock dashboard content（画面のイメージ。数字は架空） */}
            <div className="p-6 grid grid-cols-2 md:grid-cols-4 gap-4">
              {[
                { label: 'アクティブアラート', value: '24', color: '#e8002d', icon: AlertTriangle },
                { label: 'オンラインエンドポイント', value: '1,247', color: '#22c55e', icon: Server },
                { label: '本日の検知', value: '156', color: '#3b82f6', icon: Eye },
                { label: '対応済みインシデント', value: '98.2%', color: '#f59e0b', icon: Users },
              ].map(({ label, value, color, icon: Icon }) => (
                <div key={label} className="bg-[#060d1a] rounded-xl p-4 border border-[#1e2d42]">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs text-[#3d5068]">{label}</span>
                    <Icon className="w-4 h-4" style={{ color }} />
                  </div>
                  <div className="text-2xl font-bold" style={{ color }}>{value}</div>
                </div>
              ))}
            </div>
            <div className="px-6 pb-6">
              <div className="bg-[#060d1a] rounded-xl border border-[#1e2d42] p-4">
                <div className="flex items-center justify-between mb-3">
                  <span className="text-xs font-semibold text-[#7d92b0]">最近のアラート</span>
                  <span className="text-xs text-[#e8002d]">リアルタイム</span>
                </div>
                {[
                  { rule: 'Ransomware - ファイル暗号化活動検知', host: 'WIN-SERVER-01', severity: 'critical', time: '今すぐ' },
                  { rule: 'Lateral Movement - PSExec実行', host: 'WORKSTATION-42', severity: 'high', time: '2分前' },
                  { rule: 'Credential Dumping - LSASS Access', host: 'DC-PRIMARY', severity: 'high', time: '5分前' },
                ].map((alert, i) => (
                  <div key={i} className="flex items-center gap-3 py-2 border-t border-[#1e2d42] first:border-0">
                    <div className={`w-2 h-2 rounded-full shrink-0 ${alert.severity === 'critical' ? 'bg-[#e8002d] animate-pulse' : 'bg-orange-500'}`} />
                    <div className="flex-1 min-w-0">
                      <p className="text-xs text-[#e2e8f4] truncate">{alert.rule}</p>
                      <p className="text-[10px] text-[#3d5068]">{alert.host}</p>
                    </div>
                    <span className="text-[10px] text-[#3d5068] shrink-0">{alert.time}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <p className="text-xs text-[#3d5068] text-center mt-3">※ 画面はイメージです。表示している数値は架空のものです。</p>
        </div>
      </section>

      {/* ── Stats ──────────────────────────────────────────────── */}
      <section id="stats" className="py-16 border-y border-[#1e2d42] bg-[#060d1a]">
        <div className="max-w-5xl mx-auto px-6">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-8">
            {STATS.map(({ value, label }) => (
              <div key={label} className="text-center">
                <div className="text-4xl font-bold text-white mb-2">{value}</div>
                <div className="text-sm text-[#7d92b0]">{label}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── Features ───────────────────────────────────────────── */}
      <section id="features" className="py-24 px-6">
        <div className="max-w-5xl mx-auto">
          <div className="text-center mb-16">
            <h2 className="text-4xl font-bold text-white mb-4">主な機能</h2>
            <p className="text-lg text-[#7d92b0] max-w-2xl mx-auto">
              検知・調査・対応に必要な機能を、ひとつのプラットフォームにまとめました。
            </p>
          </div>
          <div className="grid md:grid-cols-3 gap-6">
            {FEATURES.map(({ icon: Icon, title, description }) => (
              <div
                key={title}
                className="bg-[#0a1628] border border-[#1e2d42] rounded-xl p-6 hover:border-[#e8002d]/30 transition-colors group"
              >
                <div className="w-10 h-10 bg-[#e8002d]/10 rounded-lg flex items-center justify-center mb-4 group-hover:bg-[#e8002d]/20 transition-colors">
                  <Icon className="w-5 h-5 text-[#e8002d]" />
                </div>
                <h3 className="text-base font-semibold text-white mb-2">{title}</h3>
                <p className="text-sm text-[#7d92b0] leading-relaxed">{description}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── Pricing ─────────────────────────────────────────────── */}
      <section id="pricing" className="py-24 px-6 bg-[#060d1a]">
        <div className="max-w-5xl mx-auto">
          <div className="text-center mb-16">
            <h2 className="text-4xl font-bold text-white mb-4">シンプルな料金プラン</h2>
            <p className="text-lg text-[#7d92b0]">価格は税別です。5〜45台向けの Lite（¥500/台・月）もあります。詳しくはお問い合わせください。</p>
          </div>
          <div className="grid md:grid-cols-3 gap-6">
            {PLANS.map(({ name, price, period, description, features, cta, highlighted }) => (
              <div
                key={name}
                className={`relative rounded-2xl border p-8 flex flex-col ${
                  highlighted
                    ? 'bg-[#0d1829] border-[#e8002d] shadow-lg shadow-[#e8002d]/10'
                    : 'bg-[#0a1628] border-[#1e2d42]'
                }`}
              >
                <div className="mb-6">
                  <h3 className="text-lg font-bold text-white mb-1">{name}</h3>
                  <p className="text-sm text-[#7d92b0] mb-4">{description}</p>
                  <div className="flex items-baseline gap-1">
                    <span className="text-3xl font-bold text-white">{price}</span>
                    <span className="text-sm text-[#7d92b0]">{period}</span>
                  </div>
                </div>
                <ul className="space-y-3 flex-1 mb-8">
                  {features.map(f => (
                    <li key={f} className="flex items-start gap-2 text-sm text-[#7d92b0]">
                      <Check className="w-4 h-4 text-[#22c55e] shrink-0 mt-0.5" />
                      {f}
                    </li>
                  ))}
                </ul>
                {cta === 'trial' && startTrial && (
                  <button onClick={startTrial} className={`${CTA_CLASS} ${highlighted ? 'bg-[#e8002d] hover:bg-[#c4001f]' : 'bg-[#1e2d42] hover:bg-[#243650]'}`}>
                    無料トライアル開始
                  </button>
                )}
                {cta === 'contact' && (salesEmail ? (
                  <a href={`mailto:${salesEmail}`} className={`${CTA_CLASS} bg-[#1e2d42] hover:bg-[#243650]`}>
                    お問い合わせ
                  </a>
                ) : (
                  <p className="py-3 text-center text-sm text-[#7d92b0]">営業窓口へお問い合わせください</p>
                ))}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ── CTA ─────────────────────────────────────────────────── */}
      {startTrial && (
        <section className="py-24 px-6 bg-[#060d1a] border-t border-[#1e2d42]">
          <div className="max-w-3xl mx-auto text-center">
            <h2 className="text-4xl font-bold text-white mb-4">今すぐセキュリティを強化する</h2>
            <p className="text-lg text-[#7d92b0] mb-10">
              {SIGNUP_TRIAL_DAYS}日間の無料トライアルで、Kizashi をお試しください。
            </p>
            <button
              onClick={startTrial}
              className="inline-flex items-center gap-2 bg-[#e8002d] hover:bg-[#c4001f] text-white px-10 py-4 rounded-xl font-bold text-base transition-all hover:scale-105 shadow-lg shadow-[#e8002d]/20"
            >
              無料トライアルを開始する
              <ArrowRight className="w-5 h-5" />
            </button>
          </div>
        </section>
      )}

      {/* ── Footer ──────────────────────────────────────────────── */}
      <footer className="border-t border-[#1e2d42] py-10 px-6">
        <div className="max-w-5xl mx-auto flex flex-col md:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="w-6 h-6 bg-[#e8002d] rounded-sm flex items-center justify-center">
              <span className="text-white font-bold text-xs">N</span>
            </div>
            <span className="text-sm font-semibold text-white">Kizashi</span>
          </div>
          <p className="text-xs text-[#3d5068]">
            © 2026 Kizashi. All rights reserved.
          </p>
          <div className="flex items-center gap-6 text-xs text-[#3d5068]">
            <a href="/privacy" className="hover:text-[#7d92b0] transition-colors">プライバシーポリシー</a>
            <a href="/terms" className="hover:text-[#7d92b0] transition-colors">利用規約</a>
          </div>
        </div>
      </footer>
    </div>
  )
}
