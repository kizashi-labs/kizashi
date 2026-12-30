'use client'

import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

// 台帳 P4-21: 「保存した」と「端末に届く」を画面で分ける。
//
// GET /api/v1/yara-rules/publish-state は、いまの有効なルールから組んだ版
// （current）と、配布の口が実際に配っている版（published）を返す。版は
// edr-cli rules publish と同じ規則で計算するので、公開した直後は一致する。
//
// ★読めなかったときに「未公開の変更なし」と出さない（台帳 P4-23 の
// 読み落とし）。分からないものは「分かりません」と言う。
//
// queryKey を ['yara-rules', …] の下に置くので、ルールを保存・切り替え・
// 削除したときの invalidate で自動的に読み直される。

// 端末ごとに申告された適用済みの版（台帳 P4-21 の残り 1）。
// rule_bundle_version が空なら申告が無い（申告しない古い版の端末か、
// まだ一式を持っていない端末）。
export interface AgentRuleBundleVersion {
  agent_id: string
  hostname: string
  status: string
  agent_version: string
  last_seen: string | null
  rule_bundle_version: string
  rule_bundle_reported_at: string | null
}

export interface RuleBundlePublishStateResponse {
  // 古いサーバは返さない。無ければ「分からない」として扱う。
  agents?: AgentRuleBundleVersion[]
  agents_known?: boolean
  // 上限で切る前の台数。agents の行数より多ければ、一覧は一部。
  agents_total?: number
  current_version: string
  rule_count: number
  published_version: string
  published_rule_count: number
  published_known: boolean
  has_unpublished_changes: boolean
}

const short = (v: string) => (v ? v.slice(0, 8) : '')

export function describePublishState(s: RuleBundlePublishStateResponse): {
  tone: 'ok' | 'pending' | 'unknown'
  text: string
} {
  if (!s.published_known) {
    return { tone: 'unknown', text: '端末に配っている版を確かめられません（配布の口がこのサーバに結線されていません）。' }
  }
  if (!s.published_version) {
    if (s.rule_count === 0) {
      return { tone: 'unknown', text: '有効なルールがなく、公開された一式もありません。' }
    }
    return {
      tone: 'pending',
      text: `端末に配っている一式がありません（未公開か、置いた一式が検証に通っていません）。有効なルール ${s.rule_count} 本は、edr-cli rules publish で公開するまで端末に届きません。`,
    }
  }
  if (s.rule_count === 0) {
    // 公開した後に全部無効にした。0 本の一式は端末が受け取らないので、
    // 公開し直しても外れない（#2286 のレビュー）。「公開済み」とは言わない。
    return {
      tone: 'pending',
      text: `有効なルールは 0 本ですが、端末は版 ${short(s.published_version)}（${s.published_rule_count} 本）を使い続けています。0 本の一式は端末が受け取らないため、公開し直してもルールは外れません。`,
    }
  }
  if (s.has_unpublished_changes) {
    return {
      tone: 'pending',
      text: `未公開の変更があります。端末に配っているのは版 ${short(s.published_version)}（${s.published_rule_count} 本）で、いまの有効なルール（版 ${short(s.current_version)}、${s.rule_count} 本）は edr-cli rules publish で公開するまで届きません。`,
    }
  }
  return {
    tone: 'ok',
    text: `公開済みです。端末に配っている版 ${short(s.published_version)}（${s.published_rule_count} 本）は、いまの有効なルールと同じです。`,
  }
}

export interface AgentVersionSummary {
  known: boolean
  matching: number
  differing: AgentRuleBundleVersion[]
  // 前は申告していたのに、いまは申告が止まっている端末（下の isStaleReport）。
  stale: AgentRuleBundleVersion[]
  unreported: AgentRuleBundleVersion[]
  text: string
}

// 端末は一式を持っているあいだ、ハートビート（30 秒）ごとに適用版を申告する。
// サーバは空の申告で前の値を消さないので、**控えが壊れて一式を失った端末も
// 前の版を名乗ったまま残る**（#2507 のレビュー指摘）。最終通信より申告の
// 時刻がこれだけ古ければ、その版を「いま適用している」証拠とは数えない。
export const STALE_REPORT_MS = 10 * 60 * 1000

export function isStaleReport(a: AgentRuleBundleVersion): boolean {
  if (!a.rule_bundle_version || !a.rule_bundle_reported_at || !a.last_seen) return false
  const seen = Date.parse(a.last_seen)
  const reported = Date.parse(a.rule_bundle_reported_at)
  if (Number.isNaN(seen) || Number.isNaN(reported)) return false
  return seen - reported > STALE_REPORT_MS
}

// 公開中の版と端末ごとの適用版を突き合わせる。
//
// ★読めなかった（agents_known=false）ときに「0 台」や「全台届いていない」と
// 言わない（台帳 P4-23 の読み落とし）。申告が無い端末も「届いていない」とは
// 言わない —— 申告しない古い版の端末かもしれない。
export function summarizeAgentVersions(s: RuleBundlePublishStateResponse): AgentVersionSummary {
  const empty = { matching: 0, differing: [], stale: [], unreported: [] }
  if (!s.agents_known || !s.agents) {
    return { known: false, ...empty, text: '端末ごとの適用版を読めませんでした（どの端末に届いたかは分かりません）。' }
  }
  if (s.agents.length === 0) {
    return { known: true, ...empty, text: '登録されている端末がありません。' }
  }
  const unreported = s.agents.filter((a) => !a.rule_bundle_version)
  const stale = s.agents.filter((a) => isStaleReport(a))
  const reported = s.agents.filter((a) => a.rule_bundle_version && !isStaleReport(a))
  // ★一覧が上限で切られていたら、内訳を全台の数として言わない。
  const total = s.agents_total ?? s.agents.length
  const partial =
    total > s.agents.length ? `（全 ${total} 台のうち先頭 ${s.agents.length} 台の内訳。残りは数えていません）` : ''
  const staleText =
    stale.length > 0 ? ` ／ 申告が止まっている: ${stale.length} 台（前の申告の後に一式を失ったかもしれない）` : ''
  if (!s.published_version) {
    return {
      known: true,
      matching: 0,
      differing: reported,
      stale,
      unreported,
      text: `公開中の一式が無いため比べられません。適用版を申告した端末 ${reported.length} 台、申告の無い端末 ${unreported.length} 台${staleText}。${partial}`,
    }
  }
  const matching = reported.filter((a) => a.rule_bundle_version === s.published_version).length
  const differing = reported.filter((a) => a.rule_bundle_version !== s.published_version)
  const parts = [`公開中の版 ${short(s.published_version)} を適用済み: ${matching} 台`]
  if (differing.length > 0) parts.push(`別の版のまま: ${differing.length} 台`)
  if (stale.length > 0) parts.push(`申告が止まっている: ${stale.length} 台（前の申告の後に一式を失ったかもしれない）`)
  if (unreported.length > 0) parts.push(`適用版の申告なし: ${unreported.length} 台（申告しない古い版の端末か、まだ一式を持っていない端末）`)
  return { known: true, matching, differing, stale, unreported, text: `端末: ${parts.join(' ／ ')}。${partial}` }
}

const fmtTime = (t: string | null) => (t ? new Date(t).toLocaleString('ja-JP') : '—')

function AgentVersionTable({ rows, published }: { rows: AgentRuleBundleVersion[]; published: string }) {
  if (rows.length === 0) return null
  return (
    <table className="mt-1 text-xs text-[#a9b8cf]" data-testid="rule-bundle-agent-versions">
      <thead>
        <tr className="text-[#7d92b0]">
          <th className="pr-4 text-left font-normal">端末</th>
          <th className="pr-4 text-left font-normal">agent</th>
          <th className="pr-4 text-left font-normal">適用版</th>
          <th className="pr-4 text-left font-normal">申告の時刻</th>
          <th className="text-left font-normal">最終通信</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((a) => (
          <tr key={a.agent_id}>
            <td className="pr-4">{a.hostname || a.agent_id}</td>
            <td className="pr-4">{a.agent_version || '—'}</td>
            <td className={`pr-4 font-mono ${a.rule_bundle_version && a.rule_bundle_version !== published ? 'text-yellow-400' : ''}`}>
              {a.rule_bundle_version ? short(a.rule_bundle_version) : '申告なし'}
            </td>
            <td className="pr-4">{fmtTime(a.rule_bundle_reported_at)}</td>
            <td>{fmtTime(a.last_seen)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export function RuleBundlePublishState() {
  const { data, isLoading, isError } = useQuery<RuleBundlePublishStateResponse>({
    queryKey: ['yara-rules', 'publish-state'],
    queryFn: () => apiFetch<RuleBundlePublishStateResponse>('/api/v1/yara-rules/publish-state'),
  })
  if (isLoading) return null
  if (isError || !data) {
    return (
      <p className="text-[#7d92b0] text-xs mt-1" data-testid="rule-bundle-publish-state">
        公開の状態を読めませんでした（端末に届いているかは分かりません）。
      </p>
    )
  }
  const { tone, text } = describePublishState(data)
  const color = tone === 'pending' ? 'text-yellow-400' : tone === 'ok' ? 'text-emerald-400' : 'text-[#7d92b0]'
  const fleet = summarizeAgentVersions(data)
  const fleetColor = !fleet.known
    ? 'text-[#7d92b0]'
    : fleet.differing.length > 0 || fleet.stale.length > 0
      ? 'text-yellow-400'
      : 'text-[#a9b8cf]'
  return (
    <div>
      <p className={`${color} text-xs mt-1`} data-testid="rule-bundle-publish-state">
        {text}
      </p>
      <p className={`${fleetColor} text-xs mt-1`} data-testid="rule-bundle-fleet-state">
        {fleet.text}
      </p>
      {/* 食い違う端末と申告の無い端末だけを並べる（一致した端末は台数だけ）。 */}
      <AgentVersionTable
        rows={[...fleet.differing, ...fleet.stale, ...fleet.unreported]}
        published={data.published_version}
      />
    </div>
  )
}
