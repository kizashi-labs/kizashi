'use client'

import { useState, useEffect, useCallback, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useCanWrite, useAuth } from '@/lib/auth'
import {
  BarChart, Bar, Cell, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
  PieChart, Pie, Legend,
} from 'recharts'
import { apiFetch, apiFetchList } from '@/lib/api'
import { alertAggregatePath, unresolvedByLevel, UNRESOLVED_STATUSES, type AlertAggregate } from '@/lib/alertAggregate'
import { killChainCounts, type KillChainStageRow } from '@/lib/killChainStats'
import {
  LayoutDashboard, GripVertical, Settings2, RefreshCw,
  EyeOff, BarChart2, AlertTriangle, Server, Shield,
  X, Plus, RotateCcw, ShieldCheck, Rss, TrendingUp,
  Bookmark, Search, FileText, Crosshair, Inbox,
} from 'lucide-react'
import Link from 'next/link'

import { inEdition, type EditionFeature } from '@/lib/edition'
import { PageDataUnavailable } from '@/components/PageDataUnavailable'
import { PageSaveFailed } from '@/components/PageSaveFailed'
import { Unoffered, isUnoffered } from '@/components/Unoffered'

// ── Types ────────────────────────────────────────────────────────

type WidgetType =
  | 'alert_summary'
  | 'agent_status'
  | 'incident_list'
  | 'compliance_score'
  | 'severity_chart'
  | 'quick_stats'
  | 'alert_trend'
  | 'top_endpoints'
  | 'detection_rate'
  | 'agent_stats'
  | 'recent_alerts'
  | 'active_incidents'
  | 'security_score'
  | 'threat_feeds'
  | 'nist_score'
  | 'active_incidents_count'
  | 'ai_insight'
  | 'watchlist_hits'
  | 'quick_actions'
  | 'threat_map'
  | 'kill_chain'
  | 'ioc_hits'
  | 'alert_heatmap'
  | 'soc_queue_summary'

interface WidgetPosition { x: number; y: number; w: number; h: number }
interface WidgetDef {
  id: string
  type: WidgetType
  position: WidgetPosition
  visible: boolean
}

interface AlertItem {
  id: string
  title: string
  severity: number | string
  status: string
  created_at: string
}

/**
 * 端末の台数。一覧の 1 ページを数えず、状態ごとの `total` から作る。
 * `total` は 30 日以上未確認（inactive）と削除済みを含まない —— サーバの
 * agentstatus.Gone と同じ母数で、戻ってこない端末がオンライン率を下げ続けない。
 */
interface AgentCounts {
  total: number
  online: number
  offline: number
  /** 隔離中・エラーなど */
  other: number
}

interface IncidentItem {
  id: string
  title: string
  severity: number | string
  status: string
}

/** 一覧 API の応答のうち、件数に使う部分。 */
interface ListPage<T> { data?: T[]; total?: number }

/**
 * 一覧の応答から総数を読む。欄が無ければ失敗にする —— 0 や配列の長さで埋めると、
 * 読めなかったことが「0 件」や「5 件」に見える。
 */
function totalOf(res: ListPage<unknown>): number {
  if (typeof res?.total !== 'number') throw new Error('応答に total がありません')
  return res.total
}

async function fetchAgentCounts(): Promise<AgentCounts> {
  const [all, online, offline, inactive] = (await Promise.all([
    apiFetch<ListPage<unknown>>('/api/v1/agents?per_page=1'),
    apiFetch<ListPage<unknown>>('/api/v1/agents?per_page=1&status=online'),
    apiFetch<ListPage<unknown>>('/api/v1/agents?per_page=1&status=offline'),
    apiFetch<ListPage<unknown>>('/api/v1/agents?per_page=1&status=inactive'),
  ])).map(totalOf)
  // 4 本は同時刻の値ではないので、合計は内訳から作って必ず一致させる。
  const other = Math.max(0, all - online - offline - inactive)
  return { total: online + offline + other, online, offline, other }
}

/** 未対応インシデント。items は新しい順の先頭だけなので、件数は total を使う。 */
interface OpenIncidents { items: IncidentItem[]; total: number }

async function fetchOpenIncidents(): Promise<OpenIncidents> {
  // 200 はサーバの per_page の上限。Critical の件数を数えるために広めに取る。
  const res = await apiFetch<ListPage<IncidentItem>>('/api/v1/incidents?status=open&per_page=200')
  return { items: res.data ?? [], total: totalOf(res) }
}

/** 未解決（新規・調査中）のアラート。全期間。 */
interface UnresolvedAlerts { total: number; critical: number }

/**
 * 未解決の件数と Critical の内数を、同じ集計から出す。
 *
 * **期間で切らない。** 以前は SOC 指標（直近 7 日に発生したもの）の件数を断りなく
 * 「未対応アラート」と出していて、古い未解決が消えていた。検証環境の実測
 * （2026-12-30）では未解決 174 件・うち Critical 16 件が、123 件・0 件に見えていた。
 */
async function fetchUnresolvedAlerts(): Promise<UnresolvedAlerts> {
  // 集計 API の status は 1 つずつしか受けない。
  const levels = await Promise.all(UNRESOLVED_STATUSES.map(async status =>
    unresolvedByLevel(await apiFetch<AlertAggregate>(alertAggregatePath({ status })))))
  return levels.reduce<UnresolvedAlerts>((acc, l) => ({
    total: acc.total + l.critical + l.high + l.medium + l.low,
    critical: acc.critical + l.critical,
  }), { total: 0, critical: 0 })
}

function useUnresolvedAlerts() {
  return useQuery<UnresolvedAlerts>({
    queryKey: ['dashboard-unresolved-alerts'],
    queryFn: fetchUnresolvedAlerts,
    refetchInterval: 60_000,
    retry: false,
  })
}

/** 一覧として見せる件数。 */
const LIST_ROWS = 5

interface ComplianceScore {
  agent_id: string
  score: number
  framework: string
}

interface AlertTrendDay {
  date: string
  count: number
  critical_count: number
}

interface TopEndpoint {
  agent_id: string
  hostname: string
  alert_count: number
  last_alert: string
}

interface DetectionRate {
  // 人が解決した割合。仕組みが閉じたもの（端末の復帰・放置で閉じたもの）は
  // auto_closed_* に分けて返る。重複排除で統合した写しは母数に入らない。
  resolution_rate: number
  auto_closed_7d?: number
  auto_closed_rate?: number
  avg_resolution_hours: number
}

// ── Widget ID constants (for localStorage) ───────────────────────

const ALL_WIDGET_IDS: string[] = [
  'quick_stats',
  'alert_summary',
  'agent_status',
  'incident_list',
  'compliance_score',
  'severity_chart',
  'alert_trend',
  'top_endpoints',
  'detection_rate',
  'agent_stats',
  'recent_alerts',
  'active_incidents',
  'security_score',
  'threat_feeds',
  'nist_score',
  'active_incidents_count',
  'ai_insight',
  'watchlist_hits',
  'quick_actions',
  'threat_map',
  'kill_chain',
  'ioc_hits',
  'alert_heatmap',
  'soc_queue_summary',
]

const LS_KEY = 'dashboard_widgets'

const DEFAULT_VISIBLE_IDS: string[] = [
  'quick_stats',
  'nist_score',
  'active_incidents_count',
  'ai_insight',
  'watchlist_hits',
  'quick_actions',
  'soc_queue_summary',
  'alert_summary',
  'agent_status',
  'severity_chart',
  'incident_list',
  'compliance_score',
  'alert_trend',
  'top_endpoints',
  'detection_rate',
]

// ── Default widget layout ────────────────────────────────────────

const DEFAULT_WIDGETS: WidgetDef[] = [
  { id: 'quick_stats',             type: 'quick_stats',             position: { x: 0, y: 0, w: 3, h: 1 }, visible: true },
  { id: 'nist_score',              type: 'nist_score',              position: { x: 0, y: 1, w: 1, h: 1 }, visible: true },
  { id: 'active_incidents_count',  type: 'active_incidents_count',  position: { x: 1, y: 1, w: 1, h: 1 }, visible: true },
  { id: 'watchlist_hits',          type: 'watchlist_hits',          position: { x: 2, y: 1, w: 1, h: 1 }, visible: true },
  { id: 'ai_insight',              type: 'ai_insight',              position: { x: 0, y: 2, w: 2, h: 1 }, visible: true },
  { id: 'quick_actions',           type: 'quick_actions',           position: { x: 0, y: 3, w: 3, h: 1 }, visible: true },
  { id: 'soc_queue_summary',       type: 'soc_queue_summary',       position: { x: 0, y: 4, w: 3, h: 1 }, visible: true },
  { id: 'alert_summary',           type: 'alert_summary',           position: { x: 0, y: 5, w: 2, h: 1 }, visible: true },
  { id: 'agent_status',            type: 'agent_status',            position: { x: 2, y: 4, w: 1, h: 1 }, visible: true },
  { id: 'severity_chart',          type: 'severity_chart',          position: { x: 0, y: 5, w: 2, h: 1 }, visible: true },
  { id: 'incident_list',           type: 'incident_list',           position: { x: 2, y: 5, w: 1, h: 1 }, visible: true },
  { id: 'compliance_score',        type: 'compliance_score',        position: { x: 0, y: 6, w: 3, h: 1 }, visible: true },
  { id: 'alert_trend',             type: 'alert_trend',             position: { x: 0, y: 7, w: 2, h: 1 }, visible: true },
  { id: 'top_endpoints',           type: 'top_endpoints',           position: { x: 2, y: 7, w: 1, h: 1 }, visible: true },
  { id: 'detection_rate',          type: 'detection_rate',          position: { x: 0, y: 8, w: 1, h: 1 }, visible: true },
  { id: 'agent_stats',             type: 'agent_stats',             position: { x: 1, y: 8, w: 1, h: 1 }, visible: false },
  { id: 'recent_alerts',           type: 'recent_alerts',           position: { x: 2, y: 8, w: 1, h: 1 }, visible: false },
  { id: 'active_incidents',        type: 'active_incidents',        position: { x: 0, y: 9, w: 1, h: 1 }, visible: false },
  { id: 'security_score',          type: 'security_score',          position: { x: 1, y: 9, w: 1, h: 1 }, visible: false },
  { id: 'threat_feeds',            type: 'threat_feeds',            position: { x: 2, y: 9, w: 1, h: 1 }, visible: false },
  { id: 'threat_map',              type: 'threat_map',              position: { x: 0, y: 10, w: 2, h: 1 }, visible: false },
  { id: 'kill_chain',              type: 'kill_chain',              position: { x: 2, y: 10, w: 1, h: 1 }, visible: false },
  { id: 'ioc_hits',                type: 'ioc_hits',                position: { x: 0, y: 11, w: 1, h: 1 }, visible: false },
  { id: 'alert_heatmap',           type: 'alert_heatmap',           position: { x: 1, y: 11, w: 2, h: 1 }, visible: false },
]

const WIDGET_LABELS: Record<WidgetType, string> = {
  quick_stats:             'クイック統計',
  alert_summary:           '最新アラート',
  agent_status:            'エージェント状態',
  incident_list:           'オープンインシデント',
  compliance_score:        'コンプライアンススコア',
  severity_chart:          '重大度別分布',
  alert_trend:             'アラートトレンド (7日)',
  top_endpoints:           'トップエンドポイント',
  detection_rate:          '検知率',
  agent_stats:             'エージェント統計',
  recent_alerts:           '最近のアラート',
  active_incidents:        'アクティブインシデント',
  security_score:          'セキュリティスコア',
  threat_feeds:            '脅威フィード',
  nist_score:              'Security Score (NIST CSF)',
  active_incidents_count:  'Active Incidents',
  ai_insight:              'アラート概況',
  watchlist_hits:          'Watchlist Hits',
  quick_actions:           'Quick Actions',
  threat_map:              '脅威マップ (GeoIP)',
  kill_chain:              'Kill Chain カバレッジ',
  ioc_hits:                'IOC マッチ',
  alert_heatmap:           'アラート時間帯ヒートマップ',
  soc_queue_summary:       'SOCワークキュー',
}

const WIDGET_ICONS: Record<WidgetType, React.ComponentType<{ className?: string }>> = {
  quick_stats:             LayoutDashboard,
  alert_summary:           AlertTriangle,
  agent_status:            Server,
  incident_list:           AlertTriangle,
  compliance_score:        Shield,
  severity_chart:          BarChart2,
  alert_trend:             BarChart2,
  top_endpoints:           Server,
  detection_rate:          Shield,
  agent_stats:             Server,
  recent_alerts:           AlertTriangle,
  active_incidents:        AlertTriangle,
  security_score:          ShieldCheck,
  threat_feeds:            Rss,
  nist_score:              ShieldCheck,
  active_incidents_count:  AlertTriangle,
  ai_insight:              AlertTriangle,
  watchlist_hits:          Bookmark,
  quick_actions:           Search,
  threat_map:              TrendingUp,
  kill_chain:              Shield,
  ioc_hits:                AlertTriangle,
  alert_heatmap:           BarChart2,
  soc_queue_summary:       Inbox,
}

// ── Severity helpers ─────────────────────────────────────────────

function severityColor(sev: number | string): string {
  const n = Number(sev)
  if (n >= 9) return '#e8002d'
  if (n >= 7) return '#ff6b35'
  if (n >= 5) return '#ff9800'
  return '#1a6bff'
}

function severityLabel(sev: number | string): string {
  const n = Number(sev)
  if (n >= 9) return 'クリティカル'
  if (n >= 7) return '高'
  if (n >= 5) return '中'
  return '低'
}

function formatDate(iso: string): string {
  try {
    const d = new Date(iso)
    return d.toLocaleString('ja-JP', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
  } catch {
    return iso
  }
}

// ── Widget content components ────────────────────────────────────

interface SocMetricsSummary {
  mttd_hours: number
  mttr_hours: number
  total_alerts: number
  open_alerts: number
  false_positive_rate: number
}

function QuickStatsWidget({ agents, incidents }: { agents: AgentCounts; incidents?: OpenIncidents }) {
  const { data: kpi } = useQuery<SocMetricsSummary>({
    queryKey: ['soc-metrics-kpi'],
    queryFn: () => apiFetch('/api/v1/soc-metrics/summary?days=7'),
    refetchInterval: 60_000,
    retry: false,
    enabled: inEdition('soc_metrics'),
  })
  const { data: unresolved, isError: unresolvedError } = useUnresolvedAlerts()

  const onlineRate      = agents.total > 0 ? Math.round(agents.online / agents.total * 100) : null
  const criticalInc     = (incidents?.items ?? []).filter(i => Number(i.severity) >= 9).length
  // 取れた行より総数が多ければ、Critical は「少なくともこの件数」としか言えない。
  const criticalIncMore = incidents != null && incidents.total > incidents.items.length

  const fmtHours = (h: number | undefined) => {
    if (h == null || h === 0) return '—'
    if (h < 1) return `${Math.round(h * 60)}分`
    return `${h.toFixed(1)}h`
  }

  const mainStats = [
    {
      label: '未対応アラート',
      value: unresolvedError ? '—' : (unresolved?.total ?? '—'),
      color: '#e8002d',
      icon: AlertTriangle,
      sub: unresolvedError ? '件数を取得できませんでした'
        : unresolved?.critical ? `うち Critical ${unresolved.critical}件` : '新規・調査中',
      href: '/alerts',
    },
    {
      label: 'エージェント',
      value: `${agents.online}/${agents.total}`,
      color: onlineRate == null ? '#7d92b0' : onlineRate >= 90 ? '#00e676' : onlineRate >= 70 ? '#ff9800' : '#e8002d',
      icon: Server,
      sub: onlineRate == null ? '登録された端末なし' : `オンライン率 ${onlineRate}%`,
      href: '/endpoints',
    },
    ...(incidents ? [{
      label: 'オープンインシデント',
      value: incidents.total,
      color: '#ff9800',
      icon: Shield,
      sub: criticalInc > 0 ? `うち Critical ${criticalInc}件${criticalIncMore ? '以上' : ''}` : '未解決',
      href: '/incidents',
    }] : []),
  ]

  return (
    <div className="flex flex-col gap-2 h-full">
      {/* メイン3カード */}
      <div className={`grid grid-cols-1 ${mainStats.length === 3 ? 'sm:grid-cols-3' : 'sm:grid-cols-2'} gap-2 flex-1`}>
        {mainStats.map(s => {
          const Icon = s.icon
          return (
            <Link key={s.label} href={s.href}
              className="bg-[#19253d]/60 rounded-lg p-3 flex flex-col gap-1.5 hover:bg-[#1d2f4a] transition-colors cursor-pointer group">
              <div className="flex items-center gap-1.5">
                <Icon className="w-3.5 h-3.5 shrink-0" style={{ color: s.color }} />
                <span className="text-[11px] text-[#3d5068] truncate">{s.label}</span>
              </div>
              <span className="text-2xl font-bold tabular-nums leading-none" style={{ color: s.color }}>
                {s.value}
              </span>
              <div className="flex items-center justify-between mt-auto">
                <span className="text-[10px] text-[#3d5068]">{s.sub}</span>
                <span className="text-[10px] text-[#3d5068] group-hover:text-white transition-colors">→</span>
              </div>
            </Link>
          )
        })}
      </div>
      {/* MTTD / MTTR バー */}
      {inEdition('soc_metrics') && <div className="grid grid-cols-2 gap-2">
        {[
          { label: 'MTTD（平均検知時間）', value: fmtHours(kpi?.mttd_hours), color: '#1a6bff' },
          { label: 'MTTR（平均対応時間）', value: fmtHours(kpi?.mttr_hours), color: '#00c853' },
        ].map(m => (
          <div key={m.label} className="bg-[#0d1220] rounded-lg px-3 py-1.5 flex items-center justify-between border border-[#1e2d42]">
            <span className="text-[10px] text-[#3d5068]">{m.label}</span>
            <span className="text-sm font-bold tabular-nums" style={{ color: m.color }}>{m.value}</span>
          </div>
        ))}
      </div>}
    </div>
  )
}

function AlertSummaryWidget({ alerts }: { alerts: AlertItem[] }) {
  if (alerts.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        アラートなし
      </div>
    )
  }
  return (
    <div className="space-y-1.5 overflow-auto max-h-56">
      {alerts.map(a => (
        <div key={a.id} className="flex items-center gap-3 px-3 py-2 rounded-lg bg-[#19253d]/50 hover:bg-[#1d2f4a] transition-colors">
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{ background: severityColor(a.severity) }}
          />
          <div className="flex-1 min-w-0">
            <p className="text-xs font-medium text-[#e2e8f4] truncate">{a.title}</p>
            <p className="text-[10px] text-[#3d5068] mt-0.5">{formatDate(a.created_at)}</p>
          </div>
          <span className="text-[10px] font-semibold shrink-0 px-1.5 py-0.5 rounded-sm"
                style={{ color: severityColor(a.severity), background: `${severityColor(a.severity)}22` }}>
            {severityLabel(a.severity)}
          </span>
          <span className="text-[10px] text-[#3d5068] shrink-0">{a.status}</span>
        </div>
      ))}
    </div>
  )
}

const AGENT_COLORS = { online: '#00e676', offline: '#e8002d', other: '#ff9800' }

function AgentStatusWidget({ agents }: { agents: AgentCounts }) {
  const { total, online, offline, other } = agents
  const data = [
    { name: 'オンライン', value: online, fill: AGENT_COLORS.online },
    { name: 'オフライン', value: offline, fill: AGENT_COLORS.offline },
    { name: 'その他', value: other, fill: AGENT_COLORS.other },
  ].filter(d => d.value > 0)

  if (total === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        エージェントなし
      </div>
    )
  }

  return (
    <div className="flex flex-col items-center justify-center h-full gap-2">
      <ResponsiveContainer width="100%" height={160}>
        <PieChart>
          <Pie data={data} cx="50%" cy="50%" innerRadius={45} outerRadius={70}
               dataKey="value" paddingAngle={2}>
            {data.map((entry, i) => (
              <Cell key={i} fill={entry.fill} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '6px', fontSize: '11px' }}
            labelStyle={{ color: '#e5e7eb' }}
          />
          <Legend iconSize={8} wrapperStyle={{ fontSize: '11px', color: '#9ca3af' }} />
        </PieChart>
      </ResponsiveContainer>
      <div className="text-center">
        <span className="text-2xl font-bold text-white">{online}</span>
        <span className="text-[#3d5068] text-xs ml-1">/ {total} オンライン</span>
      </div>
    </div>
  )
}

function IncidentListWidget({ incidents }: { incidents: IncidentItem[] }) {
  if (incidents.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        オープンインシデントなし
      </div>
    )
  }
  return (
    <div className="space-y-1.5 overflow-auto max-h-56">
      {incidents.map(inc => (
        <div key={inc.id} className="flex items-center gap-3 px-3 py-2 rounded-lg bg-[#19253d]/50 hover:bg-[#1d2f4a] transition-colors">
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{ background: severityColor(inc.severity) }}
          />
          <p className="text-xs font-medium text-[#e2e8f4] flex-1 truncate">{inc.title}</p>
          <span className="text-[10px] shrink-0 px-1.5 py-0.5 rounded-sm font-semibold"
                style={{ color: severityColor(inc.severity), background: `${severityColor(inc.severity)}22` }}>
            {severityLabel(inc.severity)}
          </span>
        </div>
      ))}
    </div>
  )
}

function ComplianceScoreWidget({ scores }: { scores: ComplianceScore[] }) {
  if (scores.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        コンプライアンスデータなし
      </div>
    )
  }

  const avg = scores.reduce((sum, s) => sum + s.score, 0) / scores.length
  const byFramework: Record<string, number[]> = {}
  for (const s of scores) {
    if (!byFramework[s.framework]) byFramework[s.framework] = []
    byFramework[s.framework].push(s.score)
  }
  const chartData = Object.entries(byFramework).map(([framework, vals]) => ({
    framework,
    avg: Math.round(vals.reduce((a, b) => a + b, 0) / vals.length),
  }))

  const gaugeColor = avg >= 80 ? '#00e676' : avg >= 60 ? '#ff9800' : '#e8002d'

  return (
    <div className="flex items-center gap-6 h-full">
      <div className="flex flex-col items-center justify-center min-w-[120px]">
        <div
          className="w-24 h-24 rounded-full border-4 flex items-center justify-center"
          style={{ borderColor: gaugeColor }}
        >
          <span className="text-2xl font-bold" style={{ color: gaugeColor }}>
            {Math.round(avg)}
          </span>
        </div>
        <span className="text-xs text-[#3d5068] mt-2">平均スコア</span>
        <span className="text-[10px] text-gray-600 mt-0.5">{scores.length} エージェント</span>
      </div>
      <div className="flex-1">
        <ResponsiveContainer width="100%" height={120}>
          <BarChart data={chartData} barCategoryGap="30%">
            <CartesianGrid strokeDasharray="3 3" stroke="#374151" vertical={false} />
            <XAxis dataKey="framework" tick={{ fontSize: 10, fill: '#9ca3af' }} axisLine={false} tickLine={false} />
            <YAxis domain={[0, 100]} tick={{ fontSize: 10, fill: '#9ca3af' }} axisLine={false} tickLine={false} />
            <Tooltip
              contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '6px', fontSize: '11px' }}
              labelStyle={{ color: '#e5e7eb' }}
              cursor={{ fill: '#374151' }}
            />
            <Bar dataKey="avg" name="平均スコア" radius={[3, 3, 0, 0]} fill="#1a6bff" />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}

function SeverityChartWidget() {
  // 以前は最新 5 件のアラートを数えていたので、棒の合計が 5 を超えなかった。
  const { data, isLoading, isError } = useQuery<AlertStatSummary>({
    queryKey: ['dashboard-alert-stats'],
    queryFn: () => apiFetch('/api/v1/alerts/stats'),
    refetchInterval: 60_000,
  })
  if (isLoading) {
    return <div className="h-[180px] bg-[#19253d]/60 rounded-sm animate-pulse" />
  }
  if (isError || !data?.by_severity) {
    return <WidgetFetchFailed what="重大度別の件数" />
  }

  const buckets: Record<string, number> = {
    '低 (1-4)': 0,
    '中 (5-6)': 0,
    '高 (7-8)': 0,
    'クリティカル (9-10)': 0,
  }
  for (const [severity, count] of Object.entries(data.by_severity)) {
    const n = Number(severity)
    if (n >= 9) buckets['クリティカル (9-10)'] += count
    else if (n >= 7) buckets['高 (7-8)'] += count
    else if (n >= 5) buckets['中 (5-6)'] += count
    else buckets['低 (1-4)'] += count
  }
  const chartData = Object.entries(buckets).map(([name, count]) => ({ name, count }))
  const barColors = ['#1a6bff', '#ff9800', '#ff6b35', '#e8002d']

  return (
    <ResponsiveContainer width="100%" height={180}>
      <BarChart data={chartData} barCategoryGap="30%">
        <CartesianGrid strokeDasharray="3 3" stroke="#374151" vertical={false} />
        <XAxis dataKey="name" tick={{ fontSize: 10, fill: '#9ca3af' }} axisLine={false} tickLine={false} />
        <YAxis tick={{ fontSize: 10, fill: '#9ca3af' }} axisLine={false} tickLine={false} />
        <Tooltip
          contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '6px', fontSize: '11px' }}
          labelStyle={{ color: '#e5e7eb' }}
          cursor={{ fill: '#374151' }}
        />
        <Bar dataKey="count" name="件数" radius={[3, 3, 0, 0]}>
          {chartData.map((_, i) => (
            <Cell key={i} fill={barColors[i]} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

function AlertTrendWidget() {
  // 以前は失敗しても「データなし」と出していた（成功して 0 件と同じ文言）。
  const { data, isLoading, isError } = useQuery<{ trend: AlertTrendDay[] }>({
    queryKey: ['dashboard-alert-trend'],
    queryFn: () => apiFetch('/api/v1/dashboard/alert-trend?days=7'),
    refetchInterval: 60_000,
    retry: false,
  })

  const trend = Array.isArray(data?.trend) ? data.trend : []
  const maxCount = trend.reduce((m, d) => Math.max(m, d.count), 1)

  if (isError) {
    return <WidgetFetchFailed what="アラート推移" />
  }

  if (isLoading) {
    return (
      <div className="space-y-2 animate-pulse">
        {Array.from({ length: 7 }).map((_, i) => (
          <div key={i} className="h-6 bg-[#19253d]/60 rounded-sm" />
        ))}
      </div>
    )
  }

  if (trend.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        直近 7 日のアラートなし
      </div>
    )
  }

  return (
    <div className="space-y-2">
      {trend.map(day => {
        const pct = maxCount > 0 ? (day.count / maxCount) * 100 : 0
        const critPct = maxCount > 0 ? (day.critical_count / maxCount) * 100 : 0
        const label = (() => {
          try {
            const d = new Date(day.date)
            return d.toLocaleDateString('ja-JP', { month: '2-digit', day: '2-digit' })
          } catch {
            return day.date
          }
        })()
        return (
          <div key={day.date} className="flex items-center gap-2 text-xs">
            <span className="text-[#3d5068] w-12 shrink-0 tabular-nums">{label}</span>
            <div className="flex-1 h-5 bg-[#19253d]/50 rounded-sm overflow-hidden relative">
              <div
                className="absolute left-0 top-0 h-full rounded-sm transition-all duration-300"
                style={{ width: `${pct}%`, background: '#e8002d66' }}
              />
              {day.critical_count > 0 && (
                <div
                  className="absolute left-0 top-0 h-full rounded-sm transition-all duration-300"
                  style={{ width: `${critPct}%`, background: '#e8002d' }}
                />
              )}
            </div>
            <span className="text-[#7d92b0] w-6 text-right shrink-0 tabular-nums font-medium">{day.count}</span>
          </div>
        )
      })}
    </div>
  )
}

function TopEndpointsWidget() {
  const { data, isLoading, isError } = useQuery<{ endpoints: TopEndpoint[] }>({
    queryKey: ['dashboard-top-endpoints'],
    queryFn: () => apiFetch('/api/v1/dashboard/top-endpoints'),
    refetchInterval: 60_000,
    retry: false,
  })

  const endpoints = Array.isArray(data?.endpoints) ? data.endpoints : []

  if (isError) {
    return <WidgetFetchFailed what="アラートの多いエンドポイント" />
  }

  if (isLoading) {
    return (
      <div className="space-y-2 animate-pulse">
        {Array.from({ length: 5 }).map((_, i) => (
          <div key={i} className="h-9 bg-[#19253d]/60 rounded-sm" />
        ))}
      </div>
    )
  }

  if (endpoints.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        直近 7 日にアラートのあったエンドポイントなし
      </div>
    )
  }

  return (
    <div className="space-y-1.5">
      {endpoints.slice(0, 5).map((ep, i) => (
        <a
          key={ep.agent_id}
          href={`/endpoints/${ep.agent_id}`}
          className="flex items-center gap-2 px-3 py-2 rounded-lg bg-[#19253d]/50 hover:bg-[#1d2f4a] transition-colors group"
        >
          <span className="text-xs font-bold text-[#3d5068] w-4 shrink-0">{i + 1}</span>
          <span className="flex-1 text-xs font-medium text-[#e2e8f4] truncate group-hover:text-white transition-colors">
            {ep.hostname}
          </span>
          <span
            className="text-[10px] font-bold px-1.5 py-0.5 rounded-sm shrink-0"
            style={{ background: '#e8002d22', color: '#e8002d' }}
          >
            {ep.alert_count}
          </span>
          <span className="text-[10px] text-[#3d5068] shrink-0 hidden sm:block">
            {(() => {
              try {
                return new Date(ep.last_alert).toLocaleString('ja-JP', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
              } catch {
                return ep.last_alert
              }
            })()}
          </span>
        </a>
      ))}
    </div>
  )
}

function DetectionRateWidget() {
  // open_critical は直近 7 日に発生した分だけなので使わない。クイック統計の内数と揃える。
  const { data: unresolved, isError: unresolvedError } = useUnresolvedAlerts()
  const { data, isLoading, isError } = useQuery<DetectionRate>({
    queryKey: ['dashboard-detection-rate'],
    queryFn: () => apiFetch('/api/v1/dashboard/detection-rate'),
    refetchInterval: 60_000,
    retry: false,
  })

  // 以前は失敗も「データなし」だった。解決率 0% と並ぶ場所なので、
  // 読めなかったことははっきり言う。
  if (isError) {
    return <WidgetFetchFailed what="解決率" />
  }

  if (isLoading) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-3 animate-pulse">
        <div className="w-20 h-20 rounded-full bg-[#19253d]/60" />
        <div className="w-32 h-4 bg-[#19253d]/60 rounded-sm" />
      </div>
    )
  }

  if (!data) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        データなし
      </div>
    )
  }

  const rate = Math.round(data.resolution_rate ?? 0)
  const rateColor = rate >= 80 ? '#00e676' : rate >= 50 ? '#ff9800' : '#e8002d'

  return (
    <div className="flex flex-col items-center justify-center h-full gap-4 py-2">
      <div>
        <span className="text-5xl font-extrabold tabular-nums" style={{ color: rateColor }}>
          {rate}
        </span>
        <span className="text-xl font-bold" style={{ color: rateColor }}>%</span>
      </div>
      <p className="text-xs text-[#3d5068]">解決率（人の対応・直近 7 日）</p>
      {data.auto_closed_7d != null && (
        <p className="text-[10px] text-[#3d5068] -mt-3 tabular-nums" title="端末の復帰や放置の期限で、仕組みが閉じたアラート。解決率には含めていません">
          別に自動クローズ {Math.round(data.auto_closed_rate ?? 0)}%（{data.auto_closed_7d} 件）
        </p>
      )}
      <div className="flex gap-6 text-center">
        <div>
          <p className="text-sm font-semibold text-[#e2e8f4] tabular-nums">
            {data.avg_resolution_hours != null ? `${data.avg_resolution_hours.toFixed(1)}h` : '—'}
          </p>
          <p className="text-[10px] text-[#3d5068] mt-0.5">平均解決時間</p>
        </div>
        <div>
          <p className="text-sm font-semibold tabular-nums" style={{ color: '#e8002d' }}>
            {unresolvedError ? '—' : (unresolved?.critical ?? '—')}
          </p>
          <p className="text-[10px] text-[#3d5068] mt-0.5">
            {unresolvedError ? '未解決クリティカルを取得できませんでした' : '未解決クリティカル（全期間）'}
          </p>
        </div>
      </div>
    </div>
  )
}

// ── Additional widgets ───────────────────────────────────────────

function AgentStatsWidget({ agents }: { agents: AgentCounts }) {
  const { online, offline, other } = agents

  return (
    <div className="flex flex-col gap-3 h-full justify-center">
      <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-green-900/30 border border-green-800/50">
        <span className="text-xs text-green-400">オンライン</span>
        <span className="text-lg font-bold text-green-400">{online}</span>
      </div>
      <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-red-900/30 border border-red-800/50">
        <span className="text-xs text-red-400">オフライン</span>
        <span className="text-lg font-bold text-red-400">{offline}</span>
      </div>
      {other > 0 && (
        <div className="flex items-center justify-between px-3 py-2 rounded-lg bg-yellow-900/30 border border-yellow-800/50">
          <span className="text-xs text-yellow-400">その他</span>
          <span className="text-lg font-bold text-yellow-400">{other}</span>
        </div>
      )}
    </div>
  )
}

function RecentAlertsWidget({ alerts }: { alerts: AlertItem[] }) {
  const recent = alerts.slice(0, 3)
  if (recent.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        アラートなし
      </div>
    )
  }
  return (
    <div className="space-y-2">
      {recent.map(a => (
        <div key={a.id} className="px-3 py-2 rounded-lg bg-[#19253d]/50 border-l-2"
             style={{ borderColor: severityColor(a.severity) }}>
          <p className="text-xs font-medium text-[#e2e8f4] truncate">{a.title}</p>
          <div className="flex items-center gap-2 mt-1">
            <span className="text-[10px]" style={{ color: severityColor(a.severity) }}>
              {severityLabel(a.severity)}
            </span>
            <span className="text-[10px] text-[#3d5068]">{formatDate(a.created_at)}</span>
          </div>
        </div>
      ))}
    </div>
  )
}

function ActiveIncidentsWidget() {
  // アクティブ = 解決済み・クローズ済み以外（サーバの status=active。サイドバーの
  // 件数と同じ）。以前は status=open の先頭 5 件から数えていて、調査中が入らなかった。
  const { data, isLoading, isError } = useQuery<OpenIncidents>({
    queryKey: ['dashboard-active-incidents'],
    queryFn: async () => {
      const res = await apiFetch<ListPage<IncidentItem>>('/api/v1/incidents?status=active&per_page=4')
      return { items: res.data ?? [], total: totalOf(res) }
    },
    refetchInterval: 30_000,
    retry: false,
  })
  if (isLoading) {
    return <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">読み込み中...</div>
  }
  if (isError || !data) {
    return <WidgetFetchFailed what="アクティブインシデント" />
  }
  if (data.total === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        アクティブインシデントなし
      </div>
    )
  }
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2 mb-3">
        <span className="text-2xl font-bold text-orange-400">{data.total}</span>
        <span className="text-xs text-[#3d5068]">件アクティブ</span>
      </div>
      {data.items.slice(0, 4).map(inc => (
        <div key={inc.id} className="flex items-center gap-2 text-xs">
          <span className="w-2 h-2 rounded-full shrink-0" style={{ background: severityColor(inc.severity) }} />
          <span className="flex-1 text-[#7d92b0] truncate">{inc.title}</span>
        </div>
      ))}
    </div>
  )
}

function SecurityScoreWidget({ scores }: { scores: ComplianceScore[] }) {
  // 1 件も無いのは「測っていない」であって 0 点ではない（以前は「0・危険」と出ていた）。
  const avg = scores.length > 0
    ? Math.round(scores.reduce((sum, s) => sum + s.score, 0) / scores.length)
    : null
  const color = avg === null ? '#3d5068' : avg >= 80 ? '#00e676' : avg >= 60 ? '#ff9800' : '#e8002d'
  const label = avg === null ? '未計測' : avg >= 80 ? '良好' : avg >= 60 ? '注意' : '危険'

  return (
    <div className="flex flex-col items-center justify-center h-full gap-3">
      <TrendingUp className="w-8 h-8" style={{ color }} />
      <div className="text-center">
        <p className="text-4xl font-extrabold tabular-nums" style={{ color }}>{avg ?? '—'}</p>
        <p className="text-xs text-[#3d5068] mt-1">セキュリティスコア</p>
      </div>
      <span className="px-3 py-1 rounded-full text-xs font-semibold"
            style={{ background: `${color}22`, color }}>
        {label}
      </span>
    </div>
  )
}

/** GET /api/v1/threat-intel/feeds の 1 行（store.ThreatFeed の一部）。 */
interface ThreatFeedRow { id?: string; name: string; is_active: boolean; last_sync_at?: string }

function ThreatFeedsWidget() {
  // サーバ（threat_feeds_handler.go の List）は `{"data": [...], "total": N}` を返し、
  // 各行は `is_active`・`last_sync_at`。以前は `feeds`・`enabled`・`last_sync` を
  // 読んでいたので、**取得に成功しても常に「フィードなし」**で、失敗しても同じ文言だった。
  const { data, isLoading, isError } = useQuery<{ data?: ThreatFeedRow[] }>({
    queryKey: ['dashboard-threat-feeds'],
    queryFn: () => apiFetch('/api/v1/threat-intel/feeds'),
    refetchInterval: 300_000,
    retry: false,
  })

  const feeds = Array.isArray(data?.data) ? data.data : []

  if (isError) {
    return <WidgetFetchFailed what="脅威フィードの一覧" />
  }

  if (isLoading) {
    return (
      <div className="space-y-2 animate-pulse">
        {Array.from({ length: 3 }).map((_, i) => (
          <div key={i} className="h-8 bg-[#19253d]/60 rounded-sm" />
        ))}
      </div>
    )
  }

  if (feeds.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        登録されたフィードなし
      </div>
    )
  }

  return (
    <div className="space-y-1.5">
      {feeds.slice(0, 5).map(feed => (
        <div key={feed.id ?? feed.name} className="flex items-center gap-2 px-3 py-2 rounded-lg bg-[#19253d]/50">
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${feed.is_active ? 'bg-green-400' : 'bg-gray-600'}`}
            title={feed.is_active ? '有効' : '無効'}
          />
          <span className="flex-1 text-xs text-[#e2e8f4] truncate">{feed.name}</span>
          {feed.last_sync_at ? (
            <span className="text-[10px] text-[#3d5068]">{formatDate(feed.last_sync_at)}</span>
          ) : (
            <span className="text-[10px] text-[#3d5068]">未同期</span>
          )}
        </div>
      ))}
    </div>
  )
}

// ── New Widgets (Task 2) ──────────────────────────────────────────

function NistScoreWidget() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const { data, isLoading } = useQuery<{
    score?: number | null
    nist_score?: number | null
    nist_coverage?: { assessed?: number; total?: number }
  }>({
    queryKey: ['dashboard-nist-score'],
    queryFn: () => apiFetch('/api/v1/admin/scorecard/summary'),
    refetchInterval: 300_000,
    retry: false,
    enabled: isAdmin,
  })

  // nist_score is null when no control could be assessed — the compliance
  // queries behind it failed. This used to fall through `?? 78` to an unguarded
  // hardcoded score, so an outage was displayed as "78 / Good".
  const raw = data?.score ?? data?.nist_score
  const score = typeof raw === 'number' ? raw : null
  const coverage = data?.nist_coverage
  const color = score === null ? '#3d5068' : score >= 80 ? '#00c853' : score >= 60 ? '#ff9800' : '#e8002d'
  const label = score === null ? '未計測' : score >= 80 ? 'Good' : score >= 60 ? 'Fair' : 'At Risk'

  // SVG arc gauge
  const radius = 36
  const circumference = 2 * Math.PI * radius
  const strokeDash = score === null ? 0 : circumference * (score / 100)

  if (isLoading) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-2 animate-pulse">
        <div className="w-20 h-20 rounded-full bg-[#19253d]/60" />
        <div className="w-16 h-3 bg-[#19253d]/60 rounded-sm" />
      </div>
    )
  }

  return (
    <div className="flex flex-col items-center justify-center h-full gap-2 py-2">
      <svg width="96" height="96" viewBox="0 0 96 96" className="-rotate-90">
        <circle cx="48" cy="48" r={radius} fill="none" stroke="#1e2d42" strokeWidth="8" />
        <circle
          cx="48" cy="48" r={radius}
          fill="none"
          stroke={color}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={`${strokeDash} ${circumference}`}
          style={{ transition: 'stroke-dasharray 0.5s ease' }}
        />
      </svg>
      <div className="text-center -mt-2">
        <p className="text-3xl font-extrabold tabular-nums" style={{ color }}>
          {score === null ? '—' : Math.round(score)}
        </p>
        <p className="text-[10px] text-[#3d5068] mt-0.5 uppercase tracking-wider">NIST CSF Score</p>
        {score !== null && coverage?.total ? (
          <p className="text-[10px] text-[#3d5068] mt-0.5 tabular-nums">
            {coverage.assessed ?? 0}/{coverage.total} 評価済み
          </p>
        ) : null}
      </div>
      <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
            style={{ background: `${color}22`, color }}>
        {label}
      </span>
    </div>
  )
}

function ActiveIncidentsCountWidget({ incidents }: { incidents: OpenIncidents }) {
  const mostRecent = incidents.items[0]

  return (
    <div className="flex flex-col justify-center h-full gap-3 py-2">
      <div className="flex items-center gap-3">
        <div className="flex flex-col">
          <span className="text-4xl font-extrabold tabular-nums text-orange-400">{incidents.total}</span>
          <span className="text-[11px] text-[#3d5068] mt-0.5">open incidents</span>
        </div>
      </div>
      {mostRecent && (
        <div className="px-3 py-2 rounded-lg bg-orange-900/20 border border-orange-800/40">
          <p className="text-[10px] text-orange-400 uppercase tracking-wider font-semibold mb-0.5">Most Recent</p>
          <p className="text-xs text-[#e2e8f4] truncate">{mostRecent.title}</p>
        </div>
      )}
      <Link
        href="/incidents"
        className="text-[11px] text-orange-400 hover:text-orange-300 transition-colors inline-flex items-center gap-1"
      >
        View all incidents →
      </Link>
    </div>
  )
}

// 以前は「No critical threats detected in the last 24 hours. 3 alerts require
// investigation.」「Updated just now · Powered by Falcon AI」「Live」を直書きしていた。
// AI もデータも通っておらず、件数は常に 3 だった。いまは /alerts/stats が数えた
// 直近 24 時間の件数と、未対応（open）・調査中の件数をそのまま出す。
// ウィジェットの ID（ai_insight）は、保存済みの配置が参照するので変えない。
interface AlertStatSummary {
  total: number
  open: number
  investigating: number
  today_count: number
  by_severity?: Record<string, number>
}

function AIInsightWidget() {
  const { data, isLoading, isError, dataUpdatedAt } = useQuery<AlertStatSummary>({
    queryKey: ['dashboard-alert-stats'],
    queryFn: () => apiFetch('/api/v1/alerts/stats'),
    refetchInterval: 60_000,
  })

  return (
    <div className="flex items-start gap-4 h-full py-1">
      <div className="shrink-0 w-10 h-10 rounded-full bg-blue-900/30 border border-blue-500/30 flex items-center justify-center mt-0.5">
        <AlertTriangle className="w-5 h-5 text-blue-400" />
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-semibold text-[#e2e8f4] mb-1.5">アラート概況</p>
        {isLoading ? (
          <p className="text-sm text-[#7d92b0]">読み込み中...</p>
        ) : isError || !data ? (
          <p className="text-sm text-[#e8002d]">アラートの件数を取得できませんでした（0 件ではありません）</p>
        ) : (
          <p className="text-sm text-[#7d92b0] leading-relaxed">
            直近 24 時間のアラート <span className="text-[#e2e8f4] font-medium">{data.today_count.toLocaleString()} 件</span>。
            未対応 <Link href="/alerts?status=open" className="text-orange-400 font-medium hover:underline">{data.open.toLocaleString()} 件</Link>
            ・調査中 <span className="text-[#e2e8f4] font-medium">{data.investigating.toLocaleString()} 件</span>。
          </p>
        )}
        {dataUpdatedAt > 0 && !isError && (
          <p className="text-[10px] text-[#3d5068] mt-2">
            {new Date(dataUpdatedAt).toLocaleTimeString()} 時点 · 1 分ごとに更新
          </p>
        )}
      </div>
    </div>
  )
}

function WatchlistHitsWidget() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  // サーバ（watchlist.WatchlistStats）は `{total, by_type, hits_today}`。
  // 以前は `today_hits ?? hits_today ?? total ?? 0` と読んでいたので、
  // 取得に失敗すると **0 を緑で**（「今日のヒットなし」に見える）出し、
  // hits_today が無ければ**登録件数（total）をヒット数として**出していた。
  // 管理者以外は取得自体をしないので、そのときも 0 ではなく「見られない」と言う。
  const { data, isLoading, isError } = useQuery<{ total?: number; hits_today?: number }>({
    queryKey: ['dashboard-watchlist-hits'],
    queryFn: () => apiFetch('/api/v1/admin/watchlist/stats'),
    refetchInterval: 60_000,
    retry: false,
    enabled: isAdmin,
  })

  if (!isAdmin) {
    return (
      <div className="flex flex-col items-center justify-center h-28 text-center gap-1">
        <p className="text-xs text-[#7d92b0]">Watchlist のヒット数は管理者だけが見られます</p>
        <p className="text-[10px] text-[#3d5068]">0 件という意味ではありません</p>
      </div>
    )
  }

  if (isError) {
    return <WidgetFetchFailed what="Watchlist の今日のヒット数" />
  }

  const hits = typeof data?.hits_today === 'number' ? data.hits_today : null

  if (isLoading) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-2 animate-pulse">
        <div className="w-16 h-12 bg-[#19253d]/60 rounded-sm" />
        <div className="w-20 h-3 bg-[#19253d]/60 rounded-sm" />
      </div>
    )
  }

  if (hits === null) {
    // 応答はあったが件数の欄が無い。登録件数などで埋めない。
    return <WidgetFetchFailed what="Watchlist の今日のヒット数" />
  }

  const color = hits > 10 ? '#e8002d' : hits > 0 ? '#ff9800' : '#00c853'

  return (
    <div className="flex flex-col items-center justify-center h-full gap-2 py-2">
      <Bookmark className="w-6 h-6 text-[#3d5068]" />
      <div className="text-center">
        <p className="text-4xl font-extrabold tabular-nums" style={{ color }}>{hits}</p>
        <p className="text-[11px] text-[#3d5068] mt-1">Watchlist Hits Today</p>
      </div>
      <Link
        href="/admin/watchlist"
        className="text-[11px] text-blue-400 hover:text-blue-300 transition-colors"
      >
        View watchlist →
      </Link>
    </div>
  )
}

// ── SOC Work Queue Summary Widget ────────────────────────────────

interface WorkQueueSummary {
  urgent: unknown[]; today: unknown[]; week: unknown[]; total: number
  /** 優先度ごとの総数。配列は先頭だけ（アラート 200・インシデント 100 件まで）。 */
  counts?: { urgent: number; today: number; week: number }
}

function SocQueueSummaryWidget() {
  const { data, isLoading, isError } = useQuery<WorkQueueSummary>({
    queryKey: ['soc-queue-summary'],
    queryFn: () => apiFetch('/api/v1/soc/work-queue'),
    refetchInterval: 60_000,
  })

  if (isLoading) {
    return <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">読み込み中...</div>
  }
  // 以前は isError を見ず、失敗で緊急・今日中・今週中がすべて 0 になっていた
  // （「緊急の対応待ちは無い」と読める）。前回の成功値が残っていても、直近が
  // 失敗なら出さない。
  if (isError || !data) {
    return <WidgetFetchFailed what="SOC ワークキューの件数" />
  }

  const urgent = data.counts?.urgent ?? data.urgent?.length ?? 0
  const today  = data.counts?.today  ?? data.today?.length  ?? 0
  const week   = data.counts?.week   ?? data.week?.length   ?? 0

  return (
    <div className="flex flex-col gap-3 h-full py-1">
      <div className="flex items-center justify-between">
        <p className="text-xs text-[#3d5068] font-medium">SOC ワークキュー</p>
        <Link href="/soc-queue" className="text-xs text-blue-400 hover:text-blue-300 transition-colors">
          キューを開く →
        </Link>
      </div>
      <div className="flex gap-3 flex-1">
        <Link href="/soc-queue"
          className="flex-1 flex flex-col items-center justify-center gap-1 rounded-lg border border-red-500/30 bg-red-500/10 hover:bg-red-500/20 transition-colors cursor-pointer">
          <span className="text-2xl font-bold text-red-400">{urgent}</span>
          <span className="text-xs text-red-400/80">緊急</span>
        </Link>
        <Link href="/soc-queue"
          className="flex-1 flex flex-col items-center justify-center gap-1 rounded-lg border border-orange-500/30 bg-orange-500/10 hover:bg-orange-500/20 transition-colors cursor-pointer">
          <span className="text-2xl font-bold text-orange-400">{today}</span>
          <span className="text-xs text-orange-400/80">今日中</span>
        </Link>
        <Link href="/soc-queue"
          className="flex-1 flex flex-col items-center justify-center gap-1 rounded-lg border border-blue-500/30 bg-blue-500/10 hover:bg-blue-500/20 transition-colors cursor-pointer">
          <span className="text-2xl font-bold text-blue-400">{week}</span>
          <span className="text-xs text-blue-400/80">今週中</span>
        </Link>
      </div>
      {urgent > 0 && (
        <p className="text-xs text-red-400 text-center">
          ⚠ 緊急対応が必要なアイテムが {urgent} 件あります
        </p>
      )}
    </div>
  )
}

// ── Quick Actions Widget ──────────────────────────────────────────

function QuickActionsWidget() {
  return (
    <div className="flex items-center gap-3 h-full py-1 flex-wrap">
      <p className="text-xs text-[#3d5068] w-full font-medium">Quick Actions</p>
      <Link
        href="/threat-hunting"
        className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1d2f4a] border border-blue-500/30 text-sm font-medium text-blue-400 hover:bg-[#253d5e] hover:text-blue-300 transition-all"
      >
        <Crosshair className="w-4 h-4" />
        Start Hunt
      </Link>
      <Link
        href="/reports/builder"
        className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1d2f4a] border border-green-500/30 text-sm font-medium text-green-400 hover:bg-[#1a3323] hover:text-green-300 transition-all"
      >
        <FileText className="w-4 h-4" />
        Create Report
      </Link>
      <Link
        href="/ioc"
        className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1d2f4a] border border-orange-500/30 text-sm font-medium text-orange-400 hover:bg-[#3a2510] hover:text-orange-300 transition-all"
      >
        <Search className="w-4 h-4" />
        Check IOC
      </Link>
      <Link
        href="/admin/security-scorecard"
        className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1d2f4a] border border-purple-500/30 text-sm font-medium text-purple-400 hover:bg-[#2a1a40] hover:text-purple-300 transition-all"
      >
        <ShieldCheck className="w-4 h-4" />
        View Scorecard
      </Link>
    </div>
  )
}

// ── Threat Map Widget ─────────────────────────────────────────────

interface GeoThreat { country: string; flag: string; count: number; severity: 'critical' | 'high' | 'medium' | 'low' }

// 読み込み中のプレースホルダの高さ。以前は Math.random() で、描画のたびに
// 変わっていました。骨組みとしては動きますが、このファイルに乱数が
// 一つでもあると「表示している数字が作り物か」を機械的に確かめられません。
const SKELETON_BAR_HEIGHTS = [45, 70, 35, 85, 55, 25, 65]

/**
 * ウィジェット単位の「出せません」。
 *
 * 作り物を出すよりは何も出さない方がましで、何も出さないよりは
 * 「出せない」と言う方がましです。
 */
function WidgetUnavailable({ what }: { what: string }) {
  return (
    <div className="flex flex-col items-center justify-center h-28 text-center gap-1">
      <p className="text-xs text-[#7d92b0]">{what}は取得できません</p>
      <p className="text-[10px] text-[#3d5068]">
        このデータを生成する処理がまだありません
      </p>
    </div>
  )
}

// ここには FALLBACK_GEO_THREATS という配列がありました。中国142件 critical、
// ロシア89件、北朝鮮54件 — 発明された攻撃元です。API が失敗したときだけでなく
// 空を返したときにも表示され、しかも alerts に src_country 列は存在しないので、
// この問い合わせは必ず失敗します。つまり SOC のダッシュボードに出ていた
// 攻撃元の国は、一度も本物だったことがありません。
//
// 空の状態より悪いのはこちらです。空は「まだ何も無い」ですが、これは
// 「北朝鮮から54件来ている」という、事実でない具体的な主張です。

// geo-stats は 501（GeoIP の付与が無い）。一覧に載っている間は問い合わせ自体を
// 走らせない —— 子を描かないので ThreatMapWidgetLive の useQuery は呼ばれない。
function ThreatMapWidget() {
  return (
    <Unoffered feature="alert-geoip" variant="section">
      <ThreatMapWidgetLive />
    </Unoffered>
  )
}

function ThreatMapWidgetLive() {
  const { data, isLoading, error } = useQuery<{ data?: GeoThreat[]; threats?: GeoThreat[] }>({
    queryKey: ['dashboard-threat-map'],
    queryFn: () => apiFetch<{ data?: GeoThreat[]; threats?: GeoThreat[] }>('/api/v1/alerts/geo-stats'),
    refetchInterval: 300_000,
    retry: false,
  })

  const threats: GeoThreat[] = data?.data ?? data?.threats ?? []
  const maxCount = Math.max(...threats.map(t => t.count), 1)

  if (error) {
    return <WidgetUnavailable what="攻撃元の国別分布" />
  }

  if (isLoading) {
    return (
      <div className="space-y-2 animate-pulse">
        {[1, 2, 3, 4, 5].map(i => <div key={i} className="h-8 bg-[#19253d]/60 rounded-sm" />)}
      </div>
    )
  }

  const severityColor = (s: string) =>
    s === 'critical' ? '#ef4444' : s === 'high' ? '#f97316' : s === 'medium' ? '#eab308' : '#3b82f6'

  return (
    <div className="space-y-2">
      <p className="text-[10px] text-[#3d5068] uppercase tracking-wider mb-3">
        トップ送信元国 (直近 24h)
      </p>
      {threats.slice(0, 6).map(t => (
        <div key={t.country} className="flex items-center gap-2">
          <span className="text-base shrink-0">{t.flag}</span>
          <span className="text-xs text-[#e2e8f4] w-28 truncate shrink-0">{t.country}</span>
          <div className="flex-1 h-1.5 bg-[#19253d] rounded-full overflow-hidden">
            <div className="h-full rounded-full transition-all"
              style={{ width: `${(t.count / maxCount) * 100}%`, background: severityColor(t.severity) }} />
          </div>
          <span className="text-xs font-bold w-8 text-right shrink-0"
            style={{ color: severityColor(t.severity) }}>
            {t.count}
          </span>
        </div>
      ))}
    </div>
  )
}

// ── Kill Chain Coverage Widget ────────────────────────────────────

const KILL_CHAIN_STAGES = [
  { id: 'recon',      label: '偵察',         color: '#6366f1' },
  { id: 'weaponize',  label: '兵器化',       color: '#8b5cf6' },
  { id: 'delivery',   label: '配送',         color: '#ec4899' },
  { id: 'exploit',    label: '攻撃',         color: '#ef4444' },
  { id: 'install',    label: 'インストール', color: '#f97316' },
  { id: 'c2',         label: 'C2',           color: '#eab308' },
  { id: 'actions',    label: '目的実行',     color: '#10b981' },
]

/**
 * 取得に失敗したウィジェットの表示。
 *
 * `WidgetUnavailable`（処理がまだ無い）とは別物。こちらは「経路はあるが今回は
 * 読めなかった」で、**0 件・該当なしとは読めないように**言う。
 */
function WidgetFetchFailed({ what }: { what: string }) {
  return (
    <div className="flex flex-col items-center justify-center h-28 text-center gap-1">
      <p className="text-xs text-[#e8002d]">{what}を取得できませんでした</p>
      <p className="text-[10px] text-[#3d5068]">0 件ではありません。時間をおいて再読み込みしてください</p>
    </div>
  )
}

/** 画面本体が取得して、複数のウィジェットへ配る値。 */
type SharedSource = 'alerts' | 'agents' | 'incidents' | 'compliance'

const SHARED_SOURCE_LABEL: Record<SharedSource, string> = {
  alerts: 'アラート',
  agents: 'エージェント',
  incidents: 'インシデント',
  compliance: 'コンプライアンススコア',
}

/**
 * ウィジェットが画面本体のどの値を使うか。ここに載せたウィジェットは、
 * その取得が失敗したとき `[]` から数えた 0 件を出さず、WidgetFetchFailed になる。
 * 自分で取得するウィジェットは載せない（各自が isError を見る）。
 */
const WIDGET_SOURCES: Partial<Record<WidgetType, SharedSource[]>> = {
  quick_stats: inEdition('incidents') ? ['agents', 'incidents'] : ['agents'], // アラートの件数は自分で取得
  alert_summary: ['alerts'],
  recent_alerts: ['alerts'],
  agent_status: ['agents'],
  agent_stats: ['agents'],
  incident_list: ['incidents'],
  active_incidents_count: ['incidents'],
  compliance_score: ['compliance'],
  security_score: ['compliance'],
}

/** ウィジェットが要る機能。この版に無いものは、並べも追加候補にも出さない。 */
const WIDGET_FEATURE: Partial<Record<WidgetType, EditionFeature>> = {
  incident_list: 'incidents',
  active_incidents: 'incidents',
  active_incidents_count: 'incidents',
  compliance_score: 'compliance',
  security_score: 'compliance',
  threat_feeds: 'threat_feeds',
  nist_score: 'scorecard',
  watchlist_hits: 'watchlist',
  quick_actions: 'quick_actions',
  ioc_hits: 'ioc',
  alert_heatmap: 'alert_heatmap',
  soc_queue_summary: 'soc_queue',
}

function widgetInEdition(type: WidgetType): boolean {
  const feature = WIDGET_FEATURE[type]
  return feature === undefined || inEdition(feature)
}

function KillChainWidget() {
  // ここには取得に失敗すると「偵察 12・攻撃 41…」の架空の件数を返す catch が
  // ありました（2026-12-18 の見直し B3）。失敗は失敗として出します。
  const { data, isLoading, isError } = useQuery<{ data?: KillChainStageRow[] }>({
    queryKey: ['dashboard-kill-chain'],
    queryFn: () => apiFetch<{ data?: KillChainStageRow[] }>('/api/v1/alerts/kill-chain-stats'),
    refetchInterval: 300_000,
    retry: false,
  })

  const stages = killChainCounts(data?.data)
  const maxVal  = Math.max(...Object.values(stages), 1)

  if (isError) {
    return <WidgetFetchFailed what="Kill Chain ステージ別の検知数" />
  }

  if (isLoading) {
    return (
      <div className="flex items-end gap-1 h-28 animate-pulse">
        {KILL_CHAIN_STAGES.map(s => (
          <div key={s.id} className="flex-1 bg-[#19253d]/60 rounded-t" style={{ height: `${SKELETON_BAR_HEIGHTS[KILL_CHAIN_STAGES.indexOf(s) % SKELETON_BAR_HEIGHTS.length]}%` }} />
        ))}
      </div>
    )
  }

  return (
    <div>
      <p className="text-[10px] text-[#3d5068] uppercase tracking-wider mb-3">
        Kill Chain ステージ別検知数 (直近 30 日)
      </p>
      <div className="flex items-end gap-1 h-24">
        {KILL_CHAIN_STAGES.map(s => {
          const val = stages[s.id] ?? 0
          const pct = maxVal > 0 ? (val / maxVal) * 100 : 0
          return (
            <div key={s.id} className="flex-1 flex flex-col items-center gap-1">
              <span className="text-[9px] text-[#3d5068] tabular-nums">{val || ''}</span>
              <div className="w-full rounded-t transition-all"
                style={{ height: `${Math.max(pct, val > 0 ? 8 : 0)}%`, background: s.color, opacity: 0.8 }} />
            </div>
          )
        })}
      </div>
      <div className="flex gap-1 mt-1">
        {KILL_CHAIN_STAGES.map(s => (
          <div key={s.id} className="flex-1 text-center">
            <p className="text-[8px] text-[#3d5068] truncate">{s.label}</p>
          </div>
        ))}
      </div>
    </div>
  )
}

// ── IOC Hits Widget ───────────────────────────────────────────────

interface IocHit { value: string; type: string; hit_count: number; last_seen: string }

function IocHitsWidget() {
  // ここには取得に失敗すると `evil.ru`・`185.220.101.x` などの架空の IOC を
  // 本物の一致として返す catch がありました（2026-12-18 の見直し B3）。
  // サーバ（ioc_handler.go の TopHits）は `{"hits": [...]}` を返す。
  const { data, isLoading, isError } = useQuery<{ hits?: IocHit[] }>({
    queryKey: ['dashboard-ioc-hits'],
    queryFn: () => apiFetch<{ hits?: IocHit[] }>('/api/v1/ioc/top-hits'),
    refetchInterval: 60_000,
    retry: false,
  })

  const rawHits = data?.hits
  const hits: IocHit[] = Array.isArray(rawHits) ? rawHits : []

  if (isError) {
    return <WidgetFetchFailed what="IOC マッチ" />
  }

  if (isLoading) {
    return (
      <div className="space-y-2 animate-pulse">
        {[1, 2, 3].map(i => <div key={i} className="h-9 bg-[#19253d]/60 rounded-sm" />)}
      </div>
    )
  }

  if (hits.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-[#3d5068] text-sm">
        直近 30 日の IOC マッチなし
      </div>
    )
  }

  const typeColor = (t: string) =>
    t === 'ip' ? 'bg-red-900/30 text-red-300' :
    t === 'domain' ? 'bg-orange-900/30 text-orange-300' :
    'bg-purple-900/30 text-purple-300'

  return (
    <div className="space-y-1.5">
      <p className="text-[10px] text-[#3d5068] uppercase tracking-wider mb-2">
        Top IOCマッチ (直近 30 日)
      </p>
      {hits.slice(0, 5).map((h, i) => (
        <div key={i} className="flex items-center gap-2 px-2 py-1.5 rounded-sm bg-[#19253d]/50">
          <span className={`text-[9px] px-1.5 py-0.5 rounded-sm font-semibold shrink-0 ${typeColor(h.type)}`}>
            {h.type.toUpperCase()}
          </span>
          <span className="text-xs text-[#e2e8f4] font-mono flex-1 truncate">{h.value}</span>
          <span className="text-xs font-bold text-red-400 shrink-0">{h.hit_count}</span>
        </div>
      ))}
    </div>
  )
}

// ── Alert Heatmap Widget — 24h × 7d grid ─────────────────────────

interface HeatmapCell { day: number; hour: number; count: number }

function AlertHeatmapWidget() {
  const { data, isLoading, error: heatmapError } = useQuery<{ data?: HeatmapCell[] }>({
    queryKey: ['dashboard-alert-heatmap'],
    // ここには「もっともらしいモックデータ」を生成する catch がありました。
    // 平日と業務時間に山を作り、乱数で件数を振った 7×24 の格子です。
    // /api/v1/alerts/heatmap にはルートが存在しないので毎回 404 になり、
    // つまりこのヒートマップに出ていた件数は、一度も本物だったことが
    // ありません。時間帯ごとのアラート傾向は SOC がシフトを決める材料です。
    queryFn: () => apiFetch<{ data?: HeatmapCell[] }>('/api/v1/alerts/heatmap'),
    staleTime: 300_000,
    retry: false,
  })

  const cells: HeatmapCell[] = data?.data ?? []

  if (heatmapError) {
    return <WidgetUnavailable what="時間帯別のアラート分布" />
  }

  const DAYS = ['日', '月', '火', '水', '木', '金', '土']
  const maxCount = cells.length > 0 ? Math.max(...cells.map(c => c.count), 1) : 1

  const cellColor = (count: number) => {
    if (count === 0) return '#0d1220'
    const pct = count / maxCount
    if (pct > 0.75) return '#e8002d'
    if (pct > 0.5)  return '#ff6b35'
    if (pct > 0.25) return '#ff9800'
    return '#1a6bff'
  }

  if (isLoading) {
    return <div className="h-32 bg-[#19253d]/40 rounded-sm animate-pulse" />
  }

  return (
    <div>
      <p className="text-[10px] text-[#3d5068] uppercase tracking-wider mb-3">
        アラート発生パターン (曜日 × 時間帯)
      </p>
      {/* Hour axis header */}
      <div className="flex items-center gap-0.5 mb-1 ml-6">
        {Array.from({ length: 24 }, (_, h) => (
          <div key={h} className="flex-1 text-center text-[8px] text-[#3d5068]">
            {h % 6 === 0 ? `${h}h` : ''}
          </div>
        ))}
      </div>
      {/* Grid rows */}
      <div className="space-y-0.5">
        {DAYS.map((day, d) => (
          <div key={d} className="flex items-center gap-0.5">
            <span className="text-[9px] text-[#5a6a7a] w-5 shrink-0 text-right mr-1">{day}</span>
            {Array.from({ length: 24 }, (_, h) => {
              const cell = cells.find(c => c.day === d && c.hour === h)
              const count = cell?.count ?? 0
              return (
                <div
                  key={h}
                  className="flex-1 rounded-xs transition-all cursor-default"
                  style={{ height: 14, backgroundColor: cellColor(count) }}
                  title={`${day}曜 ${h}時: ${count}件`}
                />
              )
            })}
          </div>
        ))}
      </div>
      {/* Legend */}
      <div className="flex items-center gap-2 mt-2 justify-end">
        {[
          { color: '#0d1220', label: '0' },
          { color: '#1a6bff', label: '低' },
          { color: '#ff9800', label: '中' },
          { color: '#ff6b35', label: '高' },
          { color: '#e8002d', label: '最高' },
        ].map(({ color, label }) => (
          <div key={label} className="flex items-center gap-1">
            <div className="w-3 h-2 rounded-xs" style={{ backgroundColor: color }} />
            <span className="text-[9px] text-[#3d5068]">{label}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

// ── Widget card wrapper ───────────────────────────────────────────

function WidgetCard({
  widget,
  editMode,
  onHide,
  minimized,
  onMinimize,
  children,
}: {
  widget: WidgetDef
  editMode: boolean
  onHide: () => void
  minimized: boolean
  onMinimize: () => void
  children: React.ReactNode
}) {
  const Icon = WIDGET_ICONS[widget.type]
  // スマートフォン: 常に全幅 / タブレット: 2列 / PC: 3列レイアウト
  const colSpan = widget.position.w === 3
    ? 'col-span-1 sm:col-span-2 lg:col-span-3'
    : widget.position.w === 2
      ? 'col-span-1 sm:col-span-2 lg:col-span-2'
      : 'col-span-1'

  return (
    <div className={`bg-[#0d1220] rounded-xl border flex flex-col overflow-hidden transition-all ${colSpan} ${
      editMode ? 'border-blue-500/60 ring-1 ring-blue-500/20' : 'border-[#1e2d42]'
    }`}>
      {/* Title bar */}
      <div className="flex items-center gap-2 px-4 py-3 border-b border-[#1e2d42] bg-[#0d1220]/80 select-none">
        {editMode && (
          <GripVertical className="w-4 h-4 text-blue-400/70 shrink-0 cursor-grab" />
        )}
        {!editMode && (
          <GripVertical className="w-4 h-4 text-gray-600 shrink-0" />
        )}
        <Icon className="w-4 h-4 text-blue-400 shrink-0" />
        <span className="text-sm font-semibold text-[#e2e8f4] flex-1">{WIDGET_LABELS[widget.type]}</span>

        {/* Minimize toggle */}
        {!editMode && (
          <button
            onClick={onMinimize}
            className="p-1 rounded-sm text-[#3d5068] hover:text-[#7d92b0] hover:bg-[#1d2f4a] transition-colors"
            title={minimized ? '展開' : '最小化'}
          >
            {minimized ? (
              <svg className="w-3.5 h-3.5" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2">
                <polyline points="2,9 7,4 12,9" />
              </svg>
            ) : (
              <svg className="w-3.5 h-3.5" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2">
                <polyline points="2,5 7,10 12,5" />
              </svg>
            )}
          </button>
        )}

        {/* Hide (X) button in edit mode */}
        {editMode && (
          <button
            onClick={onHide}
            className="p-1 rounded-sm text-[#3d5068] hover:text-red-400 hover:bg-red-900/30 transition-colors"
            title="ウィジェットを非表示"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      {/* Content */}
      {!minimized && (
        <div className="p-4 flex-1">
          {children}
        </div>
      )}
    </div>
  )
}

// ── Main page ────────────────────────────────────────────────────

export default function DashboardPage() {
  const qc = useQueryClient()
  const canWrite = useCanWrite()
  const [editMode, setEditMode] = useState(false)
  const [minimized, setMinimized] = useState<Set<string>>(new Set())
  const [showAddDropdown, setShowAddDropdown] = useState(false)

  // ── Widget visibility — localStorage as source of truth ─────
  const [visibleWidgets, setVisibleWidgets] = useState<string[]>(() => {
    if (typeof window === 'undefined') return DEFAULT_VISIBLE_IDS
    const saved = localStorage.getItem(LS_KEY)
    return saved ? JSON.parse(saved) : DEFAULT_VISIBLE_IDS
  })

  const hideWidget = useCallback((id: string) => {
    setVisibleWidgets(prev => {
      const next = prev.filter(w => w !== id)
      localStorage.setItem(LS_KEY, JSON.stringify(next))
      return next
    })
  }, [])

  const showWidget = useCallback((id: string) => {
    setVisibleWidgets(prev => {
      if (prev.includes(id)) return prev
      const next = [...prev, id]
      localStorage.setItem(LS_KEY, JSON.stringify(next))
      return next
    })
  }, [])

  const resetLayout = useCallback(() => {
    setVisibleWidgets(DEFAULT_VISIBLE_IDS)
    setMinimized(new Set())
    localStorage.setItem(LS_KEY, JSON.stringify(DEFAULT_VISIBLE_IDS))
  }, [])

  const toggleMinimize = useCallback((id: string) => {
    setMinimized(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  // ── Preferences sync (server-side) ───────────────────────────
  const prefsLoaded = useRef(false)
  // サーバは {user_id, widgets} をそのまま返し、保存も {widgets} を読みます。
  // 以前は preferences で包んで送り・読んでいたので、**保存は毎回空振りし
  // （widgets が無いので 0 件で上書き）、読み込みも常に undefined** でした。
  const { data: prefsData } = useQuery<{ widgets?: Array<{ id: string; visible: boolean }> }>({
    queryKey: ['dashboard-preferences'],
    queryFn: () => apiFetch('/api/v1/dashboard/preferences'),
    staleTime: Infinity,
    enabled: inEdition('dashboard_preferences'),
  })

  useEffect(() => {
    if (prefsLoaded.current) return
    if (!prefsData) return
    // Only use server prefs if localStorage is empty (first visit)
    const lsVal = typeof window !== 'undefined' ? localStorage.getItem(LS_KEY) : null
    if (!lsVal) {
      // サーバの既定（未保存の利用者に返す 6 つ）は、この画面の部品名と
      // 違う名前です。知らない名前だけで並べると**何も出ない**ので、
      // この画面が知っている部品だけを採ります。1 つも無ければ手元の既定のまま。
      const saved = prefsData?.widgets
      const ids = (saved ?? []).filter(w => w.visible && ALL_WIDGET_IDS.includes(w.id)).map(w => w.id)
      if (ids.length > 0) {
        setVisibleWidgets(ids)
        localStorage.setItem(LS_KEY, JSON.stringify(ids))
      }
    }
    prefsLoaded.current = true
  }, [prefsData])

  // Save preferences to server when visibleWidgets changes
  const savePrefs = useMutation({
    mutationFn: (ids: string[]) =>
      apiFetch('/api/v1/dashboard/preferences', {
        method: 'PUT',
        body: JSON.stringify({
          widgets: ALL_WIDGET_IDS.map((id, order) => ({ id, visible: ids.includes(id), order })),
        }),
      }),
  })

  useEffect(() => {
    if (!prefsLoaded.current) return
    if (canWrite) savePrefs.mutate(visibleWidgets)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visibleWidgets])

  // ── Data queries ─────────────────────────────────────────────
  // この 4 本は、以前は失敗すると既定値の `[]` になり、それを受け取るウィジェットは
  // 「クリティカル 0」「オンライン 0 台」「インシデントなし」と出していた
  // （上の帯だけが失敗を言い、カードは 0 件に見えた）。失敗は `failed` に集め、
  // renderWidgetContent がその値を使うウィジェットを「取得できませんでした」に替える。
  const { data: alerts = [], isLoading: alertsLoading, isError: alertsError } = useQuery<AlertItem[]>({
    queryKey: ['dashboard-alerts'],
    queryFn: () => apiFetchList<AlertItem>('/api/v1/alerts?per_page=5'),
    refetchInterval: 30_000,
  })

  const { data: agentCounts, isLoading: agentsLoading, isError: agentsError } = useQuery<AgentCounts>({
    queryKey: ['dashboard-agents'],
    queryFn: fetchAgentCounts,
    refetchInterval: 30_000,
  })

  const { data: openIncidents, isLoading: incidentsLoading, isError: incidentsError } = useQuery<OpenIncidents>({
    queryKey: ['dashboard-incidents'],
    queryFn: fetchOpenIncidents,
    refetchInterval: 30_000,
    enabled: inEdition('incidents'),
  })

  const { data: complianceScores = [], isError: complianceError } = useQuery<ComplianceScore[]>({
    queryKey: ['dashboard-compliance'],
    queryFn: () => apiFetchList<ComplianceScore>('/api/v1/compliance/scores'),
    refetchInterval: 60_000,
    retry: false,
    enabled: inEdition('compliance'),
  })

  const failed: Record<SharedSource, boolean> = {
    alerts: alertsError,
    // 値が無いまま（オフラインで問い合わせが保留など）も、0 件とは出さない。
    agents: agentsError || !agentCounts,
    incidents: incidentsError || !openIncidents,
    compliance: complianceError,
  }

  const isLoading = alertsLoading || agentsLoading || incidentsLoading

  const refreshAll = () => {
    qc.invalidateQueries({ queryKey: ['dashboard-alerts'] })
    qc.invalidateQueries({ queryKey: ['dashboard-agents'] })
    qc.invalidateQueries({ queryKey: ['dashboard-incidents'] })
    qc.invalidateQueries({ queryKey: ['dashboard-active-incidents'] })
    qc.invalidateQueries({ queryKey: ['dashboard-unresolved-alerts'] })
    qc.invalidateQueries({ queryKey: ['dashboard-alert-stats'] })
    qc.invalidateQueries({ queryKey: ['soc-metrics-kpi'] })
    qc.invalidateQueries({ queryKey: ['dashboard-compliance'] })
    qc.invalidateQueries({ queryKey: ['dashboard-alert-trend'] })
    qc.invalidateQueries({ queryKey: ['dashboard-top-endpoints'] })
    qc.invalidateQueries({ queryKey: ['dashboard-detection-rate'] })
    qc.invalidateQueries({ queryKey: ['dashboard-threat-feeds'] })
  }

  // Compute which widgets are visible and which are hidden
  const activeWidgets = DEFAULT_WIDGETS.filter(w => visibleWidgets.includes(w.id) && widgetInEdition(w.type))
  // 「追加できる部品」の一覧（入口）には、未提供の部品を並べない。
  // 既に配置している人には ThreatMapWidget が「未提供」と書く。
  const hiddenWidgets = DEFAULT_WIDGETS.filter(w =>
    !visibleWidgets.includes(w.id) && widgetInEdition(w.type) && !(w.type === 'threat_map' && isUnoffered('alert-geoip')))

  function renderWidgetContent(widget: WidgetDef) {
    const missing = (WIDGET_SOURCES[widget.type] ?? []).filter(s => failed[s])
    if (missing.length > 0) {
      return <WidgetFetchFailed what={missing.map(s => SHARED_SOURCE_LABEL[s]).join('・')} />
    }
    switch (widget.type) {
      case 'quick_stats':
        return agentCounts && <QuickStatsWidget agents={agentCounts} incidents={openIncidents} />
      case 'alert_summary':
        return <AlertSummaryWidget alerts={alerts} />
      case 'agent_status':
        return agentCounts && <AgentStatusWidget agents={agentCounts} />
      case 'incident_list':
        return openIncidents && <IncidentListWidget incidents={openIncidents.items.slice(0, LIST_ROWS)} />
      case 'compliance_score':
        return <ComplianceScoreWidget scores={complianceScores} />
      case 'severity_chart':
        return <SeverityChartWidget />
      case 'alert_trend':
        return <AlertTrendWidget />
      case 'top_endpoints':
        return <TopEndpointsWidget />
      case 'detection_rate':
        return <DetectionRateWidget />
      case 'agent_stats':
        return agentCounts && <AgentStatsWidget agents={agentCounts} />
      case 'recent_alerts':
        return <RecentAlertsWidget alerts={alerts} />
      case 'active_incidents':
        return <ActiveIncidentsWidget />
      case 'security_score':
        return <SecurityScoreWidget scores={complianceScores} />
      case 'threat_feeds':
        return <ThreatFeedsWidget />
      case 'nist_score':
        return <NistScoreWidget />
      case 'active_incidents_count':
        return openIncidents && <ActiveIncidentsCountWidget incidents={openIncidents} />
      case 'ai_insight':
        return <AIInsightWidget />
      case 'watchlist_hits':
        return <WatchlistHitsWidget />
      case 'quick_actions':
        return <QuickActionsWidget />
      case 'threat_map':
        return <ThreatMapWidget />
      case 'kill_chain':
        return <KillChainWidget />
      case 'ioc_hits':
        return <IocHitsWidget />
      case 'alert_heatmap':
        return <AlertHeatmapWidget />
      case 'soc_queue_summary':
        return <SocQueueSummaryWidget />
    }
  }

  return (
    <div className="min-h-screen bg-gray-900 p-6" onClick={() => setShowAddDropdown(false)}>
      {/* 以前ここには「表示が最新でない可能性があります」と出る帯があり、
          対象は20本あるクエリのうち3本だけでした。取得できていないことと
          古いことは別で、0件と出ているカードが古い0なのか不明な0なのかは
          運用上まったく違います。 */}
      <PageDataUnavailable className="mb-4" />
      <PageSaveFailed className="mb-4" />
      {/* Header */}
      <div className="flex items-center justify-between mb-6">
        <div className="flex items-center gap-3">
          <LayoutDashboard className="w-6 h-6 text-blue-400" />
          <div>
            <h1 className="text-xl font-bold text-white">ダッシュボード</h1>
            <p className="text-xs text-[#3d5068] mt-0.5">セキュリティ概況</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={refreshAll}
            className="flex items-center gap-1.5 px-3 py-1.5 text-sm text-[#3d5068] bg-[#0d1220] border border-[#1e2d42] rounded-lg hover:bg-[#1d2f4a] hover:text-white transition-colors"
            title="データを更新"
          >
            <RefreshCw className="w-4 h-4" />
            更新
          </button>

          {editMode && (
            <>
              {/* Reset Layout button */}
              <button
                onClick={resetLayout}
                className="flex items-center gap-1.5 px-3 py-1.5 text-sm text-[#3d5068] bg-[#0d1220] border border-[#1e2d42] rounded-lg hover:bg-[#1d2f4a] hover:text-white transition-colors"
                title="レイアウトをデフォルトに戻す"
              >
                <RotateCcw className="w-4 h-4" />
                リセット
              </button>

              {/* Add Widget dropdown */}
              {hiddenWidgets.length > 0 && (
                <div className="relative">
                  <button
                    onClick={e => { e.stopPropagation(); setShowAddDropdown(v => !v) }}
                    className="flex items-center gap-1.5 px-3 py-1.5 text-sm text-[#3d5068] bg-[#0d1220] border border-[#1e2d42] rounded-lg hover:bg-[#1d2f4a] hover:text-white transition-colors"
                  >
                    <Plus className="w-4 h-4" />
                    ウィジェット追加
                  </button>
                  {showAddDropdown && (
                    <div
                      className="absolute right-0 top-10 z-50 bg-[#0d1220] border border-gray-600 rounded-xl shadow-xl py-1 min-w-[200px]"
                      onClick={e => e.stopPropagation()}
                    >
                      <p className="text-[10px] text-[#3d5068] uppercase tracking-wider px-3 py-1.5">
                        非表示のウィジェット
                      </p>
                      {hiddenWidgets.map(w => {
                        const Icon = WIDGET_ICONS[w.type]
                        return (
                          <button
                            key={w.id}
                            onClick={() => { showWidget(w.id); setShowAddDropdown(false) }}
                            className="w-full flex items-center gap-2.5 px-3 py-2 text-sm text-[#7d92b0] hover:bg-[#1d2f4a] hover:text-white transition-colors"
                          >
                            <Icon className="w-4 h-4 text-blue-400 shrink-0" />
                            {WIDGET_LABELS[w.type]}
                          </button>
                        )
                      })}
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {/* Customize / Done button (admin/analyst only) */}
          {canWrite && (
            <button
              onClick={() => { setEditMode(v => !v); setShowAddDropdown(false) }}
              className={`flex items-center gap-1.5 px-3 py-1.5 text-sm rounded-lg border transition-colors ${
                editMode
                  ? 'bg-blue-600 border-blue-500 text-white hover:bg-blue-500'
                  : 'bg-[#0d1220] border-[#1e2d42] text-[#3d5068] hover:bg-[#1d2f4a] hover:text-white'
              }`}
            >
              <Settings2 className="w-4 h-4" />
              {editMode ? '完了' : 'カスタマイズ'}
            </button>
          )}
        </div>
      </div>

      {/* Edit mode banner */}
      {editMode && (
        <div className="mb-4 px-4 py-3 bg-blue-900/30 border border-blue-500/40 rounded-xl flex items-center gap-3">
          <Settings2 className="w-4 h-4 text-blue-400 shrink-0" />
          <p className="text-sm text-blue-300">
            編集モード — 各ウィジェットの <X className="w-3 h-3 inline" /> ボタンで非表示にできます。
            「ウィジェット追加」から非表示のウィジェットを再表示できます。
          </p>
        </div>
      )}

      {/* Loading state */}
      {isLoading && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 animate-pulse">
          <div className="col-span-1 sm:col-span-2 lg:col-span-3 h-32 bg-[#0d1220] rounded-xl border border-[#1e2d42]" />
          <div className="col-span-1 sm:col-span-2 h-48 bg-[#0d1220] rounded-xl border border-[#1e2d42]" />
          <div className="col-span-1 h-48 bg-[#0d1220] rounded-xl border border-[#1e2d42]" />
          <div className="col-span-1 sm:col-span-2 h-48 bg-[#0d1220] rounded-xl border border-[#1e2d42]" />
          <div className="col-span-1 h-48 bg-[#0d1220] rounded-xl border border-[#1e2d42]" />
          <div className="col-span-1 sm:col-span-2 lg:col-span-3 h-40 bg-[#0d1220] rounded-xl border border-[#1e2d42]" />
        </div>
      )}

      {/* Widget grid */}
      {!isLoading && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {activeWidgets.map(widget => (
            <WidgetCard
              key={widget.id}
              widget={widget}
              editMode={editMode}
              onHide={() => hideWidget(widget.id)}
              minimized={minimized.has(widget.id)}
              onMinimize={() => toggleMinimize(widget.id)}
            >
              {renderWidgetContent(widget)}
            </WidgetCard>
          ))}
          {activeWidgets.length === 0 && (
            <div className="col-span-3 text-center py-20 text-gray-600">
              <LayoutDashboard className="w-12 h-12 mx-auto mb-3 opacity-30" />
              <p className="text-sm">表示するウィジェットがありません</p>
              <button
                onClick={() => setEditMode(true)}
                className="text-xs text-blue-400 hover:text-blue-300 mt-2 underline"
              >
                カスタマイズからウィジェットを追加
              </button>
            </div>
          )}
        </div>
      )}

      {/* Hidden widgets summary when in edit mode */}
      {editMode && hiddenWidgets.length > 0 && (
        <div className="mt-6 p-4 bg-[#0d1220]/50 border border-dashed border-[#1e2d42] rounded-xl">
          <p className="text-xs text-[#3d5068] mb-3 flex items-center gap-1.5">
            <EyeOff className="w-3.5 h-3.5" />
            非表示のウィジェット ({hiddenWidgets.length}件)
          </p>
          <div className="flex flex-wrap gap-2">
            {hiddenWidgets.map(w => {
              const Icon = WIDGET_ICONS[w.type]
              return (
                <button
                  key={w.id}
                  onClick={() => showWidget(w.id)}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#19253d]/60 border border-gray-600 text-[#3d5068] hover:text-white hover:border-blue-500 hover:bg-blue-900/20 transition-all text-xs"
                >
                  <Plus className="w-3 h-3" />
                  <Icon className="w-3 h-3" />
                  {WIDGET_LABELS[w.type]}
                </button>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
