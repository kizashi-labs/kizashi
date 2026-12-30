'use client'

import { useState } from 'react'
import Link from 'next/link'
import { useParams } from 'next/navigation'
import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { inEdition } from '@/lib/edition'
import {
  Activity,
  Shield,
  Terminal,
  RefreshCw,
  Search,
  AlertTriangle,
  ChevronLeft,
  Cpu,
} from 'lucide-react'

import { PageDataUnavailable } from '@/components/PageDataUnavailable'

// ─── 型定義 ───────────────────────────────────────────────────────────────────

interface AgentDetail {
  id: string
  hostname: string
  status: string
}

// GET /api/v1/events の 1 件（server/internal/api/handlers/events_handler.go の List）。
// **項目名は event_type / raw_data / timestamp。** 以前は type / raw_event /
// created_at を読んでいて、行が出ても名前・時刻が空になる形だった。
interface ProcessEvent {
  id: string
  agent_id: string
  event_type: string
  raw_data?: unknown
  timestamp: string
}

// event_type=process の raw_data（端末が送る形。実測 2026-11-23:
// pid ppid action username image_path command_line process_name）。
interface ParsedProcess {
  pid?: number
  ppid?: number
  name?: string
  process_name?: string
  image_path?: string
  command_line?: string
  username?: string
  action?: string // create | terminate
}

interface AlertListResponse {
  total?: number
}

interface ProcessRule {
  process_name: string
  action: string
  severity: string
  enabled: boolean
}

interface ProcessRulesResponse {
  rules: ProcessRule[]
}

// ─── ユーティリティ ───────────────────────────────────────────────────────────

// 起動と終了が同じ種別に入るので、起動を十分に拾えるよう多めに引く（API の上限は 500）。
const EVENT_FETCH_LIMIT = 200

function formatTime(s: string) {
  if (!s) return '—'
  return new Date(s).toLocaleString('ja-JP', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

function truncate(s: string | undefined | null, n: number): string {
  if (!s) return '—'
  return s.length <= n ? s : s.slice(0, n) + '…'
}

// raw_data は API から JSON のまま届く（json.RawMessage）。文字列で来る形も受ける。
function parseProc(raw: unknown): ParsedProcess {
  if (raw && typeof raw === 'object') return raw as ParsedProcess
  if (typeof raw !== 'string') return {}
  try {
    return JSON.parse(raw || '{}')
  } catch {
    return {}
  }
}

function getProcessName(proc: ParsedProcess): string {
  const named = proc.name || proc.process_name
  if (named) return named
  const base = proc.image_path?.split(/[\\/]/).pop()
  return base || '—'
}

// ─── アクションバッジ ─────────────────────────────────────────────────────────

// ルールの action は alert | block | alert_and_block
// （process_block_handler.go の検証）。以前は blocked / alert しか知らず、
// **遮断ルール（block）が「ALLOWED」と表示されていた。** 知らない値は
// 許可に読み替えず、そのまま出す。
function ActionBadge({ action }: { action?: string }) {
  const a = action?.toLowerCase()
  if (a === 'block' || a === 'blocked') {
    return (
      <span className="px-2 py-0.5 rounded-sm text-xs font-medium bg-red-900/50 text-red-300 border border-red-700/40">
        BLOCK
      </span>
    )
  }
  if (a === 'alert_and_block') {
    return (
      <span className="px-2 py-0.5 rounded-sm text-xs font-medium bg-red-900/50 text-red-300 border border-red-700/40">
        ALERT + BLOCK
      </span>
    )
  }
  if (a === 'alert') {
    return (
      <span className="px-2 py-0.5 rounded-sm text-xs font-medium bg-orange-900/50 text-orange-300 border border-orange-700/40">
        ALERT
      </span>
    )
  }
  return (
    <span className="px-2 py-0.5 rounded-sm text-xs font-medium bg-gray-800 text-gray-400 border border-gray-700">
      {action?.toUpperCase() || '—'}
    </span>
  )
}

// ─── ルール重要度バッジ ────────────────────────────────────────────────────────

function RuleSeverityBadge({ severity }: { severity: string }) {
  const s = severity?.toLowerCase()
  const style =
    s === 'critical'
      ? 'bg-red-900/40 text-red-300'
      : s === 'high'
      ? 'bg-orange-900/40 text-orange-300'
      : s === 'medium'
      ? 'bg-yellow-900/40 text-yellow-300'
      : s === 'low'
      ? 'bg-green-900/40 text-green-300'
      : 'bg-gray-800 text-gray-400'
  return (
    <span className={`px-2 py-0.5 rounded-sm text-xs font-medium ${style}`}>
      {severity?.toUpperCase() || '—'}
    </span>
  )
}

// ─── メインページ ─────────────────────────────────────────────────────────────

export default function ProcessesPage() {
  const agentId = useParams<{ id: string }>().id
  const [search, setSearch] = useState('')
  const [autoRefresh, setAutoRefresh] = useState(true)

  // エージェント情報
  const { data: agent } = useQuery<AgentDetail>({
    queryKey: ['agent-detail', agentId],
    queryFn: () => apiFetch<AgentDetail>(`/api/v1/agents/${agentId}`),
    refetchInterval: 30_000,
  })

  // プロセスの起動
  //
  // **種別は process（action=create）。** 以前は type=process_create で引いて
  // いたが、その種別は events に 1 件も無い（実測 2026-11-23: 全端末・直近
  // 7 日で 0 件、ENDPOINT-01 の process は 24 時間で 3,716 件）。画面は常に
  // 「プロセスイベントなし」を出していた。終了（terminate）も同じ種別に入るので、
  // 多めに引いてから起動だけを残す。
  const {
    data: eventsData,
    isLoading: eventsLoading,
    isError: eventsError,
    refetch: refetchEvents,
    isFetching,
  } = useQuery<{ data: ProcessEvent[] }>({
    queryKey: ['agent-process-events', agentId],
    queryFn: () =>
      apiFetch<{ data: ProcessEvent[] }>(
        `/api/v1/events?agent_id=${agentId}&type=process&limit=${EVENT_FETCH_LIMIT}`
      ),
    refetchInterval: autoRefresh ? 10_000 : false,
  })

  // ブロックルール
  const { data: rulesData, isLoading: rulesLoading } = useQuery<ProcessRulesResponse>({
    queryKey: ['agent-process-rules', agentId],
    queryFn: () =>
      // 端末向けの /process-rules/agent/:id は端末の秘密値（X-Agent-Token）で
      // 照合するので、画面から叩くと 401 → /login になる。画面用はこちら（JWT）。
      apiFetch<ProcessRulesResponse>(`/api/v1/process-rules/for-agent/${agentId}`),
    refetchInterval: autoRefresh ? 10_000 : false,
    enabled: inEdition('process_rules'),
  })

  // この端末の未対応アラート
  //
  // 以前はプロセスイベントの action が alert のものを数えていたが、action は
  // create / terminate しか取らないので**作りの上で常に 0** だった。
  // 同じ理由で「ブロック」の数も常に 0 で、遮断だけを数えられる確かな情報源が
  // 無いので出さない（0 を出すと「遮断は起きていない」と読める）。
  const { data: alertsData, isError: alertsError } = useQuery<AlertListResponse>({
    queryKey: ['agent-open-alerts', agentId],
    queryFn: () =>
      apiFetch<AlertListResponse>(`/api/v1/alerts?agent_id=${agentId}&status=open&per_page=1`),
    refetchInterval: autoRefresh ? 30_000 : false,
  })

  const events = (eventsData?.data ?? []).filter(
    (ev) => parseProc(ev.raw_data).action?.toLowerCase() === 'create'
  )
  const rules = rulesData?.rules ?? []
  const openAlerts = alertsError ? null : alertsData?.total

  // 検索フィルタ
  const filteredEvents = events.filter((ev) => {
    if (!search.trim()) return true
    const proc = parseProc(ev.raw_data)
    const name = getProcessName(proc).toLowerCase()
    const cmd = (proc.command_line ?? '').toLowerCase()
    const q = search.toLowerCase()
    return name.includes(q) || cmd.includes(q)
  })

  const hostname = agent?.hostname ?? agentId

  return (
    <div className="min-h-screen bg-gray-900">
      <PageDataUnavailable />
      <div className="max-w-7xl mx-auto p-6 space-y-6">

        {/* ── 戻るリンク ── */}
        <Link
          href={`/agents/${agentId}`}
          className="inline-flex items-center gap-1.5 text-gray-400 hover:text-white text-sm transition-colors"
        >
          <ChevronLeft className="w-4 h-4" />
          {hostname}
        </Link>

        {/* ── ヘッダー ── */}
        <div className="bg-gray-800 rounded-xl border border-gray-700 p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-lg bg-purple-900/40 flex items-center justify-center shrink-0">
                <Cpu className="w-5 h-5 text-purple-400" />
              </div>
              <div>
                <h1 className="text-xl font-bold text-white">ライブプロセス監視</h1>
                <p className="text-gray-400 text-sm mt-0.5">{hostname}</p>
              </div>
            </div>

            {/* 自動更新トグル */}
            <button
              onClick={() => setAutoRefresh((v) => !v)}
              className={`inline-flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium border transition-colors ${
                autoRefresh
                  ? 'bg-blue-900/40 border-blue-700/50 text-blue-300 hover:bg-blue-900/60'
                  : 'bg-gray-700 border-gray-600 text-gray-400 hover:bg-gray-600'
              }`}
            >
              <RefreshCw
                className={`w-4 h-4 ${isFetching && autoRefresh ? 'animate-spin' : ''}`}
              />
              {autoRefresh ? '自動更新 ON' : '自動更新 OFF'}
            </button>
          </div>
        </div>

        {/* ── 統計バー ── */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          {/* 起動 */}
          <div className="bg-gray-800 rounded-lg border border-gray-700 p-4 flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-blue-900/40 flex items-center justify-center shrink-0">
              <Activity className="w-4 h-4 text-blue-400" />
            </div>
            <div>
              <p className="text-gray-400 text-xs">
                直近の起動（最新 {EVENT_FETCH_LIMIT} 件のイベントから）
              </p>
              <p className="text-white text-xl font-bold">{eventsError ? '—' : events.length}</p>
            </div>
          </div>

          {/* アラート */}
          <div className="bg-gray-800 rounded-lg border border-orange-900/30 p-4 flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-orange-900/40 flex items-center justify-center shrink-0">
              <AlertTriangle className="w-4 h-4 text-orange-400" />
            </div>
            <div>
              <p className="text-gray-400 text-xs">未対応のアラート（この端末）</p>
              <p className="text-orange-400 text-xl font-bold">
                {openAlerts == null ? '—' : openAlerts}
              </p>
            </div>
          </div>
        </div>

        {/* ── プロセステーブル ── */}
        <div className="bg-gray-800 rounded-xl border border-gray-700 overflow-hidden">
          {/* テーブルヘッダー + 検索バー */}
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-gray-700">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-gray-400" />
              <span className="text-white text-sm font-semibold">プロセスの起動</span>
            </div>
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-gray-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="プロセス名またはコマンドラインで検索…"
                className="pl-8 pr-3 py-1.5 bg-gray-900 border border-gray-600 rounded-lg text-sm text-white placeholder-gray-500 focus:outline-hidden focus:border-blue-500 w-72"
              />
            </div>
          </div>

          {/* テーブル本体 */}
          {eventsLoading ? (
            <div className="flex items-center justify-center py-12">
              <RefreshCw className="animate-spin w-6 h-6 text-blue-400" />
            </div>
          ) : eventsError ? (
            <div className="py-8 text-center text-red-400 text-sm">
              プロセスイベントの取得に失敗しました
            </div>
          ) : filteredEvents.length === 0 ? (
            <div className="py-8 text-center text-gray-500 text-sm">
              {search ? '検索結果なし' : 'プロセスの起動なし'}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-gray-700 text-gray-500 text-xs">
                    <th className="px-4 py-2.5 text-left font-medium whitespace-nowrap">タイムスタンプ</th>
                    <th className="px-4 py-2.5 text-left font-medium whitespace-nowrap">PID</th>
                    <th className="px-4 py-2.5 text-left font-medium whitespace-nowrap">プロセス名</th>
                    <th className="px-4 py-2.5 text-left font-medium whitespace-nowrap">コマンドライン</th>
                    <th className="px-4 py-2.5 text-left font-medium whitespace-nowrap">親 PID</th>
                    <th className="px-4 py-2.5 text-left font-medium whitespace-nowrap">ユーザー</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.map((ev) => {
                    const proc = parseProc(ev.raw_data)
                    const procName = getProcessName(proc)

                    return (
                      <tr
                        key={ev.id}
                        className="border-b border-gray-700 last:border-0 transition-colors bg-gray-900 hover:bg-gray-800/70"
                      >
                        <td className="px-4 py-2.5 text-gray-400 whitespace-nowrap text-xs">
                          {formatTime(ev.timestamp)}
                        </td>
                        <td className="px-4 py-2.5 text-gray-300 font-mono text-xs whitespace-nowrap">
                          {proc.pid ?? '—'}
                        </td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span className="font-mono text-white text-xs">{procName}</span>
                        </td>
                        <td className="px-4 py-2.5 text-gray-400 font-mono text-xs max-w-xs">
                          <span title={proc.command_line ?? ''}>
                            {truncate(proc.command_line, 50)}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-gray-400 font-mono text-xs whitespace-nowrap">
                          {proc.ppid ?? '—'}
                        </td>
                        <td className="px-4 py-2.5 text-gray-300 text-xs whitespace-nowrap">
                          {proc.username || '—'}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* ── ブロックルール ── */}
        {inEdition('process_rules') && <div className="bg-gray-800 rounded-xl border border-gray-700 overflow-hidden">
          <div className="flex items-center gap-2 px-5 py-4 border-b border-gray-700">
            <Shield className="w-4 h-4 text-red-400" />
            <span className="text-white text-sm font-semibold">ブロックルール</span>
          </div>

          {rulesLoading ? (
            <div className="flex items-center justify-center py-8">
              <RefreshCw className="animate-spin w-5 h-5 text-blue-400" />
            </div>
          ) : rules.length === 0 ? (
            <div className="py-8 text-center text-gray-500 text-sm">
              ブロックルールなし
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-gray-700 text-gray-500 text-xs">
                    <th className="px-4 py-2.5 text-left font-medium">プロセス名</th>
                    <th className="px-4 py-2.5 text-left font-medium">アクション</th>
                    <th className="px-4 py-2.5 text-left font-medium">重要度</th>
                    <th className="px-4 py-2.5 text-left font-medium">有効</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule, i) => (
                    <tr
                      key={i}
                      className={`border-b border-gray-700 last:border-0 ${
                        rule.enabled ? 'bg-gray-900' : 'bg-gray-900/50 opacity-60'
                      }`}
                    >
                      <td className="px-4 py-2.5 font-mono text-white text-xs">
                        {rule.process_name || '—'}
                      </td>
                      <td className="px-4 py-2.5">
                        <ActionBadge action={rule.action} />
                      </td>
                      <td className="px-4 py-2.5">
                        <RuleSeverityBadge severity={rule.severity} />
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`px-2 py-0.5 rounded-sm text-xs font-medium ${
                            rule.enabled
                              ? 'bg-green-900/40 text-green-300'
                              : 'bg-gray-700 text-gray-500'
                          }`}
                        >
                          {rule.enabled ? '有効' : '無効'}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>}

      </div>
    </div>
  )
}
