'use client'

import Link from 'next/link'
import { useParams } from 'next/navigation'
import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { PageDataUnavailable } from '@/components/PageDataUnavailable'
import { ChevronLeft, Settings, AlertTriangle, Loader2, Terminal } from 'lucide-react'

// エージェント設定（読み取りのみ）。
//
// 以前この画面は、サーバに無い GET /agents/:id/config を読み（404 のあいだは画面に
// 書いた既定値を「現在の設定」として出していた）、保存は種別 shell の
// 「config-push」というコマンドとして端末へ送り、「次回ポーリング時に反映
// されます」と出していた。端末にそのコマンドを解する処理は無い。
//
// 2026-12-11（P3-1）からは、サーバが実際に持っている有効な設定
// （GET /agents/:id/effective-config：スキーマの既定値 → ポリシー → 端末個別の上書き）
// をそのまま出す。**書き込みは置かない。** 個別の上書き（PUT /agents/:id/config-override）
// はサーバの agents.settings に入るが、それを端末へ配る処理がサーバのどこにも無いので、
// 保存の画面を置くと「保存したのに端末は変わらない」になる。

interface EffectiveConfigResponse {
  agent_id: string
  config: Record<string, unknown>
}

interface AgentInfo {
  id: string
  hostname: string
}

// サーバのスキーマ（agent_config_handler.go の hardcodedSchema）と同じ鍵。
const LABELS: Record<string, string> = {
  collection_interval_seconds: '収集間隔（秒）',
  send_interval_seconds: '送信間隔（秒）',
  process_monitoring: 'プロセス監視',
  network_monitoring: 'ネットワーク監視',
  file_monitoring: 'ファイル監視',
  log_level: 'ログレベル',
}

function formatValue(v: unknown): string {
  if (typeof v === 'boolean') return v ? '有効' : '無効'
  if (v === null || v === undefined || v === '') return '—'
  if (typeof v === 'object') return JSON.stringify(v)
  return String(v)
}

export default function AgentConfigPage() {
  const params = useParams()
  const agentId = params?.id as string

  const { data: agentInfo } = useQuery<AgentInfo>({
    queryKey: ['agent-config-agent', agentId],
    queryFn: () => apiFetch<AgentInfo>(`/api/v1/agents/${agentId}`),
    enabled: !!agentId,
  })

  const { data, isLoading, isError, error } = useQuery<EffectiveConfigResponse>({
    queryKey: ['agent-effective-config', agentId],
    queryFn: () => apiFetch<EffectiveConfigResponse>(`/api/v1/agents/${agentId}/effective-config`),
    enabled: !!agentId,
    retry: false,
  })

  const entries = Object.entries(data?.config ?? {}).sort(([a], [b]) => a.localeCompare(b))

  return (
    <div className="min-h-screen bg-gray-900 p-6 space-y-6">
      <PageDataUnavailable />
      <Link
        href={`/agents/${agentId}`}
        className="inline-flex items-center gap-1.5 text-gray-400 hover:text-white text-sm transition-colors"
      >
        <ChevronLeft className="w-4 h-4" />
        エージェント詳細へ戻る
      </Link>

      <div className="bg-gray-800 rounded-xl border border-gray-700 p-5">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 bg-blue-700 rounded-lg flex items-center justify-center shrink-0">
            <Settings className="w-5 h-5 text-white" />
          </div>
          <div>
            <h1 className="text-lg font-bold text-white">エージェント設定</h1>
            {agentInfo && (
              <p className="text-xs text-gray-400 mt-0.5">
                ホスト: <span className="text-blue-400 font-medium">{agentInfo.hostname}</span>
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="flex items-start gap-3 p-4 bg-amber-900/20 border border-amber-700/40 rounded-xl text-amber-200 text-sm">
        <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
        <p>
          この画面は読み取りのみです。サーバが持つ有効な設定（既定値 → ポリシー → 端末個別の上書き）を表示します。
          端末ごとに設定を変えて配る経路はまだ無いため、ここから変更はできません。収集の有無はポリシー（/admin/policies）で変えます。
        </p>
      </div>

      <div className="bg-gray-800 rounded-xl border border-gray-700 overflow-hidden">
        <div className="flex items-center px-5 py-3.5 border-b border-gray-700">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Terminal className="w-4 h-4 text-gray-400" />
            有効な設定
          </h2>
        </div>
        {isLoading ? (
          <div className="flex items-center justify-center py-12 text-gray-400 text-sm gap-2">
            <Loader2 className="w-4 h-4 animate-spin" />
            読み込み中…
          </div>
        ) : isError ? (
          <div className="flex items-center gap-3 p-5 text-red-300 text-sm">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            設定を取得できませんでした{error instanceof Error && error.message ? `（${error.message}）` : ''}
          </div>
        ) : entries.length === 0 ? (
          <p className="py-8 text-center text-gray-500 text-sm">設定がありません</p>
        ) : (
          <table className="w-full text-sm">
            <tbody>
              {entries.map(([key, value]) => (
                <tr key={key} className="border-t border-gray-700/60 first:border-t-0">
                  <td className="px-5 py-2.5 text-gray-400 w-1/2">
                    {LABELS[key] ?? key}
                    <span className="ml-2 text-xs text-gray-600 font-mono">{key}</span>
                  </td>
                  <td className="px-5 py-2.5 text-gray-100 font-mono">{formatValue(value)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
