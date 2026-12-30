'use client'

// 期限と回数の付いた登録トークン（server: store/enrollment_tokens.go, migration 521）。
//
// 平文のトークンは発行の応答にしか無い（表には SHA-256 しか置かない）ので、
// 発行した値はこの画面の state にだけ持ち、再読み込みすれば二度と出ない。
// 一覧に出るのはラベル・期限・回数・状態だけ。

import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { AlertCircle, Ban, Key } from 'lucide-react'

export interface EnrollmentTokenRow {
  id: string
  label: string
  created_by: string
  created_at: string
  expires_at: string
  max_uses: number
  use_count: number
  last_used_at?: string
  revoked_at?: string
  status: 'active' | 'expired' | 'exhausted' | 'revoked'
}

interface IssueResponse {
  token: string
  enrollment_token: EnrollmentTokenRow
}

interface LegacyState {
  configured: boolean
  accepted: boolean
  until?: string
  updated_at?: string
}

const TTL_OPTIONS: { hours: number; label: string }[] = [
  { hours: 1, label: '1 時間' },
  { hours: 24, label: '24 時間' },
  { hours: 72, label: '3 日' },
  { hours: 168, label: '7 日' },
  { hours: 720, label: '30 日' },
]

const STATUS_LABEL: Record<EnrollmentTokenRow['status'], { text: string; cls: string }> = {
  active: { text: '有効', cls: 'text-green-400' },
  expired: { text: '期限切れ', cls: 'text-gray-500' },
  exhausted: { text: '使用済み', cls: 'text-gray-500' },
  revoked: { text: '失効', cls: 'text-red-400' },
}

function fmt(ts?: string): string {
  if (!ts) return '—'
  const d = new Date(ts)
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString('ja-JP')
}

const TOKENS_KEY = ['enrollment-tokens']

/**
 * 発行フォーム。発行した平文は onIssued で親に渡す（インストールコマンドに埋める）。
 */
export function IssueEnrollmentTokenForm({ onIssued }: { onIssued: (token: string, row: EnrollmentTokenRow) => void }) {
  const qc = useQueryClient()
  const [label, setLabel] = useState('')
  const [ttlHours, setTtlHours] = useState(24)
  const [maxUses, setMaxUses] = useState(1)

  const issue = useMutation<IssueResponse, Error, void>({
    mutationFn: () =>
      apiFetch<IssueResponse>('/api/v1/settings/enrollment-tokens', {
        method: 'POST',
        body: JSON.stringify({ label, ttl_hours: ttlHours, max_uses: maxUses }),
      }),
    onSuccess: (res) => {
      onIssued(res.token, res.enrollment_token)
      setLabel('')
      qc.invalidateQueries({ queryKey: TOKENS_KEY })
    },
  })

  return (
    <div className="space-y-2">
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
        <input
          type="text"
          value={label}
          onChange={e => setLabel(e.target.value)}
          placeholder="ラベル（例: 経理部 PC 10 台）"
          maxLength={200}
          className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white placeholder-gray-600"
        />
        <select
          value={ttlHours}
          onChange={e => setTtlHours(Number(e.target.value))}
          aria-label="有効期間"
          className="bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white"
        >
          {TTL_OPTIONS.map(o => (
            <option key={o.hours} value={o.hours}>有効期間 {o.label}</option>
          ))}
        </select>
        <label className="flex items-center gap-2 text-sm text-gray-300">
          使用回数
          <input
            type="number"
            min={1}
            max={1000}
            value={maxUses}
            onChange={e => setMaxUses(Math.max(1, Math.min(1000, Number(e.target.value) || 1)))}
            className="w-24 bg-gray-900 border border-gray-700 rounded-lg px-3 py-2 text-sm text-white"
          />
          台まで
        </label>
      </div>
      <button
        onClick={() => issue.mutate()}
        disabled={issue.isPending}
        className="flex items-center gap-1.5 px-3 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-500 transition-colors text-sm font-medium disabled:opacity-50"
      >
        <Key className="w-3.5 h-3.5" />
        登録トークンを発行
      </button>
      {issue.isError && (
        <p className="text-xs text-red-400">登録トークンを発行できませんでした（{issue.error.message}）。</p>
      )}
    </div>
  )
}

/**
 * 発行済みトークンの一覧と失効。
 *
 * 既定の一覧は「有効なトークン」だけなので、失効した行はサーバの一覧から外れる。
 * それをそのまま出すと、押した瞬間に行が消えて**失効したのか分からない**
 * （2026-10-13 の実機確認で指摘）。この画面で失効させた行は「失効」のまま
 * 残し、「失効しました」と知らせる。残すのはこの画面を開いている間だけ。
 */
export function EnrollmentTokenList() {
  const qc = useQueryClient()
  const [showAll, setShowAll] = useState(false)
  // この画面で失効させた行（サーバの既定の一覧からは外れる）。
  const [revokedHere, setRevokedHere] = useState<EnrollmentTokenRow[]>([])
  const list = useQuery<{ data: EnrollmentTokenRow[] }>({
    queryKey: [...TOKENS_KEY, showAll],
    queryFn: () => apiFetch(`/api/v1/settings/enrollment-tokens${showAll ? '?all=true' : ''}`),
  })
  const revoke = useMutation<unknown, Error, EnrollmentTokenRow>({
    mutationFn: (row) => apiFetch(`/api/v1/settings/enrollment-tokens/${encodeURIComponent(row.id)}/revoke`, { method: 'POST' }),
    onSuccess: (_res, row) => {
      setRevokedHere(prev => [
        ...prev.filter(r => r.id !== row.id),
        { ...row, status: 'revoked', revoked_at: new Date().toISOString() },
      ])
      return qc.invalidateQueries({ queryKey: TOKENS_KEY })
    },
  })
  const serverRows = list.data?.data ?? []
  const serverIds = new Set(serverRows.map(r => r.id))
  // サーバの一覧に載っている行は、サーバの状態を正とする（「失効も表示」のとき）。
  const rows = [
    ...serverRows.map(r => (r.status !== 'revoked' && revokedHere.some(h => h.id === r.id)
      ? { ...r, status: 'revoked' as const }
      : r)),
    ...revokedHere.filter(r => !serverIds.has(r.id)),
  ]
  const lastRevoked = revoke.isSuccess ? revoke.variables : undefined

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <h3 className="text-xs text-gray-400 font-medium">発行済みの登録トークン</h3>
        <label className="flex items-center gap-1.5 text-xs text-gray-400 cursor-pointer">
          <input type="checkbox" checked={showAll} onChange={e => setShowAll(e.target.checked)} className="accent-blue-500" />
          期限切れ・使用済み・失効も表示
        </label>
      </div>
      {list.isError ? (
        <p className="text-xs text-red-400">
          一覧を取得できませんでした（{list.error instanceof Error ? list.error.message : String(list.error)}）。
        </p>
      ) : list.isLoading ? (
        <p className="text-xs text-gray-500">読み込み中…</p>
      ) : rows.length === 0 ? (
        <p className="text-xs text-gray-500">{showAll ? '発行したトークンはありません。' : '有効なトークンはありません。'}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-gray-500">
              <tr className="text-left">
                <th className="py-1.5 pr-3 font-medium">ラベル</th>
                <th className="py-1.5 pr-3 font-medium">発行</th>
                <th className="py-1.5 pr-3 font-medium">期限</th>
                <th className="py-1.5 pr-3 font-medium">使用</th>
                <th className="py-1.5 pr-3 font-medium">状態</th>
                <th className="py-1.5" />
              </tr>
            </thead>
            <tbody className="text-gray-300">
              {rows.map(r => (
                <tr key={r.id} className="border-t border-gray-700/60">
                  <td className="py-1.5 pr-3">{r.label || <span className="text-gray-600">（なし）</span>}</td>
                  <td className="py-1.5 pr-3 whitespace-nowrap">{fmt(r.created_at)}</td>
                  <td className="py-1.5 pr-3 whitespace-nowrap">{fmt(r.expires_at)}</td>
                  <td className="py-1.5 pr-3 font-mono">{r.use_count} / {r.max_uses}</td>
                  <td className={`py-1.5 pr-3 ${STATUS_LABEL[r.status]?.cls ?? ''}`}>{STATUS_LABEL[r.status]?.text ?? r.status}</td>
                  <td className="py-1.5 text-right">
                    {r.status !== 'revoked' && (
                      <button
                        onClick={() => {
                          if (window.confirm(`「${r.label || r.id}」を失効します。まだ登録していない端末はこのトークンで登録できなくなります。`)) {
                            revoke.mutate(r)
                          }
                        }}
                        disabled={revoke.isPending}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded-sm text-red-300 hover:bg-red-900/30 disabled:opacity-50"
                      >
                        <Ban className="w-3 h-3" />
                        失効
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {revoke.isError && (
        <p className="text-xs text-red-400">失効できませんでした（{revoke.error.message}）。</p>
      )}
      {lastRevoked && (
        <p role="status" className="text-xs text-green-400">
          「{lastRevoked.label || lastRevoked.id}」を失効しました。このトークンではもう登録できません。
          {!showAll && '（一覧を開き直すと消えます。「期限切れ・使用済み・失効も表示」でいつでも確かめられます）'}
        </p>
      )}
    </div>
  )
}

/**
 * 共通の登録トークン（settings.enrollment_token）の状態と停止。
 * 期限も回数も無い 1 本きりのトークンで、移行期間が終わったら止める。
 * 証明書の更新は登録トークンを使わないので、止めても既にいる端末には影響しない。
 */
export function LegacyEnrollmentTokenPanel() {
  const qc = useQueryClient()
  const [until, setUntil] = useState('')
  const state = useQuery<LegacyState>({
    queryKey: ['enrollment-token-legacy'],
    queryFn: () => apiFetch<LegacyState>('/api/v1/settings/enrollment-token/legacy'),
  })
  const save = useMutation<LegacyState, Error, { until?: string; disable_now?: boolean; clear?: boolean }>({
    mutationFn: (body) =>
      apiFetch<LegacyState>('/api/v1/settings/enrollment-token/legacy', { method: 'PUT', body: JSON.stringify(body) }),
    onSuccess: (data) => qc.setQueryData(['enrollment-token-legacy'], data),
  })

  if (state.isError) {
    return (
      <p className="text-xs text-red-400">
        共通の登録トークンの状態を取得できませんでした（{state.error instanceof Error ? state.error.message : String(state.error)}）。
      </p>
    )
  }
  if (state.isLoading || !state.data) return <p className="text-xs text-gray-500">読み込み中…</p>
  const s = state.data
  if (!s.configured) {
    return <p className="text-xs text-gray-500">共通の登録トークンは設定されていません（発行したトークンだけが使えます）。</p>
  }

  return (
    <div className={`rounded-lg border p-3 space-y-2 ${s.accepted ? 'border-yellow-700/50 bg-yellow-900/10' : 'border-gray-700'}`}>
      <p className="text-xs flex items-start gap-1.5">
        <AlertCircle className={`w-3.5 h-3.5 shrink-0 mt-0.5 ${s.accepted ? 'text-yellow-400' : 'text-gray-500'}`} />
        {s.accepted ? (
          <span className="text-yellow-300">
            共通の登録トークン（期限・回数の上限なし、全テナント共通）が
            {s.until ? <> {fmt(s.until)} まで</> : <>期限なしで</>}受け付けられています。
            知っている者は何台でも端末を登録できます。移行が済んだら停止してください。
          </span>
        ) : (
          <span className="text-gray-400">共通の登録トークンは停止しています（{fmt(s.until)} から）。</span>
        )}
      </p>
      <div className="flex flex-wrap items-center gap-2">
        {s.accepted && (
          <button
            onClick={() => {
              if (window.confirm('共通の登録トークンを今すぐ停止します。これを使ったインストールコマンドは登録に失敗するようになります（登録済みの端末と証明書の更新には影響しません）。')) {
                save.mutate({ disable_now: true })
              }
            }}
            disabled={save.isPending}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-red-900/40 text-red-200 hover:bg-red-900/60 disabled:opacity-50"
          >
            今すぐ停止
          </button>
        )}
        <input
          type="datetime-local"
          value={until}
          onChange={e => setUntil(e.target.value)}
          aria-label="停止する日時"
          className="bg-gray-900 border border-gray-700 rounded-lg px-2 py-1 text-xs text-white"
        />
        <button
          onClick={() => until && save.mutate({ until: new Date(until).toISOString() })}
          disabled={!until || save.isPending}
          className="px-3 py-1.5 rounded-lg text-xs font-medium bg-gray-700 text-gray-200 hover:bg-gray-600 disabled:opacity-50"
        >
          この日時で停止
        </button>
        {s.until && (
          <button
            onClick={() => save.mutate({ clear: true })}
            disabled={save.isPending}
            className="px-3 py-1.5 rounded-lg text-xs text-gray-400 hover:text-white disabled:opacity-50"
          >
            期限を外す
          </button>
        )}
      </div>
      {save.isError && <p className="text-xs text-red-400">保存できませんでした（{save.error.message}）。</p>}
    </div>
  )
}
