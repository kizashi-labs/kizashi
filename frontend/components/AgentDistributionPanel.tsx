'use client'

import { useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { AlertTriangle, FileWarning, RefreshCw, ShieldCheck } from 'lucide-react'

/**
 * 配布物と署名済み release.json が一致しているか。
 *
 * **これまで起動時の `slog.Warn` にしか出ていませんでした。** 2026-09-10 に
 * 検証機で実測したとき、配布物 10 本すべてが SHA-256 不一致 ——
 * **全端末の自動更新が止まっている状態**でしたが、
 * `/api/v1/agents/release-manifest` も `.sig` も 200 を返し、提示する版も
 * 一致していたので、外形は完全に正常に見えました。`docker logs kizashi-api`
 * を読むまで誰も気づけません。しかもその 1 行は再起動のたびに流れて消えます。
 *
 * 署名は CI では付けられません（秘密鍵を CI に置いた時点でこの仕組みの意味が
 * 消えます）。リリースが「CI が置く」→「担当者が署名する」の 2 段になる以上、
 * **2 段目を忘れた状態が画面から見えることが要ります。**
 */

interface DistributionStatus {
  deliverable: boolean
  reason: string
  dir: string
  advertised_version: string
  manifest_version: string
  manifest_present: boolean
  signature_present: boolean
  mismatched: string[]
  missing: string[]
  /** 版の降格を許可しているマニフェストのときだけ入る失効時刻 */
  downgrade_allowed_until?: string
  read_error?: string
  /**
   * 作り直した api の配布物が署名を待っているときだけ入る。
   * deliverable は true のまま（端末は前の署名済みの版を受け取り続ける）なので、
   * ここを出さないと「作り直した中身が端末に届いていない」ことに気づけない。
   */
  staged?: {
    version: string
    dir: string
    state: 'awaiting_signature' | 'awaiting_restart' | 'version_not_raised'
    reason?: string
  }
  checked_at: string
  cached: boolean
  hint: string
}

function formatCheckedAt(iso: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return '—'
  return d.toLocaleString('ja-JP')
}

function FileList({ label, files }: { label: string; files: string[] }) {
  if (files.length === 0) return null
  return (
    <div className="mt-3">
      <p className="text-xs text-gray-400 mb-1">
        {label}（{files.length} 件）
      </p>
      <ul className="space-y-0.5">
        {files.map(f => (
          <li key={f} className="font-mono text-xs text-red-200 flex items-center gap-1.5">
            <FileWarning className="w-3 h-3 shrink-0 text-red-400" />
            {f}
          </li>
        ))}
      </ul>
    </div>
  )
}

export function AgentDistributionPanel() {
  // 署名し直した直後に「まだ壊れている」と読めないよう、キャッシュを
  // 飛ばして読み直す口を持ちます（サーバは配布物のハッシュを取り直すので
  // 既定では 30 秒キャッシュしています）。
  //
  // **`?refresh=1` は 1 回きり。** state に持って queryKey に載せると、
  // 一度押しただけで**以後 5 分ごとの自動更新まで全部** `?refresh=1` になり、
  // サーバのキャッシュが恒久的に効かなくなります（配布物 13 件・約 115MB の
  // SHA-256 を 5 分ごとに取り直すことになる）。ref にして、使ったら降ろします。
  const forceRefresh = useRef(false)

  const { data, error, isLoading, isFetching, refetch } = useQuery<DistributionStatus>({
    queryKey: ['agent-distribution'],
    queryFn: () => {
      const force = forceRefresh.current
      forceRefresh.current = false
      return apiFetch<DistributionStatus>(
        `/api/v1/admin/agent-distribution${force ? '?refresh=1' : ''}`,
      )
    },
    refetchInterval: 5 * 60_000,
  })

  const reload = () => {
    forceRefresh.current = true
    refetch()
  }

  // **確認できなかったことを「問題なし」と描かない。** この画面が塞ごうと
  // している穴（失敗が誰にも見えない）と同じ形になります。
  if (error) {
    return (
      <div className="bg-yellow-900/20 border border-yellow-700/40 rounded-xl px-4 py-3 flex items-start gap-3">
        <AlertTriangle className="w-5 h-5 text-yellow-400 shrink-0 mt-0.5" />
        <div>
          <p className="text-yellow-200 text-sm font-medium">
            配布物の署名状態を確認できませんでした
          </p>
          <p className="text-gray-400 text-xs mt-0.5">
            {(error as Error)?.message ?? '取得に失敗しました'}
            　—— <span className="text-gray-300">配れているかどうかは不明です</span>
          </p>
        </div>
        <button onClick={reload} className="ml-auto text-gray-400 hover:text-white text-xs">
          再確認
        </button>
      </div>
    )
  }

  if (isLoading || !data) {
    return (
      <div className="bg-gray-800/50 border border-gray-700 rounded-xl px-4 py-3 text-sm text-gray-400">
        配布物の署名状態を確認しています…
      </div>
    )
  }

  const ok = data.deliverable

  return (
    <div
      className={`rounded-xl px-4 py-3 border ${
        ok ? 'bg-green-900/20 border-green-700/40' : 'bg-red-900/20 border-red-700/40'
      }`}
    >
      <div className="flex items-start gap-3">
        {ok ? (
          <ShieldCheck className="w-5 h-5 text-green-400 shrink-0 mt-0.5" />
        ) : (
          <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
        )}

        <div className="min-w-0 flex-1">
          <p className={`text-sm font-medium ${ok ? 'text-green-300' : 'text-red-300'}`}>
            {ok
              ? '署名済みリリースマニフェストを確認しました'
              : 'エージェントは更新を受け取れません'}
          </p>

          {ok ? (
            <p className="text-gray-400 text-xs mt-0.5">
              配布物 と release.json の SHA-256 が一致しています（版{' '}
              <span className="font-mono text-gray-300">{data.manifest_version || '—'}</span>）
            </p>
          ) : (
            <>
              <p className="text-gray-300 text-xs mt-0.5">{data.reason}</p>
              <p className="text-gray-500 text-xs mt-1">
                配布も版の提示も、外から見るかぎり正常です（
                <span className="font-mono">/api/v1/agents/release-manifest</span> は 200 を返します）
                それでも端末は真正性を確認できず、更新を拒否します。
              </p>
              <FileList label="SHA-256 が一致しない配布物" files={data.mismatched} />
              <FileList label="マニフェストに載っているのに置かれていない配布物" files={data.missing} />
            </>
          )}

          {/* 降格許可が開いている状態は、配れているかとは別の話なので
              deliverable の色に混ぜず、独立した注意として出す。開けたまま
              閉じ忘れるのがいちばん悪い（台帳 P1-9 残1）。 */}
          {data.downgrade_allowed_until && (
            <p className="mt-2 rounded border border-amber-700/60 bg-amber-950/40 px-2 py-1.5 text-xs text-amber-200">
              このマニフェストは<strong className="font-semibold">版の降格を許可</strong>しています（
              <span className="font-mono">{formatCheckedAt(data.downgrade_allowed_until)}</span> まで）。
              期限までは版{' '}
              <span className="font-mono">{data.manifest_version || '—'}</span>
              への巻き戻しが通ります。ロールバックが行き渡ったら、降格許可の付かない
              マニフェストで署名し直して窓を閉じてください。
            </p>
          )}

          {/* 署名待ちは「配れない」ではないので、deliverable の色に混ぜず独立した
              注意として出す（降格許可と同じ扱い）。 */}
          {data.staged && (
            <div className="mt-2 rounded border border-sky-700/60 bg-sky-950/40 px-2 py-1.5 text-xs text-sky-200">
              {data.staged.state === 'awaiting_restart' ? (
                <>
                  版 <span className="font-mono">{data.staged.version}</span> は署名済みです。
                  api を再起動すると配布ディレクトリへ入れ替わります。
                </>
              ) : data.staged.state === 'version_not_raised' ? (
                // 版を上げずに作り直した配布物。署名する番ではない（署名しても
                // 端末は同じ版を受け取らない）ので「署名を待っています」と言わない。
                <>
                  作り直した配布物は配布中と同じ版{' '}
                  <span className="font-mono">{data.staged.version}</span> のままです。
                  端末へ配るには版を上げて作り直してください（署名は不要です）。
                </>
              ) : (
                <>
                  作り直した版 <span className="font-mono">{data.staged.version}</span> の配布物が
                  <strong className="font-semibold">署名を待っています</strong>。端末には署名済みの版{' '}
                  <span className="font-mono">{data.manifest_version || '—'}</span> を配り続けています。
                  {data.staged.reason && <span className="block text-sky-300/80 mt-0.5">{data.staged.reason}</span>}
                </>
              )}
              <span className="block font-mono text-sky-300/70 mt-0.5 truncate" title={data.staged.dir}>
                {data.staged.dir}
              </span>
            </div>
          )}

          <dl className="mt-3 grid grid-cols-2 md:grid-cols-4 gap-x-4 gap-y-1 text-xs">
            <div>
              <dt className="text-gray-500">提示する版</dt>
              <dd className="font-mono text-gray-300">{data.advertised_version || '（未設定）'}</dd>
            </div>
            <div>
              <dt className="text-gray-500">マニフェストの版</dt>
              <dd className="font-mono text-gray-300">{data.manifest_version || '—'}</dd>
            </div>
            <div>
              <dt className="text-gray-500">release.json</dt>
              <dd className={data.manifest_present ? 'text-gray-300' : 'text-red-300'}>
                {data.manifest_present ? 'あり' : 'なし'}
                {' / .sig '}
                {data.signature_present ? 'あり' : 'なし'}
              </dd>
            </div>
            <div>
              <dt className="text-gray-500">配布ディレクトリ</dt>
              <dd className="font-mono text-gray-300 truncate" title={data.dir}>
                {data.dir || '—'}
              </dd>
            </div>
          </dl>

          {data.read_error && (
            <p className="text-yellow-300 text-xs mt-2">読み出しエラー: {data.read_error}</p>
          )}

          <p className="text-gray-500 text-xs mt-2">
            確認時刻: {formatCheckedAt(data.checked_at)}
            {data.cached && '（キャッシュ）'}
            {!ok && <>　手順: <span className="font-mono">{data.hint}</span></>}
          </p>
        </div>

        <button
          onClick={reload}
          disabled={isFetching}
          title="署名し直したあとはここで読み直します"
          className="p-1.5 text-gray-400 hover:text-white transition-colors disabled:opacity-50"
        >
          <RefreshCw className={`w-4 h-4 ${isFetching ? 'animate-spin' : ''}`} />
        </button>
      </div>
    </div>
  )
}

export default AgentDistributionPanel
