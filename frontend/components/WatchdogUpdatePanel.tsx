'use client'

import { ShieldAlert, ShieldCheck, EyeOff, AlertTriangle, Ban, PackageX, Package } from 'lucide-react'

// ── ウォッチドッグの更新状況 ────────────────────────────────────────
//
// ## なぜこの画面があるか
//
// ウォッチドッグの自己更新は、据え付けに失敗したことを長く **端末のログにしか
// 残していなかった**。サーバ側の集計 (#1094) でようやく数えられるようになった
// が、数えられるだけでは誰も見ない。ここがその出口。
//
// ## この画面が絶対にやってはいけないこと
//
// **「報告してこない」を「失敗していない」として描かない。** 0 件には 2 つの
// 意味があり、混ぜると *配れていないことが問題なしに見える*。silent は
// 「自己更新に対応していない古いウォッチドッグが入ったまま」であって、
// 手で入れ替えるまで自動更新は永久に届かない。failing より静かで、重い。
//
// **取得できなかったときに 0 件と描かない。** この repo には catch が成功に
// 見える値を作る画面が 13 枚あった。ここでは取得失敗を明示する。

export interface WatchdogFailure {
  agent_id: string
  hostname?: string
  os_type?: string
  watchdog_version?: string
  error: string
  error_sha256?: string
  error_at?: string
  last_seen?: string
}

export interface WatchdogSummary {
  total: number
  reporting: number
  silent: number
  /** 長く連絡の無い登録。silent から外した分で、捨てずにここで数える。 */
  stale?: number
  failing: number
  failures?: WatchdogFailure[]
  /**
   * ウォッチドッグの監督下にない端末（reporting の内数）。**据え付けの失敗では
   * ない** —— 据える者がいない。エージェントはこの端末では自分の更新を適用しない
   * （適用すると誰も起こし直さず端末が黙る。2026-09-29 の RHEL 機で約 3 時間）。
   * 古いサーバは返さないので省略可。
   */
  unsupervised?: number
  unsupervised_agents?: WatchdogFailure[]
  /**
   * **パッケージ（deb / rpm）で入れたので自己更新しない**と報告してきた端末
   * （台帳 P1-13。reporting の内数）。失敗でも監督者なしでもない —— 更新の経路が
   * apt / yum に移っている。このサービスは本体を入れ替える /usr/local/bin に
   * 書けず、以前は入れ替えが毎回 read-only file system で落ちて旧版のまま動き
   * 続けていた（2026-12-07 実測）。古いサーバは返さないので省略可。
   */
  package_managed?: number
  package_managed_agents?: WatchdogFailure[]
  /**
   * 更新を提示した直後に連絡が途絶え、版も変わっていない端末。外形は
   * 「オフライン」と同じだが、原因が更新にある（2026-09-29 の RHEL 機は
   * 提示を受けて終了したまま約 3 時間黙り、オフラインにしか見えなかった）。
   * 古いサーバは返さないので省略可。
   */
  silent_after_update?: number
  silent_after_update_agents?: SilentAfterUpdate[]
  /**
   * **エージェント自身の更新が中止され続けている**端末（migration 517）。
   * failing（ウォッチドッグの据え付けの失敗）とも unsupervised とも別の事実で、
   * 端末は動いているが更新は入らない。2026-10-01 の RHEL 検証端末は 4 日間
   * ここにいたが、当時は端末のログにしか無く、誰も気づかなかった。
   * 古いサーバは返さないので省略可（省略時は節ごと出さない＝0 台と描かない）。
   */
  update_aborted?: number
  update_aborted_agents?: AgentUpdateAbort[]
  /**
   * **配布していない版を名乗る端末**（手ビルド・版の入っていないビルド・
   * 配布の記録に無い版）。2026-10-01 の件は 0.1.0 を名乗っていた。
   */
  unreleased_version?: number
  unreleased_version_agents?: UnreleasedAgentVersion[]
  /** 照合に使った版。空なら「配布の記録に無い版」は判定していない。 */
  released_versions?: string[]
  /** 署名済みマニフェストを照合に使えなかった理由。 */
  release_reference_error?: string
}

export interface AgentUpdateAbort {
  agent_id: string
  hostname?: string
  os_type?: string
  agent_version?: string
  kind: string
  error: string
  target_version?: string
  from_version?: string
  at?: string
  since?: string
  last_seen?: string
}

export interface UnreleasedAgentVersion {
  agent_id: string
  hostname?: string
  os_type?: string
  agent_version: string
  kind: 'placeholder' | 'dev' | 'unknown' | 'unreleased' | string
  last_seen?: string
}

/** 中止の種類（agent/internal/updater/abort.go と揃える）。 */
export const ABORT_KIND_LABELS: Record<string, string> = {
  attempts_exhausted: '入れ替えが繰り返し失敗（試行の上限）',
  unverifiable: '署名済みマニフェストを検証できない',
  version_mismatch: '提示された版と署名済みの版が食い違う',
  no_variant: 'この端末向けの配布物がマニフェストに無い',
  digest_mismatch: '配布物のダイジェストが署名と食い違う',
  size_mismatch: '配布物の大きさが署名と食い違う',
  downgrade: '版の降格を拒否',
  other: 'その他の中止',
}

/** 配布していない版の種類（server/internal/store/agent_update_abort.go と揃える）。 */
export const UNRELEASED_KIND_LABELS: Record<string, string> = {
  placeholder: '版が入っていないビルド（既定値）',
  dev: '手ビルド（開発版）',
  unknown: '版の報告なし',
  unreleased: '配布の記録に無い版',
}

export interface SilentAfterUpdate {
  agent_id: string
  hostname?: string
  os_type?: string
  agent_version?: string
  offered_version: string
  offered_at?: string
  last_seen?: string
}

interface Props {
  summary?: WatchdogSummary
  isLoading?: boolean
  isError?: boolean
}

function formatTs(iso?: string): string {
  if (!iso) return '時刻不明'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('ja-JP', {
    month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  })
}

function durationSince(iso?: string): string | null {
  if (!iso) return null
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return null
  const hours = Math.floor((Date.now() - d.getTime()) / 3_600_000)
  if (hours < 1) return '1 時間以内'
  if (hours < 48) return `${hours} 時間`
  return `${Math.floor(hours / 24)} 日`
}

function daysSince(iso?: string): number | null {
  if (!iso) return null
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return null
  return Math.floor((Date.now() - d.getTime()) / 86_400_000)
}

const shell = 'bg-gray-800 rounded-xl border border-gray-700 mb-6 overflow-hidden'

export function WatchdogUpdatePanel({ summary, isLoading, isError }: Props) {
  if (isLoading) {
    return (
      <div className={`${shell} p-4`}>
        <div className="h-4 w-48 bg-gray-700 rounded animate-pulse" />
      </div>
    )
  }

  // 取得できなかったことを、0 件と区別して言う。
  if (isError || !summary) {
    return (
      <div className={`${shell} p-4`} role="alert">
        <div className="flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-yellow-400 shrink-0" />
          <p className="text-sm text-yellow-300">
            ウォッチドッグの更新状況を取得できませんでした。
            失敗している端末が 0 台という意味ではありません。
          </p>
        </div>
      </div>
    )
  }

  const { total, reporting, silent, failing } = summary
  const stale = summary.stale ?? 0
  const failures = summary.failures ?? []
  const unsupervised = summary.unsupervised ?? 0
  const unsupervisedAgents = summary.unsupervised_agents ?? []
  const packageManaged = summary.package_managed ?? 0
  const packageManagedAgents = summary.package_managed_agents ?? []
  const silentAfterUpdate = summary.silent_after_update ?? 0
  const silentAfterUpdateAgents = summary.silent_after_update_agents ?? []
  // 監督者の居ない端末もパッケージ管理下の端末も reporting に入っている。
  // どちらも自動更新では入らないので、「更新できている」に混ぜない。
  const healthy = Math.max(0, reporting - failing - unsupervised - packageManaged)
  // 古いサーバは返さない。undefined を 0 と描かない（節ごと出さない）。
  const updateAborted = summary.update_aborted
  const updateAbortedAgents = summary.update_aborted_agents ?? []
  const unreleased = summary.unreleased_version
  const unreleasedAgents = summary.unreleased_version_agents ?? []
  const releasedVersions = summary.released_versions ?? []

  return (
    <div className={shell}>
      <div className="px-4 py-3 border-b border-gray-700 flex items-center gap-2">
        <ShieldAlert className="w-4 h-4 text-gray-400" />
        <h2 className="text-sm font-semibold text-gray-200">ウォッチドッグの更新状況</h2>
        <span className="text-xs text-gray-500">対象 {total} 台</span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-gray-700/50">
        <div className="px-4 py-3">
          <div className="flex items-center gap-1.5 text-xs text-gray-400">
            <ShieldCheck className="w-3.5 h-3.5 text-green-400" />
            更新できている
          </div>
          <p className="text-2xl font-semibold text-gray-100 mt-1">{healthy}</p>
        </div>

        <div className="px-4 py-3">
          <div className="flex items-center gap-1.5 text-xs text-gray-400">
            <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
            据え付けに失敗
          </div>
          <p className={`text-2xl font-semibold mt-1 ${failing > 0 ? 'text-red-400' : 'text-gray-100'}`}>
            {failing}
          </p>
        </div>

        {/*
          silent を「問題なし」の側に寄せない。手で入れ替えない限り
          自動更新が届かない端末で、放っておくと静かに置き去りになる。
        */}
        <div className="px-4 py-3">
          <div className="flex items-center gap-1.5 text-xs text-gray-400">
            <EyeOff className="w-3.5 h-3.5 text-orange-400" />
            報告なし（自己更新に未対応）
          </div>
          <p className={`text-2xl font-semibold mt-1 ${silent > 0 ? 'text-orange-400' : 'text-gray-100'}`}>
            {silent}
          </p>
        </div>
      </div>

      {/*
        エージェント自身の更新。ウォッチドッグの据え付けとは別の事実なので、
        上の 3 つには混ぜず、並べて数える。2026-10-01 の RHEL 検証端末は
        「ウォッチドッグは報告している」側に数えられたまま、4 日間エージェントの
        更新を中止し続けていた。
      */}
      {(updateAborted !== undefined || unreleased !== undefined) && (
        <div className="grid grid-cols-1 sm:grid-cols-2 border-t border-gray-700 divide-y sm:divide-y-0 sm:divide-x divide-gray-700/50">
          {updateAborted !== undefined && (
            <div className="px-4 py-3">
              <div className="flex items-center gap-1.5 text-xs text-gray-400">
                <Ban className="w-3.5 h-3.5 text-red-400" />
                エージェントの更新を中止中
              </div>
              <p className={`text-2xl font-semibold mt-1 ${updateAborted > 0 ? 'text-red-400' : 'text-gray-100'}`}>
                {updateAborted}
              </p>
            </div>
          )}
          {unreleased !== undefined && (
            <div className="px-4 py-3">
              <div className="flex items-center gap-1.5 text-xs text-gray-400">
                <PackageX className="w-3.5 h-3.5 text-orange-400" />
                配布していない版
              </div>
              <p className={`text-2xl font-semibold mt-1 ${unreleased > 0 ? 'text-orange-400' : 'text-gray-100'}`}>
                {unreleased}
              </p>
            </div>
          )}
        </div>
      )}

      {/*
        **いちばん重い形を先頭に置く。** 更新を受けて終了し、誰にも起こされて
        いない端末で、テレメトリが止まっている。一覧の他の欄と違い、いま
        監視が効いていない。
      */}
      {silentAfterUpdate > 0 && (
        <div className="border-t border-gray-700" role="alert">
          <div className="px-4 py-2 bg-red-900/30 text-xs font-semibold text-red-300">
            更新の提示後に連絡が途絶えた端末 {silentAfterUpdate} 台
          </div>
          <p className="px-4 pt-2 text-xs text-red-300/80">
            更新を受け取った直後から応答がなく、版も変わっていません。更新を置いて終了したまま
            起動し直されていない可能性があります（ウォッチドッグの無い旧構成など）。
            端末でサービスの状態を確認し、管理画面のインストーラで入れ直してください。
          </p>
          <div className="divide-y divide-gray-700/50">
            {silentAfterUpdateAgents.map(a => (
              <div key={a.agent_id} className="px-4 py-2">
                <div className="flex items-baseline gap-2 flex-wrap">
                  <p className="text-sm font-medium text-gray-200 truncate">{a.hostname || a.agent_id}</p>
                  {a.os_type && <span className="text-xs text-gray-500">{a.os_type}</span>}
                </div>
                <p className="text-xs text-red-300 mt-1">
                  {formatTs(a.offered_at)} に {a.offered_version} を提示 → 最後の連絡 {formatTs(a.last_seen)}
                  {a.agent_version ? `（いまの版 ${a.agent_version}）` : ''}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/*
        監督者の居ない端末は、次のリリースで「更新しない」を選ぶ端末である。
        以前はここで更新を適用して終了し、誰も起こし直さないまま黙っていた。
      */}
      {unsupervised > 0 && (
        <div className="border-t border-gray-700">
          <div className="px-4 py-2 bg-orange-900/20 text-xs font-semibold text-orange-300">
            ウォッチドッグなし（自動更新が入らない）{unsupervised} 台
          </div>
          <p className="px-4 pt-2 text-xs text-orange-300/80">
            agent だけが入っている端末です。更新を適用すると入れ替える者も起こし直す者もいないため、
            エージェントは更新を保留して動き続けます。ウォッチドッグ付きのインストーラで入れ直してください。
          </p>
          <div className="divide-y divide-gray-700/50">
            {unsupervisedAgents.map(f => (
              <div key={f.agent_id} className="px-4 py-2">
                <div className="flex items-baseline gap-2 flex-wrap">
                  <p className="text-sm font-medium text-gray-200 truncate">{f.hostname || f.agent_id}</p>
                  {f.os_type && <span className="text-xs text-gray-500">{f.os_type}</span>}
                  <span className="text-xs text-gray-500">最後の連絡 {formatTs(f.last_seen)}</span>
                </div>
                <p className="text-xs text-orange-300 mt-1 break-words">{f.error}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/*
        パッケージ管理下の端末は、サーバが新しい版を出しても自分では入れ替えない。
        **ここに出さないと、どの端末を apt / yum で上げればよいか分からない。**
      */}
      {packageManaged > 0 && (
        <div className="border-t border-gray-700">
          <div className="px-4 py-2 bg-sky-900/20 text-xs font-semibold text-sky-300 flex items-center gap-1.5">
            <Package className="w-3.5 h-3.5" />
            パッケージ管理下（apt / yum で更新する）{packageManaged} 台
          </div>
          <p className="px-4 pt-2 text-xs text-sky-300/80">
            deb / rpm で入れた端末です。エージェントは自分では更新しません。新しい版はパッケージ
            （apt / yum）で入れてください。下の文言に、端末が保留している版が出ます。
          </p>
          <div className="divide-y divide-gray-700/50">
            {packageManagedAgents.map(f => (
              <div key={f.agent_id} className="px-4 py-2">
                <div className="flex items-baseline gap-2 flex-wrap">
                  <p className="text-sm font-medium text-gray-200 truncate">{f.hostname || f.agent_id}</p>
                  {f.os_type && <span className="text-xs text-gray-500">{f.os_type}</span>}
                  <span className="text-xs text-gray-500">最後の連絡 {formatTs(f.last_seen)}</span>
                </div>
                <p className="text-xs text-sky-300 mt-1 break-words">{f.error}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/*
        **中止は、端末のログにしか無いと誰も気づかない。** 2026-10-01 から 4 日間、
        RHEL 検証端末は毎時「更新を中止しました」で止まっていたが、SSM で端末を
        直接読むまで誰も知らなかった。種類・理由・いつからを並べる。
      */}
      {updateAbortedAgents.length > 0 && (
        <div className="border-t border-gray-700" role="alert">
          <div className="px-4 py-2 bg-red-900/20 text-xs font-semibold text-red-300">
            エージェントの更新が中止されている端末 {updateAborted ?? updateAbortedAgents.length} 台
          </div>
          <p className="px-4 pt-2 text-xs text-red-300/80">
            端末は動いていますが、提示した版が入りません。同じ条件のまま次の確認でも通らない失敗です。
            理由を確かめ、端末の実体を署名済みのリリースへ入れ直すか、配布物と署名を直してください。
          </p>
          <div className="divide-y divide-gray-700/50">
            {updateAbortedAgents.map(a => {
              const since = durationSince(a.since)
              return (
                <div key={a.agent_id} className="px-4 py-2">
                  <div className="flex items-baseline gap-2 flex-wrap">
                    <p className="text-sm font-medium text-gray-200 truncate">{a.hostname || a.agent_id}</p>
                    {a.os_type && <span className="text-xs text-gray-500">{a.os_type}</span>}
                    <span className="text-xs font-medium text-red-300">
                      {ABORT_KIND_LABELS[a.kind] ?? a.kind}
                    </span>
                  </div>
                  <p className="text-xs text-gray-400 mt-1">
                    {a.from_version || a.agent_version || '版不明'} → {a.target_version || '版不明'}
                    {since ? `・${since}前から中止が続いています` : ''}
                    {`（最後の中止 ${formatTs(a.at)}、最後の連絡 ${formatTs(a.last_seen)}）`}
                  </p>
                  <p className="text-xs text-red-300 mt-0.5 break-words">{a.error}</p>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/*
        手ビルド・版の入っていないビルドが端末に載っていること自体が異常。
        2026-10-01 の RHEL 検証端末は 0.1.0 を名乗り、改ざん検知は鳴ったが、
        「配っていない版が載っている」とはどこにも出ていなかった。
      */}
      {unreleasedAgents.length > 0 && (
        <div className="border-t border-gray-700">
          <div className="px-4 py-2 bg-orange-900/20 text-xs font-semibold text-orange-300">
            配布していない版の端末 {unreleased ?? unreleasedAgents.length} 台
          </div>
          <p className="px-4 pt-2 text-xs text-orange-300/80">
            署名済みのリリースとして配った記録の無い版を名乗っています。手で差し替えられた実体の可能性があります。
            意図した差し替えでなければ、端末の実行ファイルを確認し、署名済みのリリースへ入れ直してください。
          </p>
          <div className="divide-y divide-gray-700/50">
            {unreleasedAgents.map(a => (
              <div key={a.agent_id} className="px-4 py-2">
                <div className="flex items-baseline gap-2 flex-wrap">
                  <p className="text-sm font-medium text-gray-200 truncate">{a.hostname || a.agent_id}</p>
                  {a.os_type && <span className="text-xs text-gray-500">{a.os_type}</span>}
                  <span className="font-mono text-xs text-orange-300">{a.agent_version || '（なし）'}</span>
                  <span className="text-xs text-orange-300/80">{UNRELEASED_KIND_LABELS[a.kind] ?? a.kind}</span>
                  <span className="text-xs text-gray-500">最後の連絡 {formatTs(a.last_seen)}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/*
        照合先が無いことを「配布外 0 台」と描かない。照合していないだけである。
      */}
      {unreleased !== undefined && releasedVersions.length === 0 && (
        <p className="px-4 py-2 text-xs text-gray-400 border-t border-gray-700">
          署名済みのリリースも配布の記録も見つからないため、配布の記録との照合はしていません
          （手ビルド・版の入っていないビルド・版の報告なしだけを数えています）。
        </p>
      )}

      {/*
        照合先の一部（署名済みマニフェスト）を取れなかったときは、それを言う。
        黙ると、その版の端末がすべて「配布していない版」に見え、原因が配布側に
        あることが分からない。
      */}
      {summary.release_reference_error && (
        <p className="px-4 py-2 text-xs text-yellow-300 border-t border-gray-700">
          署名済みのリリース（release.json）を照合に使えませんでした: {summary.release_reference_error}
          。この版を名乗る端末も「配布していない版」に数えられている可能性があります。
        </p>
      )}

      {silent > 0 && (
        <p className="px-4 pb-3 text-xs text-orange-300/80">
          報告なしの {silent} 台には、自己更新に対応していないウォッチドッグが入ったままです。
          一度だけ手動またはインストーラで入れ替えるまで、自動更新は届きません。
        </p>
      )}

      {/*
        足切りした分を黙って消さない。見えないところで落とすと、
        **数が減ったことが進捗に見える**。
      */}
      {stale > 0 && (
        <p className="px-4 pb-3 text-xs text-gray-500">
          ほかに {stale} 台は 1 週間以上連絡がないため、報告なしに数えていません
          （手で入れ替えに行ける相手ではないため）。連絡が戻れば数え直します。
        </p>
      )}

      {failures.length > 0 && (
        <div className="border-t border-gray-700">
          <div className="px-4 py-2 bg-red-900/20 text-xs font-semibold text-red-300">
            据え付けに失敗している端末
          </div>
          <div className="divide-y divide-gray-700/50">
            {failures.map(f => (
              <div key={f.agent_id} className="px-4 py-3">
                <div className="flex items-baseline gap-2 flex-wrap">
                  <p className="text-sm font-medium text-gray-200 truncate">
                    {f.hostname || f.agent_id}
                  </p>
                  {f.os_type && <span className="text-xs text-gray-500">{f.os_type}</span>}
                  <span className="text-xs text-gray-500">{formatTs(f.error_at)}</span>
                </div>
                <p className="text-xs text-red-300 mt-1 break-words">{f.error}</p>
                {/*
                  **失敗した直後に連絡が途絶えた端末が、いちばん重い。**
                  据えた実体が監督ループで落ちると systemd は 5 秒で見放し、
                  端末にはウォッチドッグもエージェントも残らない（設計メモ §9-C）。
                  外形は「オフラインになった」だけなので、ここで見分けられるようにする。
                */}
                {(() => {
                  const d = daysSince(f.last_seen)
                  return d !== null && d >= 1 ? (
                    <p className="text-xs text-red-400 mt-0.5">
                      この端末は {d} 日連絡がありません。据え付けで落ちた可能性があります。
                    </p>
                  ) : null
                })()}
                {f.watchdog_version && (
                  <p className="text-xs text-gray-500 mt-0.5">
                    いま入っている版: {f.watchdog_version}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {failing > 0 && failures.length === 0 && (
        <p className="px-4 py-3 text-xs text-gray-400 border-t border-gray-700">
          失敗している端末が {failing} 台ありますが、内訳を取得できませんでした。
        </p>
      )}
    </div>
  )
}

// ── 端末一覧の行に付ける印 ──────────────────────────────────────────
//
// 集計の一覧（最大 100 件）から引く。端末一覧は 1 台ずつの事実を見る場所で、
// **4 日続いた中止も、配っていない版も、行の上に出ていなければ素通りされる。**

interface BadgeProps {
  agentId: string
  summary?: WatchdogSummary
}

export function AgentUpdateBadges({ agentId, summary }: BadgeProps) {
  if (!summary) return null
  const abort = summary.update_aborted_agents?.find(a => a.agent_id === agentId)
  const unreleased = summary.unreleased_version_agents?.find(a => a.agent_id === agentId)
  if (!abort && !unreleased) return null
  return (
    <span className="inline-flex flex-wrap gap-1 ml-2 align-middle">
      {unreleased && (
        <span
          className="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-orange-900/40 text-orange-300 border border-orange-700/50"
          title={UNRELEASED_KIND_LABELS[unreleased.kind] ?? unreleased.kind}
        >
          配布外の版 {unreleased.agent_version || '（なし）'}
        </span>
      )}
      {abort && (
        <span
          className="px-1.5 py-0.5 rounded-sm text-[10px] font-medium bg-red-900/40 text-red-300 border border-red-700/50"
          title={abort.error}
        >
          更新中止: {ABORT_KIND_LABELS[abort.kind] ?? abort.kind}
        </span>
      )}
    </span>
  )
}
