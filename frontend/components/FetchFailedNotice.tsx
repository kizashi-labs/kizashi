'use client'

import { planRequiredMessage } from '@/lib/planMessage'

// 一覧や件数の取得に失敗したことを、その一覧の場所で言う。
//
// `const { data: rows = [] } = useQuery(...)` は失敗すると既定値の [] を描くので、
// 一覧は「該当なし」「0 件」に見える。検知・対応の画面ではそれが
// 「攻撃は無い」と読める（2026-12-18 の見直し C、#2563・#2565・#2568）。
// ページ上部の帯（PageDataUnavailable）だけでは、目の前の空の一覧が勝つ。
//
// 文言は成功して 0 件のときと必ず分けること。こちらは「0 件ではありません」と言う。

export interface FetchFailedNoticeProps {
  /** 何を取得できなかったか（例: 「ビーコニング候補」）。 */
  what: string
  /**
   * useQuery の error。渡すと、障害（再読み込みで直りうる）と、待っても直らない
   * 答え（402 プラン対象外・403 権限なし・501 未実装）を言い分ける。
   */
  error?: unknown
  /**
   * 前に取れた内容が残っていて、再取得だけが失敗した（useQuery の isRefetchError）。
   * 一覧は消さず、その上に「古い可能性がある」と出す。
   */
  stale?: boolean
  className?: string
}

const statusOf = (e: unknown): number | undefined =>
  typeof e === 'object' && e !== null ? (e as { status?: number }).status : undefined

export function FetchFailedNotice({ what, error, stale = false, className = '' }: FetchFailedNoticeProps) {
  if (stale) {
    return (
      <p
        role="status"
        className={`rounded-lg border border-amber-500/30 bg-amber-950/20 px-4 py-2 text-xs text-amber-200 ${className}`}
      >
        {what}を更新できませんでした。前回取得した内容を表示しています（古い可能性があります）
      </p>
    )
  }

  const status = statusOf(error)
  const box = `flex flex-col items-center justify-center gap-1 px-4 py-8 text-center ${className}`

  if (status === 402) {
    return (
      <div role="status" className={box}>
        <p className="text-sm font-medium text-amber-200">
          {planRequiredMessage((error as { requiredPlan?: string }).requiredPlan)}
        </p>
        <p className="text-xs text-zinc-500">{what}は表示できません（障害ではなく、0 件という意味でもありません）</p>
      </div>
    )
  }

  return (
    <div role="alert" className={box}>
      <p className="text-sm font-medium text-red-400">{what}を取得できませんでした</p>
      <p className="text-xs text-zinc-500">
        {status === 403
          ? '0 件ではありません。この情報を見る権限がありません'
          : status === 501
            ? '0 件ではありません。この機能はサーバに実装されていません'
            : '0 件ではありません。時間をおいて再読み込みしてください'}
      </p>
    </div>
  )
}

export interface ListPlaceholderProps {
  what: string
  /** useQuery の error。 */
  error?: unknown
  /** 読めた内容があるか（isSuccess || isRefetchError）。 */
  ready: boolean
  /** 成功して 0 件のときの文言。 */
  children: React.ReactNode
  className?: string
}

/** 描く行が無いときに、その理由（失敗・取得中・本当に 0 件）を言い分ける。 */
export function ListPlaceholder({ what, error, ready, children, className = '' }: ListPlaceholderProps) {
  if (!ready && error) return <FetchFailedNotice what={what} error={error} className={className} />
  return (
    <div className={`px-4 py-8 text-center text-sm text-[#7d92b0] ${className}`}>
      {ready ? children : `${what}を読み込み中…`}
    </div>
  )
}

/** 件数の欄で、失敗を 0 と書かないための表示。 */
export const NOT_FETCHED = '—'
export const NOT_FETCHED_TITLE = '取得できませんでした（0 件ではありません）'

/** 件数を「—」にしたとき、失敗なら理由を title に付ける（取得中は付けない）。 */
export const notFetchedTitle = (error: unknown, ready: boolean): string | undefined =>
  !ready && error ? NOT_FETCHED_TITLE : undefined

/** 選択肢（担当者・端末など）が読めないとき、選択欄のそばで言う。空の選択欄は「候補なし」に見える。 */
export function CandidatesFailed({ what, error, ready }: { what: string; error: unknown; ready: boolean }) {
  if (ready || !error) return null
  return (
    <p role="alert" className="mt-1 text-xs text-red-400">
      {what}の候補を取得できませんでした（候補が無いという意味ではありません）
    </p>
  )
}
