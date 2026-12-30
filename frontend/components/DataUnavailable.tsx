'use client'

import { AlertTriangle, Info, Lock, RefreshCw } from 'lucide-react'
import { planRequiredMessage } from '@/lib/planMessage'

// サーバは、読み取りに失敗したときに 200 と空のリストを返すのをやめました。
// ただし画面側は data が undefined になったとき `?? []` / `?? 0` で
// そのまま 0件・0 を描画します。つまりサーバが正直になっても、
// 運用担当の目には以前と同じ「該当なし」が映ります。
//
// SOC にとって「脆弱性0件」「未対応アラート0件」は行動を決める情報です。
// それが「取得できなかった」であることは、画面の中で言われなければ
// 伝わりません。ログにも、トーストにも、10秒後には消えます。
//
// BackendPendingBanner が「このページのAPIはまだありません」と正直に
// 言うのと同じ考え方で、こちらは「今この数字は取れていません」と言います。

export interface DataUnavailableProps {
  /** useQuery の error。複数のクエリを持つ画面では errors を使う。 */
  error?: unknown
  /** 画面が複数のクエリを持つ場合。1つでも失敗していれば表示する。 */
  errors?: unknown[]
  /** 「脆弱性」「アラート」など、取れなかったものの名前。 */
  what?: string
  /** 再試行。渡されたときだけボタンを出す。 */
  onRetry?: () => void
  className?: string
}

/**
 * 取得に失敗したことを画面上で伝える帯。
 *
 * エラーが無ければ何も描画しないので、一覧の上に一行置いておけば足ります。
 */
export function DataUnavailable({
  error,
  errors,
  what,
  onRetry,
  className = '',
}: DataUnavailableProps) {
  const all = [...(errors ?? []), ...(error !== undefined ? [error] : [])]
  const failed = all.filter(Boolean)
  if (failed.length === 0) return null

  const subject = what ? `${what}を` : 'データを'
  const detail = messageOf(failed[0])

  // 501 は「この機能はまだ実装されていません」で、障害ではありません。
  //
  // それを赤い帯で「取得できませんでした / 表示されている件数は実際の値
  // ではありません」と言うと、**運用担当は障害として扱います。**
  // 再試行ボタンまで出るので、決して直らないものを何度も押させます
  // （`lib/api.ts` が 501 でトーストを出さないのと同じ理由）。
  //
  // 全部が 501 のときだけ言い方を変えます。1 つでも本物の失敗が混ざって
  // いれば赤のままにします —— **未実装の陰に障害を隠さないため。**
  // 402 plan_required は「ご契約のプランでは使えない機能」で、障害ではありません。
  //
  // 以前は赤い帯で「取得できませんでした / plan_required」と出し、その下に
  // 作り物の 0 が並んでいました（コンプライアンス・エグゼクティブダッシュボード・
  // API キー管理、2026-12-10 に検証 EC2 で利用者が発見）。再試行しても決して
  // 直らないので、501 と同じく言い方を変え、必要なプランを言います。
  // 全部が 402 のときだけです —— 本物の失敗が混ざれば赤のままにします。
  if (failed.every(isPlanRequired)) {
    const first = failed[0] as PlanRequiredError
    return (
      <div
        role="status"
        className={`flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-950/20 p-4 ${className}`}
      >
        <div className="w-8 h-8 bg-amber-500/10 rounded-lg flex items-center justify-center shrink-0">
          <Lock className="w-4 h-4 text-amber-400" />
        </div>
        <div className="flex-1 min-w-0">
          <p className="text-sm font-semibold text-amber-200">
            {planRequiredMessage(first.requiredPlan)}
          </p>
          <p className="text-xs text-[#8899aa] mt-0.5 leading-relaxed">
            障害ではありません。プランに含まれないため、この画面に 0 と出ている数字は実際の値ではありません。
          </p>
          {first.upgradeMessage && (
            <p className="text-xs text-[#5a6a7a] mt-1 break-words">{first.upgradeMessage}</p>
          )}
        </div>
      </div>
    )
  }

  if (failed.every(isNotImplemented)) {
    return (
      <div
        role="status"
        className={`flex items-start gap-3 rounded-xl border border-[#1e2d42] bg-[#0d1220] p-4 ${className}`}
      >
        <div className="w-8 h-8 bg-[#1e2d42]/60 rounded-lg flex items-center justify-center shrink-0">
          <Info className="w-4 h-4 text-[#7d92b0]" />
        </div>
        <div className="flex-1 min-w-0">
          <p className="text-sm font-semibold text-[#e2e8f4]">
            この機能はまだ実装されていません
          </p>
          <p className="text-xs text-[#7d92b0] mt-0.5 leading-relaxed">
            {subject}作る仕組みがサーバにありません。待っても出てきません。
          </p>
          {detail && (
            <p className="text-xs text-[#5a6a7a] mt-1 break-words">{detail}</p>
          )}
        </div>
      </div>
    )
  }

  return (
    <div
      role="alert"
      className={`flex items-start gap-3 rounded-xl border border-red-500/40 bg-red-950/30 p-4 ${className}`}
    >
      <div className="w-8 h-8 bg-red-500/10 rounded-lg flex items-center justify-center shrink-0">
        <AlertTriangle className="w-4 h-4 text-red-400" />
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-semibold text-red-300">
          {subject}取得できませんでした
        </p>
        <p className="text-xs text-[#8899aa] mt-0.5 leading-relaxed">
          この画面に表示されている件数は実際の値ではありません。
          {failed.length > 1 && `（${failed.length}件の取得が失敗しています）`}
        </p>
        {detail && (
          <p className="text-xs text-[#5a6a7a] mt-1 break-words">{detail}</p>
        )}
      </div>
      {onRetry && (
        <button
          onClick={onRetry}
          className="flex items-center gap-1.5 text-xs text-red-300 hover:text-white border border-red-500/40 rounded-lg px-3 py-1.5 shrink-0 transition-colors"
        >
          <RefreshCw className="w-3 h-3" />
          再試行
        </button>
      )}
    </div>
  )
}

type PlanRequiredError = { status?: number; requiredPlan?: string; upgradeMessage?: string }

/** 402（plan_required）か。`lib/api.ts` が status と必要なプランを載せています。 */
function isPlanRequired(e: unknown): boolean {
  return typeof e === 'object' && e !== null &&
    (e as PlanRequiredError).status === 402
}


/** 501 か。`lib/api.ts` が error に status を載せています。 */
function isNotImplemented(e: unknown): boolean {
  return typeof e === 'object' && e !== null &&
    (e as { status?: number }).status === 501
}

function messageOf(e: unknown): string {
  if (e instanceof Error) return e.message
  if (typeof e === 'string') return e
  return ''
}
