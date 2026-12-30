import Link from 'next/link'
import { format, parseISO, differenceInHours, differenceInDays } from 'date-fns'
import { ja } from 'date-fns/locale'
import { Bot, ChevronRight, Monitor, MessageSquare, UserCheck, Clock, Tag } from 'lucide-react'
import type { Alert } from '@/types/api'
import { SeverityBadge, StatusBadge, getSeverityColor } from '@/components/ui/badges'

// 表示する時刻は「発生時刻」を優先する。
//
// 以前は created_at (行の書き込み時刻) をラベルなしで出していたため、
// 検知が遅れると 2 時間前の活動が「たった今」に見えた。発生時刻が
// あればそれを出し、無ければ検知時刻であることを "検" で明示する。
function alertTimeLabel(alert: Alert, fmt: string) {
  if (alert.event_time) return format(parseISO(alert.event_time), fmt, { locale: ja })
  return `検 ${format(parseISO(alert.created_at), fmt, { locale: ja })}`
}

// ずれが 1 分以上あるときだけ両方を出す。ほとんどの経路は即時なので
// (実測 81.3% が 1 分未満)、常に 2 つ並べると読みにくくなる。
function alertTimeTitle(alert: Alert) {
  const detected = format(parseISO(alert.created_at), 'MM/dd HH:mm:ss', { locale: ja })
  if (!alert.event_time) return `検知 ${detected}（発生時刻は未取得）`
  const gapSec = (parseISO(alert.created_at).getTime() - parseISO(alert.event_time).getTime()) / 1000
  const occurred = format(parseISO(alert.event_time), 'MM/dd HH:mm:ss', { locale: ja })
  if (gapSec < 60) return `発生 ${occurred}`
  const gapMin = Math.round(gapSec / 60)
  return `発生 ${occurred} / 検知 ${detected}（検知まで ${gapMin} 分）`
}

// 経過時間は「イベントが起きてから」を測る。行を書いた時刻ではない。
//
// このバッジは 4h / 24h / 72h の境目で色を変えて緊急度を示す。基準を
// created_at (行の書き込み時刻) にしていたため、検知が遅れた分だけ
// **実態より新しく＝軽く**表示されていた。実測 (検証EC2 2026-09-11、
// 直近6時間の300件) では 16.7% が 1〜4 時間ずれており、4 時間前の活動が
// 「1h」のグレーで出る状態だった。
//
// event_time が無いときは created_at に落とすが、その事実を隠さない
// (title に明記する)。
function AlertAge({ eventTime, createdAt, status }: { eventTime?: string; createdAt: string; status: string }) {
  if (status === 'resolved' || status === 'false_positive') return null
  const now = new Date()
  const basis = eventTime ?? createdAt
  const created = parseISO(basis)
  const hours = differenceInHours(now, created)
  const days = differenceInDays(now, created)

  const label = hours < 1 ? '<1h' : hours < 24 ? `${hours}h` : `${days}d`
  const cls = hours >= 72
    ? 'text-[#ff4d6d] bg-[#e8002d]/10 border-[#e8002d]/30'
    : hours >= 24
    ? 'text-[#ffb74d] bg-[#ff9800]/10 border-[#ff9800]/30'
    : hours >= 4
    ? 'text-[#ffb74d] bg-[#ff9800]/5 border-transparent'
    : 'text-[#3d5068] border-transparent'

  const title = eventTime
    ? `イベント発生からの経過時間 (発生 ${format(parseISO(eventTime), 'MM/dd HH:mm', { locale: ja })})`
    : '発生時刻が未取得のため、検知時刻からの経過時間'

  return (
    <span title={title}
      className={`flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-sm font-mono border ${cls}`}>
      <Clock className="w-2.5 h-2.5" />
      {label}
      {!eventTime && <span className="opacity-60">*</span>}
    </span>
  )
}

// 重複排除で畳まれた分を含めて「何回鳴ったか」。1 回なら何も出さない。
//
// 畳まれた行は resolved になり一覧から消えるので、これが無いと
// 「偶発的な 1 回」と「12 秒に 3 回」が同じ 1 枚のカードに見える (#1256)。
// 数はサーバが異なる証拠 (event_ids) で数えている。同じ事象を 2 つの
// エンジンが鳴らした分は 1 回。**統合した行数ではない**ので、文言に
// 「N 件を統合」とは書かない（3 回の検知で 5 行が畳まれていることがある）。
export function OccurrenceBadge({ occurrences }: { occurrences?: number }) {
  if (!occurrences || occurrences < 2) return null
  return (
    <span
      data-testid="occurrence-badge"
      title={`計 ${occurrences} 回検知（重複排除で統合）`}
      className="flex items-center text-[10px] font-mono font-semibold text-[#f59e0b] bg-[#f59e0b]/10 border border-[#f59e0b]/30 rounded-sm px-1.5 py-0.5"
    >
      ×{occurrences}
    </span>
  )
}

interface AlertCardProps {
  alert: Alert
  compact?: boolean
}

export function AlertCard({ alert, compact = false }: AlertCardProps) {
  const severityColor = getSeverityColor(alert.severity)

  if (compact) {
    return (
      <Link
        href={`/alerts/${alert.id}`}
        className="flex items-center gap-3 px-3 py-2.5 rounded-sm transition-colors hover:bg-[#19253d] group border-l-2"
        style={{ borderLeftColor: severityColor }}
      >
        <div className="flex-1 min-w-0">
          <p className="text-xs text-[#e2e8f4] truncate font-medium">{alert.title}</p>
          <p className="text-[10px] text-[#3d5068] font-mono mt-0.5">
            {alert.agent_hostname} · {alertTimeLabel(alert, 'HH:mm')}
          </p>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          <OccurrenceBadge occurrences={alert.occurrences} />
          {alert.ai_analyzed && (
            <Bot className="w-3 h-3 text-[#7c3aed]" />
          )}
          <StatusBadge status={alert.status} />
          <ChevronRight className="w-3.5 h-3.5 text-[#3d5068] opacity-0 group-hover:opacity-100 transition-opacity" />
        </div>
      </Link>
    )
  }

  return (
    <Link
      href={`/alerts/${alert.id}`}
      className="block fc-card p-4 hover:border-[#1a6bff]/30 hover:bg-[#161f33] transition-all group border-l-2"
      style={{ borderLeftColor: severityColor }}
    >
      {/* Header */}
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-2 flex-wrap">
          <SeverityBadge severity={alert.severity} />
          <StatusBadge status={alert.status} />
          <OccurrenceBadge occurrences={alert.occurrences} />
          {alert.ai_analyzed && (
            <span className="flex items-center gap-1 text-[10px] bg-[#7c3aed]/10 text-[#a78bfa] border border-[#7c3aed]/25 rounded-sm px-1.5 py-0.5 font-semibold tracking-wide">
              <Bot className="w-2.5 h-2.5" />
              AI
            </span>
          )}
        </div>
        <ChevronRight className="w-4 h-4 text-[#3d5068] group-hover:text-[#7d92b0] shrink-0 transition-colors mt-0.5" />
      </div>

      {/* Title */}
      <h3 className="text-sm font-semibold text-[#e2e8f4] mb-1.5 line-clamp-2">
        {alert.title}
      </h3>

      {/* AI Summary */}
      {alert.ai_summary && (
        <p className="text-[11px] text-[#7d92b0] mb-3 line-clamp-2 leading-relaxed">
          {alert.ai_summary}
        </p>
      )}

      {/* Operator-applied tags. Without these the bulk-tag action has no
          visible effect anywhere in the console. */}
      {!!alert.tags?.length && (
        <div className="flex items-center gap-1 flex-wrap mb-1">
          {alert.tags.map(tag => (
            <span
              key={tag}
              className="flex items-center gap-1 text-[10px] text-[#7d92b0] bg-[#1e2d42] border border-[#2a3d5a] rounded-sm px-1.5 py-0.5"
            >
              <Tag className="w-2.5 h-2.5" />
              {tag}
            </span>
          ))}
        </div>
      )}

      {/* Footer */}
      <div className="flex items-center justify-between mt-3 pt-2.5 border-t border-[#1e2d42]">
        <div className="flex items-center gap-1.5 text-[11px] text-[#3d5068] font-mono">
          <Monitor className="w-3 h-3" />
          {alert.agent_hostname}
        </div>
        <div className="flex items-center gap-2">
          {alert.assigned_to_name && (
            <span className="flex items-center gap-1 text-[10px] text-[#5a99ff]">
              <UserCheck className="w-3 h-3" />
              {alert.assigned_to_name}
            </span>
          )}
          {!!alert.comment_count && (
            <span className="flex items-center gap-1 text-[10px] text-[#3d5068]">
              <MessageSquare className="w-3 h-3" />
              {alert.comment_count}
            </span>
          )}
          <AlertAge eventTime={alert.event_time} createdAt={alert.created_at} status={alert.status} />
          <span className="text-[10px] text-[#3d5068] font-mono"
            title={alertTimeTitle(alert)}>
            {alertTimeLabel(alert, 'MM/dd HH:mm')}
          </span>
        </div>
      </div>
    </Link>
  )
}
