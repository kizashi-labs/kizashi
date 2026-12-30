'use client'

import { useState, useEffect, useRef, useCallback } from 'react'
import { useRouter } from 'next/navigation'
import { Bell, X, Check, AlertCircle, Info, ShieldAlert } from 'lucide-react'
import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { USE_MOCK } from '@/lib/mock'

// ── Types ──────────────────────────────────────────────────────
export type NotificationType = 'alert' | 'system' | 'agent' | 'alert_critical' | 'agent_offline' | 'incident_created' | 'rule_matched' | 'system_warning'
export type FilterTab = 'all' | 'alert' | 'system' | 'agent'

export interface Notification {
  id: string
  type: NotificationType
  title: string
  message: string
  /** サーバは返さない。この画面がブラウザに保存した既読から付ける。 */
  read?: boolean
  created_at: string
  link: string
  kind?: 'alert' | 'incident'
  severity?: number
}

/**
 * GET /api/v1/notifications/unread の応答（server/internal/api/notifications_unread.go）。
 *
 * ★**以前はこれを `apiFetchList` で読んでいた。** サーバは件数だけの
 * `{count, urgent_alerts, new_incidents}` を返しており、配列も包みも無い
 * 応答を `apiFetchList` は黙って `[]` にするので、**重大な警報が出ていても
 * ベルは常に「通知はありません」だった**（2026-12-14）。いまはサーバが
 * 同じ条件の項目を `items` で返し、ここは形を明示して読む。
 *
 * `count` は上限を掛けずに数えた件数なので、`items` より多いことがある。
 */
export interface UnreadResponse {
  count: number
  urgent_alerts: number
  new_incidents: number
  items: Notification[]
}

// ── Mock Data ──────────────────────────────────────────────────
const MOCK_STORAGE_KEY = 'edr_notifications_mock'

const BASE_MOCK: Notification[] = [
  {
    id: '1',
    type: 'alert_critical',
    title: 'Critical: Mimikatz Detected',
    message: 'Mimikatz detected on WORKSTATION-04 — credential dumping attempt blocked',
    read: false,
    created_at: new Date(Date.now() - 5 * 60 * 1000).toISOString(),
    link: '/alerts',
  },
  {
    id: '2',
    type: 'agent_offline',
    title: 'Agent Offline',
    message: 'Agent agent-linux-02 went offline — last seen 12 minutes ago',
    read: false,
    created_at: new Date(Date.now() - 12 * 60 * 1000).toISOString(),
    link: '/endpoints',
  },
  {
    id: '3',
    type: 'incident_created',
    title: 'New Incident Created',
    message: 'New incident: Lateral Movement Campaign — severity HIGH, 3 endpoints affected',
    read: false,
    created_at: new Date(Date.now() - 28 * 60 * 1000).toISOString(),
    link: '/incidents',
  },
  {
    id: '4',
    type: 'rule_matched',
    title: 'YARA Rule Matched',
    message: "YARA rule 'Cobalt Strike' matched on SERVER-01 — file: svchost_fake.exe",
    read: false,
    created_at: new Date(Date.now() - 45 * 60 * 1000).toISOString(),
    link: '/admin/yara-rules',
  },
  {
    id: '5',
    type: 'system_warning',
    title: 'System Warning',
    message: 'Database connection pool at 85% capacity — consider scaling resources',
    read: true,
    created_at: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString(),
    link: '/admin/system-status',
  },
]

function getMockNotifications(): Notification[] {
  return BASE_MOCK
}

// ── 既読（このブラウザにだけ保存） ─────────────────────────────
//
// ★**既読はサーバに保存しない。** 利用者ごとの既読を覚える表がサーバに無く、
// 以前ここが叩いていた POST /notifications/{id}/read と /read-all は
// **経路そのものが無かった**（404。frontend_route_gaps.txt に載っていた）。
// 失敗は誰にも見えず、押した項目は次の取得で未読に戻っていた。
//
// いまはブラウザの localStorage に、ログイン中の利用者ごとに覚える。
// 別のブラウザや端末では未読のまま出る —— パネルにもそう書いてある。
// 項目そのものは、警報やインシデントを処理すればサーバの一覧から消える。
const READ_STORAGE_PREFIX = 'edr_notifications_read:'
/** 覚えておく既読の上限。古いものから捨てる。 */
const READ_STORAGE_MAX = 500

function readStorageKey(): string {
  if (typeof window === 'undefined') return READ_STORAGE_PREFIX + 'anon'
  try {
    const u = JSON.parse(localStorage.getItem('edr_user') || 'null')
    const who = u && (u.id || u.email)
    return READ_STORAGE_PREFIX + (who ? String(who) : 'anon')
  } catch {
    return READ_STORAGE_PREFIX + 'anon'
  }
}

function loadReadIds(): string[] {
  if (typeof window === 'undefined') return []
  try {
    const v = JSON.parse(localStorage.getItem(readStorageKey()) || '[]')
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return []
  }
}

/** 保存できたか。できなければ（容量・プライベートモード）画面に出す。 */
function saveReadIds(ids: string[]): boolean {
  if (typeof window === 'undefined') return false
  try {
    localStorage.setItem(readStorageKey(), JSON.stringify(ids.slice(-READ_STORAGE_MAX)))
    return true
  } catch {
    return false
  }
}

// ── Relative Time ──────────────────────────────────────────────
function relativeTime(isoString: string): string {
  const diff = Date.now() - new Date(isoString).getTime()
  const seconds = Math.floor(diff / 1000)
  if (seconds < 60) return `${seconds}秒前`
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes}分前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours}時間前`
  const days = Math.floor(hours / 24)
  return `${days}日前`
}

// ── Notification Icon ──────────────────────────────────────────
function NotificationIcon({ type }: { type: NotificationType }) {
  if (type === 'alert' || type === 'alert_critical') {
    return (
      <div className="shrink-0 w-8 h-8 rounded-full bg-red-500/10 flex items-center justify-center">
        <ShieldAlert className="w-4 h-4 text-red-400" />
      </div>
    )
  }
  if (type === 'agent' || type === 'agent_offline') {
    return (
      <div className="shrink-0 w-8 h-8 rounded-full bg-orange-500/10 flex items-center justify-center">
        <AlertCircle className="w-4 h-4 text-orange-400" />
      </div>
    )
  }
  if (type === 'incident_created') {
    return (
      <div className="shrink-0 w-8 h-8 rounded-full bg-yellow-500/10 flex items-center justify-center">
        <AlertCircle className="w-4 h-4 text-yellow-400" />
      </div>
    )
  }
  if (type === 'rule_matched') {
    return (
      <div className="shrink-0 w-8 h-8 rounded-full bg-purple-500/10 flex items-center justify-center">
        <ShieldAlert className="w-4 h-4 text-purple-400" />
      </div>
    )
  }
  if (type === 'system_warning') {
    return (
      <div className="shrink-0 w-8 h-8 rounded-full bg-yellow-500/10 flex items-center justify-center">
        <Info className="w-4 h-4 text-yellow-400" />
      </div>
    )
  }
  return (
    <div className="shrink-0 w-8 h-8 rounded-full bg-blue-500/10 flex items-center justify-center">
      <Info className="w-4 h-4 text-blue-400" />
    </div>
  )
}

// ── Notification Item ──────────────────────────────────────────
interface NotificationItemProps {
  notification: Notification
  onRead: (id: string) => void
  onClick: (notification: Notification) => void
}

function NotificationItem({ notification, onRead, onClick }: NotificationItemProps) {
  const borderColor =
    notification.type === 'alert'
      ? 'border-l-red-500/60'
      : notification.type === 'agent'
      ? 'border-l-orange-500/60'
      : 'border-l-blue-500/60'

  return (
    <div
      className={`
        relative flex items-start gap-3 px-4 py-3 cursor-pointer
        border-l-2 ${borderColor}
        ${notification.read ? 'opacity-60' : 'bg-[#0f1929]/40'}
        hover:bg-[#19253d]/60 transition-colors group
      `}
      onClick={() => onClick(notification)}
    >
      {/* Unread dot */}
      {!notification.read && (
        <span className="absolute top-3.5 right-4 w-2 h-2 rounded-full bg-[#e8002d] shrink-0" />
      )}

      <NotificationIcon type={notification.type} />

      <div className="flex-1 min-w-0 pr-4">
        <p className={`text-sm font-medium truncate ${notification.read ? 'text-[#7d92b0]' : 'text-[#e2e8f4]'}`}>
          {notification.title}
        </p>
        <p className="text-xs text-[#4d6480] mt-0.5 line-clamp-2">
          {notification.message}
        </p>
        <p className="text-[10px] text-[#3d5068] mt-1">
          {relativeTime(notification.created_at)}
        </p>
      </div>

      {/* Mark as read button (shows on hover) */}
      {!notification.read && (
        <button
          className="absolute right-7 top-3 opacity-0 group-hover:opacity-100 transition-opacity p-0.5 rounded-sm hover:bg-[#19253d] text-[#3d5068] hover:text-[#7d92b0]"
          title="既読にする"
          onClick={(e) => {
            e.stopPropagation()
            onRead(notification.id)
          }}
        >
          <Check className="w-3 h-3" />
        </button>
      )}
    </div>
  )
}

// ── Filter Tabs ────────────────────────────────────────────────
const TABS: { value: FilterTab; label: string }[] = [
  { value: 'all', label: 'すべて' },
  { value: 'alert', label: 'アラート' },
  { value: 'system', label: 'システム' },
  { value: 'agent', label: 'エージェント' },
]

// ── Main Component ─────────────────────────────────────────────
export function NotificationCenter() {
  const router = useRouter()
  const [open, setOpen] = useState(false)
  const [activeTab, setActiveTab] = useState<FilterTab>('all')
  const [useMock, setUseMock] = useState(false)
  const [readIds, setReadIds] = useState<string[]>([])
  const [readSaveFailed, setReadSaveFailed] = useState(false)
  const dropdownRef = useRef<HTMLDivElement>(null)
  const buttonRef = useRef<HTMLButtonElement>(null)

  // 同じ利用者が別のタブで既読にした分も拾う（storage イベントは他のタブでだけ起きる）。
  useEffect(() => {
    setReadIds(loadReadIds())
    const onStorage = (e: StorageEvent) => {
      if (e.key === null || e.key === readStorageKey()) setReadIds(loadReadIds())
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])

  // ── Fetch notifications from API ─────────────────────────────
  const { data, error: fetchError, isSuccess } = useQuery<UnreadResponse>({
    queryKey: ['notifications-unread'],
    queryFn: () => apiFetch<UnreadResponse>('/api/v1/notifications/unread'),
    refetchInterval: 60_000,
    staleTime: 30_000,
    retry: 1,
  })
  // 形が違えば（items が配列でなければ）0 件と言わずに、取得できなかった側に倒す。
  const shapeError = isSuccess && !Array.isArray(data?.items)
  const apiNotifications: Notification[] = isSuccess && Array.isArray(data?.items) ? data.items : []
  const totalCount = isSuccess && typeof data?.count === 'number' ? data.count : apiNotifications.length

  // デモ環境でだけ作り物に切り替えます。
  //
  // 以前は USE_MOCK を見ておらず、APIが落ちたときも、正常に空を返したときも
  // 作り物に切り替わっていました。これはヘッダーの通知ベルなので、全画面で
  // 「Critical: Mimikatz Detected on WORKSTATION-04」が出ます。存在しない
  // 端末の、起きていない検知です。そして通知が0件であることは、
  // 「取得できなかった」でも「デモを見せるべき」でもありません。
  useEffect(() => {
    if (!USE_MOCK) return
    if (fetchError || (isSuccess && apiNotifications.length === 0)) {
      setUseMock(true)
    }
  }, [fetchError, isSuccess, apiNotifications.length])

  const mocking = USE_MOCK && useMock
  const source: Notification[] = mocking ? getMockNotifications() : apiNotifications
  const readSet = new Set(readIds)
  const notifications: Notification[] = source.map(n => ({ ...n, read: readSet.has(n.id) }))
  const failed = !mocking && (fetchError || shapeError)

  // ── 既読（ブラウザにだけ保存） ───────────────────────────────
  const markRead = useCallback((ids: string[]) => {
    if (ids.length === 0) return
    // 手元の state だけから書くと、別のタブが後から保存した既読を上書きで消す。
    // 保存済みの値とまとめてから書く。
    const merged = [...loadReadIds(), ...readIds].filter((x, i, a) => a.indexOf(x) === i)
    const next = [...merged.filter(x => !ids.includes(x)), ...ids].slice(-READ_STORAGE_MAX)
    setReadIds(next)
    setReadSaveFailed(!saveReadIds(next))
  }, [readIds])
  const markAllRead = useCallback(() => {
    markRead(notifications.filter(n => !n.read).map(n => n.id))
  }, [markRead, notifications])

  // ── Outside click handler ─────────────────────────────────────
  useEffect(() => {
    function handleClickOutside(e: MouseEvent) {
      if (
        dropdownRef.current &&
        !dropdownRef.current.contains(e.target as Node) &&
        buttonRef.current &&
        !buttonRef.current.contains(e.target as Node)
      ) {
        setOpen(false)
      }
    }
    if (open) {
      document.addEventListener('mousedown', handleClickOutside)
    }
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [open])

  // ── Navigate on click ─────────────────────────────────────────
  const handleNotificationClick = useCallback((notification: Notification) => {
    markRead([notification.id])
    setOpen(false)
    router.push(notification.link)
  }, [markRead, router])

  // ── Filtered list ─────────────────────────────────────────────
  // Map extended types to base filter categories
  const typeToTab = (t: NotificationType): FilterTab => {
    if (t === 'alert' || t === 'alert_critical' || t === 'rule_matched') return 'alert'
    if (t === 'agent' || t === 'agent_offline') return 'agent'
    if (t === 'system' || t === 'system_warning' || t === 'incident_created') return 'system'
    return 'system'
  }

  const filteredNotifications = activeTab === 'all'
    ? notifications
    : notifications.filter(n => typeToTab(n.type) === activeTab)

  const unreadCount = notifications.filter(n => !n.read).length

  return (
    <div className="relative">
      {/* Bell Button */}
      <button
        ref={buttonRef}
        onClick={() => setOpen(prev => !prev)}
        className={`relative p-1.5 rounded-sm transition-colors ${
          unreadCount > 0
            ? 'text-[#e8002d] hover:bg-[#e8002d]/10'
            : 'text-[#3d5068] hover:bg-[#19253d] hover:text-[#7d92b0]'
        }`}
        aria-label="通知センター"
        aria-expanded={open}
      >
        <Bell className="w-4 h-4" />
        {unreadCount > 0 && (
          <span
            className="absolute -top-0.5 -right-0.5 w-4 h-4 text-[9px] font-bold bg-[#e8002d] text-white rounded-full flex items-center justify-center critical-pulse"
          >
            {unreadCount > 9 ? '9+' : unreadCount}
          </span>
        )}
      </button>

      {/* Dropdown Panel */}
      {open && (
        <div
          ref={dropdownRef}
          className="fixed z-50 mt-2 bg-[#0d1220] border border-[#1e2d42] rounded-lg shadow-xl w-96 flex flex-col max-h-[calc(100vh-80px)]"
          style={{
            top: buttonRef.current
              ? buttonRef.current.getBoundingClientRect().bottom + 8
              : 48,
            right: buttonRef.current
              ? window.innerWidth - buttonRef.current.getBoundingClientRect().right
              : 16,
          }}
        >
          {/* Panel Header */}
          <div className="flex items-center justify-between px-4 py-3 border-b border-[#1e2d42]">
            <div className="flex items-center gap-2">
              <Bell className="w-4 h-4 text-[#7d92b0]" />
              <h2 className="text-sm font-semibold text-[#e2e8f4]">通知</h2>
              {unreadCount > 0 && (
                <span className="text-[10px] bg-[#e8002d]/20 text-[#e8002d] border border-[#e8002d]/30 px-1.5 py-0.5 rounded-full font-medium">
                  {unreadCount} 件未読
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {unreadCount > 0 && (
                <button
                  onClick={markAllRead}
                  className="text-[10px] text-[#4d8fff] hover:text-[#7daaff] transition-colors disabled:opacity-50 px-2 py-0.5 rounded-sm hover:bg-[#4d8fff]/10"
                >
                  すべて既読
                </button>
              )}
              <button
                onClick={() => setOpen(false)}
                className="p-1 rounded-sm text-[#3d5068] hover:text-[#7d92b0] hover:bg-[#19253d] transition-colors"
                aria-label="閉じる"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Filter Tabs */}
          <div className="flex border-b border-[#1e2d42]">
            {TABS.map(tab => (
              <button
                key={tab.value}
                onClick={() => setActiveTab(tab.value)}
                className={`flex-1 text-[11px] py-2 font-medium transition-colors ${
                  activeTab === tab.value
                    ? 'text-[#4d8fff] border-b-2 border-[#4d8fff] bg-[#4d8fff]/5'
                    : 'text-[#4d6480] hover:text-[#7d92b0] hover:bg-[#19253d]/40'
                }`}
              >
                {tab.label}
                {tab.value !== 'all' && (
                  <span className="ml-1 text-[9px] text-[#3d5068]">
                    ({notifications.filter(n => typeToTab(n.type) === tab.value).length})
                  </span>
                )}
              </button>
            ))}
          </div>

          {/* Notification List */}
          <div className="flex-1 overflow-y-auto divide-y divide-[#1e2d42]/50">
            {failed ? (
              <div role="alert" className="flex flex-col items-center justify-center py-12 px-4 text-center">
                <Bell className="w-8 h-8 text-red-500/40 mb-3" />
                <p className="text-sm text-red-300">通知を取得できませんでした</p>
                <p className="text-[11px] text-[#3d5068] mt-1">
                  未読が0件なのではありません。サーバに届いていません。
                </p>
              </div>
            ) : filteredNotifications.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-12 px-4 text-center">
                <Bell className="w-8 h-8 text-[#1e2d42] mb-3" />
                <p className="text-sm text-[#4d6480]">通知はありません</p>
                <p className="text-[11px] text-[#3d5068] mt-1">
                  {activeTab !== 'all' ? 'このカテゴリに通知はありません' : '現在、新しい通知はありません'}
                </p>
              </div>
            ) : (
              filteredNotifications.map(notification => (
                <NotificationItem
                  key={notification.id}
                  notification={notification}
                  onRead={(id) => markRead([id])}
                  onClick={handleNotificationClick}
                />
              ))
            )}
          </div>

          {/* Panel Footer */}
          <div className="border-t border-[#1e2d42] px-4 py-2.5 space-y-1.5">
            {readSaveFailed && (
              <p role="status" className="text-[10px] text-red-300">
                既読をこのブラウザに保存できませんでした。再読み込みすると未読に戻ります。
              </p>
            )}
            {!failed && !mocking && totalCount > apiNotifications.length && (
              <p className="text-[10px] text-[#7d92b0]">
                新しい {apiNotifications.length} 件を表示しています（ほか {totalCount - apiNotifications.length} 件）
              </p>
            )}
            <div className="flex items-center justify-between gap-2">
              <p className="text-[10px] text-[#3d5068]">
                既読はこのブラウザにだけ保存されます（サーバには保存されません）
              </p>
              <button
                onClick={() => {
                  setOpen(false)
                  router.push('/alerts')
                }}
                className="shrink-0 text-[11px] text-[#4d8fff] hover:text-[#7daaff] transition-colors px-2 py-1 rounded-sm hover:bg-[#4d8fff]/10"
              >
                警報の一覧へ →
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
