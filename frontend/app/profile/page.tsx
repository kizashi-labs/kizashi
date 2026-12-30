'use client'

import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { adoptReissuedToken, apiFetch, apiFetchList } from '@/lib/api'
import { inEdition } from '@/lib/edition'
import {
  User, Lock, ShieldCheck, ShieldOff, Eye, EyeOff,
  CheckCircle, AlertCircle, KeyRound, Pencil, X, Check,
  Smartphone, Mail, Plus, Copy, Trash2, Clock, Globe,
  Bell, BellOff, Activity, Settings, RefreshCw
} from 'lucide-react'

import { PageDataUnavailable } from '@/components/PageDataUnavailable'
import { FetchFailedNotice, ListPlaceholder } from '@/components/FetchFailedNotice'
import { PageSaveFailed } from '@/components/PageSaveFailed'

// ── Types ──────────────────────────────────────────────────────────────────

interface UserProfile {
  id: string
  email: string
  full_name?: string
  role: string
  mfa_enabled: boolean
  totp_enabled?: boolean
  email_mfa_enabled?: boolean
  created_at?: string
  last_login?: string
  timezone?: string
  language?: string
}

interface APIKey {
  id: string
  name: string
  key_prefix: string
  created_at: string
  last_used_at?: string
  expires_at?: string
  /** 一覧は失効した鍵も返す。 */
  revoked?: boolean
}

interface LoginEvent {
  id: string
  ip_address: string
  user_agent: string
  created_at: string
  success: boolean
  location?: string
}

interface APICallEvent {
  id: string
  method: string
  path: string
  status: number
  created_at: string
}

interface NotificationPref {
  event_type: string
  label: string
  email: boolean
  in_app: boolean
}

const ALL_TABS = [
  { id: 'profile',       label: 'プロフィール',  icon: User },
  { id: 'security',      label: 'セキュリティ',  icon: Lock },
  { id: 'mfa',           label: 'MFA',           icon: ShieldCheck },
  { id: 'api-keys',      label: 'API キー',      icon: KeyRound },
  { id: 'activity',      label: 'アクティビティ', icon: Activity },
  { id: 'notifications', label: '通知設定',       icon: Bell },
] as const
type TabID = typeof ALL_TABS[number]['id']
// API キーの無い版では、開いても必ず取得に失敗するタブになるので出さない。
const TABS = ALL_TABS.filter(t => t.id !== 'api-keys' || inEdition('api_keys'))

// ── Helpers ────────────────────────────────────────────────────────────────

function Card({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={`bg-[#0d1220] rounded-xl border border-[#1e2d42] p-5 ${className}`}>
      {children}
    </div>
  )
}

function Badge({ role }: { role: string }) {
  const map: Record<string, string> = {
    admin:   'bg-red-900/40 text-red-300',
    analyst: 'bg-blue-900/40 text-blue-300',
    viewer:  'bg-[#161f33] text-[#7d92b0]',
  }
  const labels: Record<string, string> = { admin: '管理者', analyst: 'アナリスト', viewer: 'ビューアー' }
  return (
    <span className={`text-xs px-2.5 py-1 rounded-full font-medium ${map[role] ?? map.viewer}`}>
      {labels[role] ?? role}
    </span>
  )
}

// ── Main Page ──────────────────────────────────────────────────────────────

export default function ProfilePage() {
  const qc = useQueryClient()
  const [tab, setTab] = useState<TabID>('profile')

  const { data: profile, error: profileError } = useQuery<UserProfile>({
    queryKey: ['me'],
    queryFn: () => apiFetch<UserProfile>('/api/v1/users/me'),
  })

  // 読めないときに読み込み中の印を回し続けない。
  if (!profile && profileError) {
    return (
      <div className="min-h-screen bg-[#070d19] flex items-center justify-center">
        <FetchFailedNotice what="プロフィール" error={profileError} />
      </div>
    )
  }

  if (!profile) {
    return (
      <div className="min-h-screen bg-[#070d19] flex items-center justify-center">
        <div className="animate-spin rounded-full h-8 w-8 border-t-2 border-[#e8002d]" />
      </div>
    )
  }

  const initials = (profile.full_name || profile.email || 'U')
    .split(' ')
    .map(s => s[0])
    .join('')
    .toUpperCase()
    .slice(0, 2)

  return (
    <div className="min-h-screen bg-[#070d19] p-6">
      <PageDataUnavailable />
      <PageSaveFailed className="mb-4" />
      <div className="max-w-4xl mx-auto space-y-6">

        {/* ── Header card ──────────────────────────────────── */}
        <Card className="flex flex-col sm:flex-row items-start sm:items-center gap-5">
          <div className="w-16 h-16 rounded-full bg-linear-to-br from-[#1a6bff] to-[#0044cc] flex items-center justify-center shrink-0 text-xl font-bold text-white">
            {initials}
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-3 flex-wrap">
              <h1 className="text-xl font-bold text-white">{profile.full_name || profile.email}</h1>
              <Badge role={profile.role} />
            </div>
            <p className="text-[#7d92b0] text-sm mt-0.5">{profile.email}</p>
            {profile.last_login && (
              <p className="text-[#7d92b0] text-xs mt-1 flex items-center gap-1">
                <Clock className="w-3 h-3" />
                最終ログイン: {new Date(profile.last_login).toLocaleString('ja-JP')}
              </p>
            )}
          </div>
        </Card>

        {/* ── Tabs ─────────────────────────────────────────── */}
        <div className="flex gap-1 overflow-x-auto pb-1 scrollbar-thin">
          {TABS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium whitespace-nowrap transition-all
                ${tab === id
                  ? 'bg-[#1d2f4a] text-white border border-[#2d4a6e]'
                  : 'text-[#7d92b0] hover:bg-[#0d1220] hover:text-[#e2e8f4]'
                }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              {label}
            </button>
          ))}
        </div>

        {/* ── Tab content ──────────────────────────────────── */}
        {tab === 'profile'       && <ProfileTab profile={profile} qc={qc} />}
        {tab === 'security'      && <SecurityTab profile={profile} />}
        {tab === 'mfa'           && <MFATab profile={profile} qc={qc} />}
        {tab === 'api-keys'      && <APIKeysTab />}
        {tab === 'activity'      && <ActivityTab />}
        {tab === 'notifications' && <NotificationsTab />}
      </div>
    </div>
  )
}

// ── Tab: Profile Info ──────────────────────────────────────────────────────

function ProfileTab({ profile, qc }: { profile: UserProfile; qc: ReturnType<typeof useQueryClient> }) {
  const [editingName, setEditingName] = useState(false)
  const [nameInput, setNameInput]   = useState('')
  const [nameSaved, setNameSaved]   = useState(false)
  const [timezone, setTimezone]     = useState(profile.timezone ?? 'Asia/Tokyo')
  const [language, setLanguage]     = useState(profile.language ?? 'ja')
  const [prefSaved, setPrefSaved]   = useState(false)

  const updateName = useMutation({
    mutationFn: (fullName: string) =>
      apiFetch('/api/v1/users/me', { method: 'PATCH', body: JSON.stringify({ full_name: fullName }) }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['me'] })
      setEditingName(false)
      setNameSaved(true)
      setTimeout(() => setNameSaved(false), 3000)
    },
  })

  const updatePrefs = useMutation({
    mutationFn: () =>
      apiFetch('/api/v1/users/me', { method: 'PATCH', body: JSON.stringify({ timezone, language }) }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['me'] })
      setPrefSaved(true)
      setTimeout(() => setPrefSaved(false), 3000)
    },
  })

  return (
    <Card>
      <div className="flex items-center gap-2 mb-5">
        <Settings className="w-4 h-4 text-[#7d92b0]" />
        <h2 className="text-white font-medium">プロフィール情報</h2>
      </div>

      <div className="space-y-4">
        {/* Name */}
        <div>
          <label className="text-[#7d92b0] text-sm block mb-1">表示名</label>
          {editingName ? (
            <div className="flex items-center gap-2">
              <input
                autoFocus
                value={nameInput}
                onChange={e => setNameInput(e.target.value)}
                onKeyDown={e => {
                  if (e.key === 'Enter' && nameInput.trim()) updateName.mutate(nameInput.trim())
                  if (e.key === 'Escape') setEditingName(false)
                }}
                placeholder="表示名"
                className="flex-1 bg-[#070d19] text-white px-3 py-2 rounded-lg border border-[#1e2d42] text-sm focus:outline-hidden focus:border-[#e8002d]"
              />
              <button
                onClick={() => nameInput.trim() && updateName.mutate(nameInput.trim())}
                disabled={!nameInput.trim() || updateName.isPending}
                className="p-1.5 text-green-400 hover:text-green-300 disabled:opacity-40"
              >
                <Check className="w-4 h-4" />
              </button>
              <button onClick={() => setEditingName(false)} className="p-1.5 text-[#7d92b0] hover:text-[#e2e8f4]">
                <X className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <div className="flex items-center gap-2 group">
              <p className="text-white text-sm bg-[#070d19] border border-[#1e2d42] rounded-lg px-3 py-2 flex-1">
                {profile.full_name || <span className="text-[#7d92b0]">未設定</span>}
                {nameSaved && <span className="ml-2 text-green-400 text-xs">✓ 保存しました</span>}
              </p>
              <button
                onClick={() => { setNameInput(profile.full_name || ''); setEditingName(true) }}
                className="p-1.5 text-[#7d92b0] hover:text-[#e2e8f4]"
              >
                <Pencil className="w-4 h-4" />
              </button>
            </div>
          )}
        </div>

        {/* Email (read-only) */}
        <div>
          <label className="text-[#7d92b0] text-sm block mb-1">メールアドレス</label>
          <p className="text-white text-sm bg-[#070d19] border border-[#1e2d42] rounded-lg px-3 py-2">
            {profile.email}
          </p>
        </div>

        {/* Timezone */}
        <div>
          <label className="text-[#7d92b0] text-sm block mb-1">タイムゾーン</label>
          <select
            value={timezone}
            onChange={e => setTimezone(e.target.value)}
            className="w-full bg-[#070d19] text-white text-sm border border-[#1e2d42] rounded-lg px-3 py-2 focus:outline-hidden focus:border-[#e8002d]"
          >
            <option value="Asia/Tokyo">Asia/Tokyo (JST)</option>
            <option value="UTC">UTC</option>
            <option value="America/New_York">America/New_York (EST)</option>
            <option value="America/Los_Angeles">America/Los_Angeles (PST)</option>
            <option value="Europe/London">Europe/London (GMT)</option>
            <option value="Europe/Paris">Europe/Paris (CET)</option>
          </select>
        </div>

        {/* Language */}
        <div>
          <label className="text-[#7d92b0] text-sm block mb-1">言語</label>
          <select
            value={language}
            onChange={e => setLanguage(e.target.value)}
            className="w-full bg-[#070d19] text-white text-sm border border-[#1e2d42] rounded-lg px-3 py-2 focus:outline-hidden focus:border-[#e8002d]"
          >
            <option value="ja">日本語</option>
            <option value="en">English</option>
          </select>
        </div>

        <div className="pt-2">
          <button
            onClick={() => updatePrefs.mutate()}
            disabled={updatePrefs.isPending}
            className="flex items-center gap-2 px-4 py-2 bg-[#e8002d] text-white rounded-lg hover:bg-[#c40026] transition-colors disabled:opacity-50 text-sm"
          >
            {updatePrefs.isPending
              ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
              : <Check className="w-4 h-4" />
            }
            設定を保存
          </button>
          {prefSaved && <span className="ml-3 text-green-400 text-sm">✓ 保存しました</span>}
        </div>
      </div>
    </Card>
  )
}

// ── Tab: Security ──────────────────────────────────────────────────────────

function SecurityTab({ profile }: { profile: UserProfile }) {
  const [form, setForm] = useState({ current: '', next: '', confirm: '' })
  const [show, setShow] = useState(false)
  const [success, setSuccess] = useState(false)

  const mutation = useMutation({
    mutationFn: () => {
      if (!form.current) throw new Error('現在のパスワードを入力してください')
      if (form.next !== form.confirm) throw new Error('新しいパスワードが一致しません')
      if (form.next.length < 8) throw new Error('パスワードは8文字以上にしてください')
      return apiFetch(`/api/v1/users/${profile.id}/password`, {
        method: 'PUT',
        body: JSON.stringify({ current_password: form.current, password: form.next }),
      })
    },
    onSuccess: (res) => {
      // 変える前のトークンはもう通らない。返ってきた新しいトークンに替える。
      if (!adoptReissuedToken(res)) {
        window.location.href = '/login'
        return
      }
      setSuccess(true)
      setForm({ current: '', next: '', confirm: '' })
      setTimeout(() => setSuccess(false), 4000)
    },
  })

  const errMsg = mutation.error instanceof Error ? mutation.error.message : null

  return (
    <Card>
      <div className="flex items-center gap-2 mb-5">
        <Lock className="w-4 h-4 text-[#7d92b0]" />
        <h2 className="text-white font-medium">パスワード変更</h2>
      </div>

      {success && (
        <div className="flex items-center gap-2 text-green-400 text-sm bg-green-900/20 border border-green-700/50 rounded-lg px-3 py-2 mb-4">
          <CheckCircle className="w-4 h-4 shrink-0" />
          パスワードを更新しました
        </div>
      )}
      {errMsg && (
        <div className="flex items-center gap-2 text-red-400 text-sm bg-red-900/20 border border-red-700/50 rounded-lg px-3 py-2 mb-4">
          <AlertCircle className="w-4 h-4 shrink-0" />
          {errMsg}
        </div>
      )}

      <div className="space-y-3">
        {(['current', 'next', 'confirm'] as const).map(field => (
          <div key={field}>
            <label className="text-[#7d92b0] text-sm block mb-1">
              {field === 'current' ? '現在のパスワード' : field === 'next' ? '新しいパスワード' : '新しいパスワード（確認）'}
            </label>
            <div className="relative">
              <input
                type={show ? 'text' : 'password'}
                value={form[field]}
                onChange={e => setForm(f => ({ ...f, [field]: e.target.value }))}
                placeholder={field === 'next' ? '8文字以上' : ''}
                className="w-full bg-[#070d19] text-white px-3 py-2 pr-9 rounded-lg border border-[#1e2d42] text-sm focus:outline-hidden focus:border-[#e8002d] placeholder-[#3d5068]"
              />
              {field === 'current' && (
                <button
                  type="button"
                  onClick={() => setShow(s => !s)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#7d92b0] hover:text-[#e2e8f4]"
                >
                  {show ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              )}
            </div>
          </div>
        ))}
        <div className="pt-1">
          <button
            onClick={() => mutation.mutate()}
            disabled={mutation.isPending || !form.current || !form.next || !form.confirm}
            className="flex items-center gap-2 px-4 py-2 bg-[#e8002d] text-white rounded-lg hover:bg-[#c40026] transition-colors disabled:opacity-50 text-sm"
          >
            {mutation.isPending
              ? <div className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin" />
              : <KeyRound className="w-4 h-4" />
            }
            パスワードを更新
          </button>
        </div>
      </div>
    </Card>
  )
}

// ── Tab: MFA ───────────────────────────────────────────────────────────────

function MFATab({ profile, qc }: { profile: UserProfile; qc: ReturnType<typeof useQueryClient> }) {
  const [emailMsg, setEmailMsg] = useState<string | null>(null)

  // TOTP の有効化は QR スキャン + コード確認、無効化はパスワード再確認が必要な
  // ため、専用フローのある /profile/security に誘導する（ここでの単純トグルは
  // バックエンドに存在しない /auth/mfa/totp を呼んでいて機能していなかった）。

  const toggleEmailMFA = useMutation({
    mutationFn: (enable: boolean) =>
      apiFetch(`/api/v1/auth/mfa/email/${enable ? 'enable' : 'disable'}`, { method: 'POST' }),
    onSuccess: (_, enable) => {
      qc.invalidateQueries({ queryKey: ['me'] })
      setEmailMsg(enable ? 'メール MFA を有効にしました' : 'メール MFA を無効にしました')
      setTimeout(() => setEmailMsg(null), 4000)
    },
    onError: () => {
      setEmailMsg('メール MFA の更新に失敗しました')
      setTimeout(() => setEmailMsg(null), 4000)
    },
  })

  const totpEnabled  = profile.totp_enabled  ?? profile.mfa_enabled
  const emailEnabled = profile.email_mfa_enabled ?? false

  return (
    <div className="space-y-4">
      <Card>
        <div className="flex items-center justify-between mb-1">
          <div className="flex items-center gap-3">
            <div className={`p-2 rounded-lg ${totpEnabled ? 'bg-green-900/30' : 'bg-[#1e2d42]/50'}`}>
              <Smartphone className={`w-5 h-5 ${totpEnabled ? 'text-green-400' : 'text-[#7d92b0]'}`} />
            </div>
            <div>
              <h3 className="text-white font-medium">TOTP 認証アプリ</h3>
              <p className="text-[#7d92b0] text-xs mt-0.5">Google Authenticator などのアプリを使用します</p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <span className={`text-xs px-2.5 py-1 rounded-full font-medium ${
              totpEnabled ? 'bg-green-900/40 text-green-300' : 'bg-[#1e2d42] text-[#7d92b0]'
            }`}>
              {totpEnabled ? '有効' : '無効'}
            </span>
            <a
              href="/profile/security"
              className="px-3 py-1.5 rounded-lg text-sm font-medium transition-colors bg-[#1e2d42] text-white hover:bg-[#2a3d58]"
            >
              {totpEnabled ? '設定を管理' : 'セットアップ'}
            </a>
          </div>
        </div>
      </Card>

      <Card>
        <div className="flex items-center justify-between mb-1">
          <div className="flex items-center gap-3">
            <div className={`p-2 rounded-lg ${emailEnabled ? 'bg-green-900/30' : 'bg-[#1e2d42]/50'}`}>
              <Mail className={`w-5 h-5 ${emailEnabled ? 'text-green-400' : 'text-[#7d92b0]'}`} />
            </div>
            <div>
              <h3 className="text-white font-medium">メール MFA</h3>
              <p className="text-[#7d92b0] text-xs mt-0.5">ログイン時にメールで確認コードを送信します</p>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <span className={`text-xs px-2.5 py-1 rounded-full font-medium ${
              emailEnabled ? 'bg-green-900/40 text-green-300' : 'bg-[#1e2d42] text-[#7d92b0]'
            }`}>
              {emailEnabled ? '有効' : '無効'}
            </span>
            <button
              onClick={() => toggleEmailMFA.mutate(!emailEnabled)}
              disabled={toggleEmailMFA.isPending}
              className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-50
                ${emailEnabled
                  ? 'bg-red-900/40 text-red-300 hover:bg-red-900/60'
                  : 'bg-[#e8002d] text-white hover:bg-[#c40026]'
                }`}
            >
              {emailEnabled ? '無効にする' : '有効にする'}
            </button>
          </div>
        </div>
        {emailMsg && <p className="text-green-400 text-sm mt-2">{emailMsg}</p>}
      </Card>
    </div>
  )
}

// ── Tab: API Keys ──────────────────────────────────────────────────────────

/** 使えない鍵の印。以前は失効しても一覧の見た目が変わらず、効いたか分からなかった。 */
function keyState(k: APIKey): string | null {
  if (k.revoked) return '失効済み'
  if (k.expires_at && new Date(k.expires_at).getTime() < Date.now()) return '期限切れ'
  return null
}

function APIKeysTab() {
  const qc = useQueryClient()
  const [showCreate, setShowCreate] = useState(false)
  const [newKeyName, setNewKeyName] = useState('')
  const [newKeyValue, setNewKeyValue] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const { data: keys = [], error: keysError, isSuccess, isRefetchError } = useQuery<APIKey[]>({
    queryKey: ['my-api-keys'],
    queryFn: () => apiFetchList<APIKey>('/api/v1/api-keys'),
  })

  const keysReady = isSuccess || isRefetchError
  // プラン対象外なら、作成もサーバが 402 で断る。
  const planBlocked = (keysError as { status?: number } | null)?.status === 402

  const createKey = useMutation({
    mutationFn: () =>
      apiFetch<{ key: string }>('/api/v1/api-keys', {
        method: 'POST',
        body: JSON.stringify({ name: newKeyName }),
      }),
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: ['my-api-keys'] })
      setNewKeyValue(data.key)
      setNewKeyName('')
    },
  })

  const revokeKey = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/v1/api-keys/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['my-api-keys'] }),
  })

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    })
  }

  return (
    <Card>
      <div className="flex items-center justify-between mb-5">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-[#7d92b0]" />
          <h2 className="text-white font-medium">API キー</h2>
        </div>
        <button
          onClick={() => { setShowCreate(true); setNewKeyValue(null) }}
          disabled={planBlocked}
          className="disabled:opacity-50 flex items-center gap-1.5 px-3 py-1.5 bg-[#e8002d] text-white text-sm rounded-lg hover:bg-[#c40026] transition-colors"
        >
          <Plus className="w-4 h-4" />
          新規作成
        </button>
      </div>

      {/* Create modal */}
      {showCreate && !newKeyValue && (
        <div className="mb-5 p-4 bg-[#070d19] rounded-lg border border-[#1e2d42]">
          <h3 className="text-white text-sm font-medium mb-3">新しい API キーを作成</h3>
          <input
            autoFocus
            value={newKeyName}
            onChange={e => setNewKeyName(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Enter' && newKeyName.trim()) createKey.mutate()
            }}
            placeholder="キー名 (例: CI/CD Pipeline)"
            className="w-full bg-[#0d1220] text-white px-3 py-2 rounded-lg border border-[#1e2d42] text-sm focus:outline-hidden focus:border-[#e8002d] mb-3 placeholder-[#3d5068]"
          />
          <div className="flex items-center gap-2">
            <button
              onClick={() => createKey.mutate()}
              disabled={!newKeyName.trim() || createKey.isPending}
              className="px-3 py-1.5 bg-[#e8002d] text-white text-sm rounded-lg hover:bg-[#c40026] disabled:opacity-50 transition-colors"
            >
              作成
            </button>
            <button
              onClick={() => setShowCreate(false)}
              className="px-3 py-1.5 text-[#7d92b0] text-sm hover:text-[#e2e8f4]"
            >
              キャンセル
            </button>
          </div>
        </div>
      )}

      {/* Show new key */}
      {newKeyValue && (
        <div className="mb-5 p-4 bg-green-900/20 border border-green-700/50 rounded-lg">
          <p className="text-green-400 text-sm font-medium mb-2">
            <CheckCircle className="w-4 h-4 inline mr-1" />
            API キーを作成しました。このキーは一度しか表示されません。
          </p>
          <div className="flex items-center gap-2">
            <code className="flex-1 bg-[#070d19] text-green-300 text-xs px-3 py-2 rounded-lg border border-green-700/30 font-mono break-all">
              {newKeyValue}
            </code>
            <button
              onClick={() => handleCopy(newKeyValue)}
              className="p-2 text-green-400 hover:text-green-300"
              title="コピー"
            >
              {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
            </button>
          </div>
          <button
            onClick={() => { setNewKeyValue(null); setShowCreate(false) }}
            className="mt-2 text-[#7d92b0] text-xs hover:text-[#e2e8f4]"
          >
            閉じる
          </button>
        </div>
      )}

      {isRefetchError && <FetchFailedNotice what="API キーの一覧" stale className="mb-4" />}
      {keys.length === 0 ? (
        <ListPlaceholder what="API キーの一覧" error={keysError} ready={keysReady}>API キーがありません</ListPlaceholder>
      ) : (
        <div className="space-y-3">
          {keys.map(k => (
            <div key={k.id}
              className="flex items-center justify-between p-3 bg-[#070d19] rounded-lg border border-[#1e2d42]"
            >
              <div>
                <p className="text-white text-sm font-medium">
                  {k.name}
                  {keyState(k) && (
                    <span className="ml-2 text-xs px-2 py-0.5 rounded-full bg-[#1e2d42] text-[#7d92b0]">{keyState(k)}</span>
                  )}
                </p>
                <p className="text-[#7d92b0] text-xs font-mono mt-0.5">
                  {k.key_prefix}••••••••••••
                </p>
                <p className="text-[#3d5068] text-xs mt-0.5">
                  作成: {new Date(k.created_at).toLocaleDateString('ja-JP')}
                  {k.last_used_at && (
                    <> &nbsp;·&nbsp; 最終使用: {new Date(k.last_used_at).toLocaleDateString('ja-JP')}</>
                  )}
                </p>
              </div>
              {!k.revoked && <button
                onClick={() => revokeKey.mutate(k.id)}
                disabled={revokeKey.isPending}
                className="p-1.5 text-red-400 hover:text-red-300 hover:bg-red-900/20 rounded-lg transition-colors disabled:opacity-50"
                title="失効"
              >
                <Trash2 className="w-4 h-4" />
              </button>}
            </div>
          ))}
        </div>
      )}
    </Card>
  )
}

// ── Tab: Activity ──────────────────────────────────────────────────────────

function ActivityTab() {
  const { data: loginHistory = [], error: loginError, isSuccess: loginLoaded, isRefetchError: loginStale } = useQuery<LoginEvent[]>({
    queryKey: ['login-history'],
    queryFn: () => apiFetchList<LoginEvent>('/api/v1/users/me/login-history?limit=20'),
  })

  const { data: apiCalls = [], error: apiError, isSuccess: apiLoaded, isRefetchError: apiStale } = useQuery<APICallEvent[]>({
    queryKey: ['api-activity'],
    queryFn: () => apiFetchList<APICallEvent>('/api/v1/users/me/api-activity?limit=20'),
  })

  return (
    <div className="space-y-4">
      <Card>
        <div className="flex items-center gap-2 mb-5">
          <Globe className="w-4 h-4 text-[#7d92b0]" />
          <h2 className="text-white font-medium">ログイン履歴</h2>
          <span className="text-[#7d92b0] text-xs ml-1">(直近 20 件)</span>
        </div>
        {loginStale && <FetchFailedNotice what="ログイン履歴" stale className="mb-4" />}
        {loginHistory.length === 0 ? (
          <ListPlaceholder what="ログイン履歴" error={loginError} ready={loginLoaded || loginStale}>
            <p>ログイン履歴の記録はありません</p>
            {/* 口は action = 'login' の行を探すが、成功したログインをその名前で書く処理が無い。 */}
            <p className="mt-1 text-xs">成功したログインをここに記録する処理は未実装です。ログインが無かったという意味ではありません</p>
          </ListPlaceholder>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-[#7d92b0] text-xs border-b border-[#1e2d42]">
                  <th className="pb-2 pr-4">日時</th>
                  <th className="pb-2 pr-4">IP アドレス</th>
                  <th className="pb-2 pr-4">ブラウザ / エージェント</th>
                  <th className="pb-2">結果</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2d42]">
                {loginHistory.map(ev => (
                  <tr key={ev.id} className="text-[#e2e8f4]">
                    <td className="py-2 pr-4 text-xs text-[#7d92b0] whitespace-nowrap">
                      {new Date(ev.created_at).toLocaleString('ja-JP')}
                    </td>
                    <td className="py-2 pr-4 font-mono text-xs">{ev.ip_address}</td>
                    <td className="py-2 pr-4 text-xs text-[#7d92b0] max-w-xs truncate">
                      {ev.user_agent}
                    </td>
                    <td className="py-2">
                      <span className={`text-xs px-2 py-0.5 rounded-full ${
                        ev.success ? 'bg-green-900/40 text-green-300' : 'bg-red-900/40 text-red-300'
                      }`}>
                        {ev.success ? '成功' : '失敗'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card>
        <div className="flex items-center gap-2 mb-5">
          <Activity className="w-4 h-4 text-[#7d92b0]" />
          <h2 className="text-white font-medium">最近の API 呼び出し</h2>
          <span className="text-[#7d92b0] text-xs ml-1">(直近 20 件。閲覧だけの操作は記録されません)</span>
        </div>
        {apiStale && <FetchFailedNotice what="API 呼び出しの履歴" stale className="mb-4" />}
        {apiCalls.length === 0 ? (
          <ListPlaceholder what="API 呼び出しの履歴" error={apiError} ready={apiLoaded || apiStale}>API 呼び出し履歴がありません</ListPlaceholder>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-[#7d92b0] text-xs border-b border-[#1e2d42]">
                  <th className="pb-2 pr-4">日時</th>
                  <th className="pb-2 pr-4">メソッド</th>
                  <th className="pb-2 pr-4">パス</th>
                  <th className="pb-2">ステータス</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e2d42]">
                {apiCalls.map(ev => (
                  <tr key={ev.id} className="text-[#e2e8f4]">
                    <td className="py-2 pr-4 text-xs text-[#7d92b0] whitespace-nowrap">
                      {new Date(ev.created_at).toLocaleString('ja-JP')}
                    </td>
                    <td className="py-2 pr-4">
                      <span className={`text-xs font-mono px-1.5 py-0.5 rounded-sm ${
                        ev.method === 'GET'    ? 'bg-blue-900/40 text-blue-300'   :
                        ev.method === 'POST'   ? 'bg-green-900/40 text-green-300' :
                        ev.method === 'DELETE' ? 'bg-red-900/40 text-red-300'     :
                                                 'bg-[#1e2d42] text-[#7d92b0]'
                      }`}>
                        {ev.method}
                      </span>
                    </td>
                    <td className="py-2 pr-4 font-mono text-xs text-[#7d92b0] max-w-xs truncate">
                      {ev.path}
                    </td>
                    <td className="py-2">
                      <span className={`text-xs font-mono ${
                        ev.status < 300 ? 'text-green-400' :
                        ev.status < 500 ? 'text-yellow-400' : 'text-red-400'
                      }`}>
                        {ev.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

// ── Tab: Notifications ─────────────────────────────────────────────────────

const DEFAULT_PREFS: NotificationPref[] = [
  { event_type: 'alert_critical',    label: 'クリティカルアラート',      email: true,  in_app: true  },
  { event_type: 'alert_high',        label: '高リスクアラート',          email: true,  in_app: true  },
  { event_type: 'alert_medium',      label: '中リスクアラート',          email: false, in_app: true  },
  { event_type: 'alert_low',         label: '低リスクアラート',          email: false, in_app: false },
  { event_type: 'incident_created',  label: 'インシデント作成',          email: true,  in_app: true  },
  { event_type: 'incident_updated',  label: 'インシデント更新',          email: false, in_app: true  },
  { event_type: 'agent_offline',     label: 'エージェントオフライン',    email: true,  in_app: true  },
  { event_type: 'agent_online',      label: 'エージェントオンライン',    email: false, in_app: false },
  { event_type: 'rule_triggered',    label: '検知ルールトリガー',        email: false, in_app: true  },
  { event_type: 'backup_failed',     label: 'バックアップ失敗',          email: true,  in_app: true  },
  { event_type: 'login_failed',      label: 'ログイン失敗',              email: true,  in_app: true  },
  { event_type: 'report_ready',      label: 'レポート生成完了',          email: true,  in_app: false },
]

function NotificationsTab() {
  const qc = useQueryClient()
  const [prefs, setPrefs] = useState<NotificationPref[]>(DEFAULT_PREFS)
  const [saved, setSaved] = useState(false)
  // 利用者が切り替えた後は、取り直した値で上書きしない。
  const [dirty, setDirty] = useState(false)

  // サーバは素の配列 [{ event_type, label, email, in_app }] を返す。
  const { data: serverPrefs, isPending: prefsLoading, isError: prefsError, isSuccess: prefsSuccess } = useQuery<NotificationPref[]>({
    queryKey: ['notif-prefs-me'],
    queryFn: () => apiFetchList<NotificationPref>('/api/v1/users/me/notification-prefs'),
  })
  // サーバの event_type（incidents / agent_offline / critical_alerts / reports）は
  // DEFAULT_PREFS と違う。サーバの一覧が届く前に保存すると既定値で上書きするので、
  // 中身のある一覧が届くまでは切り替えも保存もさせない。
  const prefsLoaded = prefsSuccess && !!serverPrefs && serverPrefs.length > 0

  // v5 の useQuery は onSuccess を呼ばないので、保存済みの設定が画面に入らず
  // DEFAULT_PREFS のまま保存され、本来の設定を上書きしていた。
  const [syncedPrefs, setSyncedPrefs] = useState<NotificationPref[]>()
  if (serverPrefs !== syncedPrefs) {
    setSyncedPrefs(serverPrefs)
    if (!dirty && serverPrefs && serverPrefs.length) setPrefs(serverPrefs)
  }

  const saveMutation = useMutation({
    mutationFn: () =>
      apiFetch('/api/v1/users/me/notification-prefs', {
        method: 'PUT',
        body: JSON.stringify({ prefs }),
      }),
    onSuccess: () => {
      setDirty(false)
      qc.invalidateQueries({ queryKey: ['notif-prefs-me'] })
      setSaved(true)
      setTimeout(() => setSaved(false), 3000)
    },
  })

  const toggle = (idx: number, field: 'email' | 'in_app') => {
    if (!prefsLoaded) return
    setDirty(true)
    setPrefs(p => p.map((item, i) => i === idx ? { ...item, [field]: !item[field] } : item))
  }

  return (
    <Card>
      <div className="flex items-center justify-between mb-5">
        <div className="flex items-center gap-2">
          <Bell className="w-4 h-4 text-[#7d92b0]" />
          <h2 className="text-white font-medium">通知設定</h2>
        </div>
        <button
          onClick={() => saveMutation.mutate()}
          // 読み込み前・読み込み失敗のまま保存すると既定値で上書きするので、届くまで押せなくする。
          disabled={saveMutation.isPending || !prefsLoaded}
          className="flex items-center gap-1.5 px-3 py-1.5 bg-[#e8002d] text-white text-sm rounded-lg hover:bg-[#c40026] transition-colors disabled:opacity-50"
        >
          {saveMutation.isPending
            ? <div className="w-3.5 h-3.5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
            : <Check className="w-3.5 h-3.5" />
          }
          保存
        </button>
      </div>

      {saved && (
        <div className="mb-4 flex items-center gap-2 text-green-400 text-sm bg-green-900/20 border border-green-700/50 rounded-lg px-3 py-2">
          <CheckCircle className="w-4 h-4" /> 設定を保存しました
        </div>
      )}

      {!prefsLoaded && !prefsLoading && (
        <div className="mb-4 flex items-center gap-2 text-red-400 text-sm bg-red-900/20 border border-red-700/50 rounded-lg px-3 py-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          {prefsError
            ? '通知設定を読み込めませんでした。保存すると既存の設定を上書きするため、保存できません。'
            : '通知設定が空で返りました。保存すると既存の設定を上書きするため、保存できません。'}
        </div>
      )}
      {prefsLoading && (
        <p className="mb-4 text-[#7d92b0] text-sm">通知設定を読み込んでいます…</p>
      )}

      {/* Table header */}
      <div className="grid grid-cols-[1fr_auto_auto] gap-4 text-xs text-[#7d92b0] pb-2 border-b border-[#1e2d42] mb-2">
        <span>イベント</span>
        <span className="text-center w-16">メール</span>
        <span className="text-center w-16">アプリ内</span>
      </div>

      {/* 読み込めていない間は既定値の一覧を出さない（サーバの項目と違うので、出すと誤解を招く）。 */}
      <div className="space-y-1">
        {prefsLoaded && prefs.map((pref, idx) => (
          <div
            key={pref.event_type}
            className="grid grid-cols-[1fr_auto_auto] gap-4 items-center py-2 px-1 hover:bg-[#070d19] rounded-lg transition-colors"
          >
            <span className="text-white text-sm">{pref.label}</span>
            <div className="flex justify-center w-16">
              <button
                onClick={() => toggle(idx, 'email')}
                disabled={!prefsLoaded}
                className={`w-8 h-5 rounded-full transition-colors relative ${
                  pref.email ? 'bg-[#e8002d]' : 'bg-[#1e2d42]'
                }`}
              >
                <span className={`absolute top-0.5 w-4 h-4 rounded-full bg-[#e2e8f4] shadow-sm transition-transform ${
                  pref.email ? 'left-3.5' : 'left-0.5'
                }`} />
              </button>
            </div>
            <div className="flex justify-center w-16">
              <button
                onClick={() => toggle(idx, 'in_app')}
                disabled={!prefsLoaded}
                className={`w-8 h-5 rounded-full transition-colors relative ${
                  pref.in_app ? 'bg-[#e8002d]' : 'bg-[#1e2d42]'
                }`}
              >
                <span className={`absolute top-0.5 w-4 h-4 rounded-full bg-[#e2e8f4] shadow-sm transition-transform ${
                  pref.in_app ? 'left-3.5' : 'left-0.5'
                }`} />
              </button>
            </div>
          </div>
        ))}
      </div>
    </Card>
  )
}
