'use client'

import { createContext, useContext, useEffect, useState, ReactNode } from 'react'
import { useRouter } from 'next/navigation'
import { TOKEN_REISSUED_EVENT } from '@/lib/api'

interface AuthUser {
  id: string
  email: string
  full_name: string
  role: string
}

interface AuthContextType {
  user: AuthUser | null
  token: string | null
  login: (username: string, password: string) => Promise<{ mfaRequired: boolean; preAuthToken?: string }>
  verifyMFA: (preAuthToken: string, code: string) => Promise<void>
  logout: () => Promise<void>
  isLoading: boolean
}

const AuthContext = createContext<AuthContextType | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [token, setToken] = useState<string | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const router = useRouter()

  useEffect(() => {
    const storedToken = localStorage.getItem('edr_token')
    const storedUser = localStorage.getItem('edr_user')
    if (storedToken && storedUser) {
      try {
        const parsedUser = JSON.parse(storedUser)
        setToken(storedToken)
        setUser(parsedUser)
      } catch {
        localStorage.removeItem('edr_token')
        localStorage.removeItem('edr_user')
      }
    }
    setIsLoading(false)
  }, [])

  // パスワードを変えた後に差し替えたトークンを、この文脈にも反映する
  // （adoptReissuedToken。リアルタイム通知の接続はこの token を使う）。
  useEffect(() => {
    const onReissued = (e: Event) => {
      const t = (e as CustomEvent<string>).detail
      if (typeof t === 'string' && t !== '') setToken(t)
    }
    window.addEventListener(TOKEN_REISSUED_EVENT, onReissued)
    return () => window.removeEventListener(TOKEN_REISSUED_EVENT, onReissued)
  }, [])

  const login = async (username: string, password: string): Promise<{ mfaRequired: boolean; preAuthToken?: string }> => {
    const res = await fetch('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password }),
    })
    if (!res.ok) {
      const err = await res.json().catch(() => ({}))
      throw new Error(err.error || 'ログインに失敗しました')
    }
    const data = await res.json()
    if (data.mfa_required) {
      return { mfaRequired: true, preAuthToken: data.pre_auth_token }
    }
    localStorage.setItem('edr_token', data.token)
    localStorage.setItem('edr_user', JSON.stringify(data.user))
    setToken(data.token)
    setUser(data.user)
    if (data.must_change_password) {
      router.push('/change-password')
    } else {
      router.push('/dashboard')
    }
    return { mfaRequired: false }
  }

  const verifyMFA = async (preAuthToken: string, code: string) => {
    const res = await fetch('/api/v1/auth/mfa/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pre_auth_token: preAuthToken, code }),
    })
    if (!res.ok) {
      const err = await res.json().catch(() => ({}))
      throw new Error(err.error || 'MFA認証に失敗しました')
    }
    const data = await res.json()
    localStorage.setItem('edr_token', data.token)
    if (data.user) {
      localStorage.setItem('edr_user', JSON.stringify(data.user))
      setUser(data.user)
    }
    setToken(data.token)
    // パスワードの段と同じく、変更を求められていればそちらへ（期限切れ・管理者の要求）。
    if (data.must_change_password || data.user?.must_change_password) {
      router.push('/change-password')
    } else {
      router.push('/dashboard')
    }
  }

  const logout = async () => {
    const t = localStorage.getItem('edr_token')
    if (t) {
      try {
        await fetch('/api/v1/auth/logout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${t}` },
        })
      } catch {
        // ネットワークエラーでもローカルの状態はクリアする
      }
    }
    localStorage.removeItem('edr_token')
    localStorage.removeItem('edr_user')
    setToken(null)
    setUser(null)
    router.push('/login')
  }

  return (
    <AuthContext.Provider value={{ user, token, login, verifyMFA, logout, isLoading }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within AuthProvider')
  return ctx
}

/**
 * 管理者か（サーバの adminMiddleware と同じ判定）。IOC の書き込みは管理者に開いていて、
 * 書き先はサーバが決める —— 運用者なら全テナント共有、テナントの管理者なら自テナント
 * （段階 1、migration 564）。共有の検知ルールなど運用者だけの書き込みには
 * usePlatformOperator を使う。
 */
export function useIsAdmin(): boolean {
  const { user } = useAuth()
  return user?.role === 'admin'
}

/** Returns true when the current user may perform write operations (non-viewer). */
export function useCanWrite(): boolean {
  const { user } = useAuth()
  return !!user && user.role !== 'viewer'
}
