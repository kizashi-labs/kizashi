'use client'

import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { USE_MOCK } from '@/lib/mock'

/**
 * プラットフォーム運用者か（運用者のテナントの管理者。サーバの
 * platformOperatorMiddleware と同じ判定で、`/users/me` の is_platform_operator が返す）。
 *
 * 全テナント共有の設定（検知ルール・IOC・STIX/TAXII の取り込み・脅威アクター）への
 * 書き込みは運用者だけ。テナントの管理者が書けると、ほかのテナントの検知が変わる。
 * 単一テナントの配備では、既定テナントの管理者がそのまま運用者になる。
 *
 * 読めるまでは false（書き込みの操作を出さない側に倒す）。モックでは常に false。
 */
export function usePlatformOperator(): boolean {
  const { data } = useQuery<{ is_platform_operator?: boolean }>({
    queryKey: ['me'],
    queryFn: () => apiFetch<{ is_platform_operator?: boolean }>('/api/v1/users/me'),
    enabled: !USE_MOCK,
  })
  return !USE_MOCK && data?.is_platform_operator === true
}
