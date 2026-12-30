'use client'

import type { ReactNode } from 'react'
import { Ban } from 'lucide-react'

import { unavailableFeature } from '@/lib/unavailable-features'

// **未実装の操作を、押せるボタンとして出さないための部品です。**
//
// 一覧（`lib/unavailable-features.ts`）に載っている間は、子を描かずに
// 「未提供」と書いた札を出します。**子は描かないので、子の中の問い合わせも
// 走りません** —— 501 を「0 件」「0%」に読み替える場所が残りません。
//
// 実装が入って一覧から項目を消すと、何も書き換えずに子（元の操作）が出ます。

export interface UnofferedProps {
  /** `lib/unavailable-features.ts` の項目名。 */
  feature: string
  /** 札に出す操作名。省くと一覧の機能名。 */
  label?: string
  /** `action` はボタンの代わりの小さな札、`section` は区画の代わりの帯。 */
  variant?: 'action' | 'section'
  /** 提供されていれば描く、元の操作。 */
  children?: ReactNode
  className?: string
}

export function Unoffered({ feature, label, variant = 'action', children, className = '' }: UnofferedProps) {
  const f = unavailableFeature(feature)
  if (!f) return <>{children}</>

  const name = label ?? f.label
  if (variant === 'section') {
    return (
      <div
        role="status"
        data-unoffered={feature}
        className={`flex items-start gap-3 rounded-lg border border-[#2a3f5a] bg-[#0d1220] p-4 ${className}`}
      >
        <Ban className="mt-0.5 h-4 w-4 shrink-0 text-[#7d92b0]" />
        <div>
          <p className="text-sm font-medium text-[#e2e8f4]">{name}は未提供です</p>
          <p className="mt-1 text-xs text-[#7d92b0]">{f.missing}</p>
        </div>
      </div>
    )
  }
  return (
    <span
      role="note"
      data-unoffered={feature}
      title={`${name}は未提供です。${f.missing}`}
      className={`inline-flex cursor-not-allowed items-center gap-1.5 rounded-sm border border-[#2a3f5a] bg-[#0d1220] px-3 py-1.5 text-xs text-[#7d92b0] ${className}`}
    >
      <Ban className="h-3.5 w-3.5" />
      {name}
      <span className="rounded-sm bg-[#1e2d42] px-1.5 py-0.5 text-[10px] text-[#a8b8d0]">未提供</span>
    </span>
  )
}

/** 一覧に載っている間 true。問い合わせの `enabled` や数字の出し分けに使います。 */
export function isUnoffered(feature: string): boolean {
  return unavailableFeature(feature) !== undefined
}
