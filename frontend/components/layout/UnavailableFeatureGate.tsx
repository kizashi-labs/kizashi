'use client'

import type { ReactNode } from 'react'
import { usePathname } from 'next/navigation'
import NextLink from 'next/link'
import { Ban } from 'lucide-react'

import { hiddenFeatureFor } from '@/lib/unavailable-features'

// **入口から外した画面へ、URL で直接来たときの扱いです。**
//
// 画面そのものは描きません。描くと、問い合わせが 501 を受け、統計の
// カードは「0 件」、一覧は「該当なし」を出します —— **「まだ何も起きて
// いない」と「作る仕組みが無い」が同じ顔になります。** ブックマークや
// 古いリンクから来た人に、その 0 を読ませないための門です。
//
// 一覧（`lib/unavailable-features.ts`）から項目を消せば、門は開きます。
export function UnavailableFeatureGate({ children }: { children: ReactNode }) {
  const pathname = usePathname()
  const feature = pathname ? hiddenFeatureFor(pathname) : undefined
  if (!feature) return <>{children}</>

  return (
    <div className="flex min-h-[60vh] items-center justify-center p-6" data-unoffered-page>
      <div className="max-w-lg rounded-xl border border-[#2a3f5a] bg-[#0d1220] p-8 text-center">
        <Ban className="mx-auto mb-4 h-10 w-10 text-[#7d92b0]" />
        <h1 className="text-lg font-semibold text-white">{feature.label}は未提供です</h1>
        <p className="mt-3 text-sm text-[#7d92b0]">{feature.missing}</p>
        <p className="mt-2 text-xs text-[#3d5068]">
          この画面に表示できる実データはありません。提供を始めたら、メニューに戻ります。
        </p>
        <NextLink
          href="/dashboard"
          className="mt-6 inline-block rounded-sm bg-[#1e2d42] px-4 py-2 text-sm text-[#e2e8f4] hover:bg-[#243448]"
        >
          ダッシュボードへ戻る
        </NextLink>
      </div>
    </div>
  )
}
