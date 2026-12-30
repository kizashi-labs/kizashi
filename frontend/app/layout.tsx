import React from 'react'
import type { Metadata, Viewport } from 'next'
import { connection } from 'next/server'
import './globals.css'
import { Providers } from './providers'
import { AppShell } from '@/components/layout/AppShell'
import { PWAInit } from '@/components/PWAInit'
import { APIErrorToast } from '@/components/notifications/APIErrorToast'
import { PWAInstallBanner } from '@/components/PWAInstallBanner'
import BackendPendingBanner from '@/components/layout/BackendPendingBanner'
import { UnavailableFeatureGate } from '@/components/layout/UnavailableFeatureGate'

export const metadata: Metadata = {
  title: 'Kizashi — エンドポイント保護プラットフォーム',
  description: 'エンドポイント検知・対応プラットフォーム',
  manifest: '/manifest.json',
  appleWebApp: {
    capable: true,
    statusBarStyle: 'black-translucent',
    title: 'Kizashi',
  },
}

export const viewport: Viewport = {
  themeColor: '#060d1a',
  width: 'device-width',
  initialScale: 1,
  viewportFit: 'cover',
}

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode
}) {
  // **全ページを動的描画にする。** proxy.ts が要求ごとに CSP の nonce を出し、
  // Next.js はそれを描画のときにスクリプトへ付ける。静的に焼いたページには
  // 要求が無いので nonce が付かず、script-src に 'unsafe-inline' が無い CSP では
  // App Router のインラインのスクリプト（self.__next_f.push）が止まって画面が
  // 動かなくなる。ページはほぼ全部 'use client' でサーバ側で読むデータは無く、
  // 要求ごとの描画は手元の実測で 1 画面 35〜150 ms（2026-12-15、standalone）。
  await connection()
  return (
    <html lang="ja">
      <head>
        <link rel="apple-touch-icon" href="/icons/icon.svg" />
        <link rel="icon" type="image/svg+xml" href="/icons/icon.svg" />
      </head>
      <body className="bg-[#080c14] text-[#e2e8f4] antialiased">
        <Providers>
          <AppShell>
            <BackendPendingBanner />
            <UnavailableFeatureGate>{children}</UnavailableFeatureGate>
          </AppShell>
        </Providers>
        <PWAInit />
        <APIErrorToast />
        <PWAInstallBanner />
      </body>
    </html>
  )
}
