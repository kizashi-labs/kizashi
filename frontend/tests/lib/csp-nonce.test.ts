// @vitest-environment node
import { describe, it, expect } from 'vitest'
import { readFileSync } from 'fs'
import { join } from 'path'
import { NextRequest } from 'next/server'
import { buildCsp, newNonce, proxy, config } from '@/proxy'
import { blankNoise } from './blank-noise'

// CSP の script-src から 'unsafe-inline' を外した（proxy.ts が要求ごとの nonce を出す）。
// JWT は localStorage にあるので、'unsafe-inline' が残っていると XSS 1 つで
// 注入したスクリプトが走り、トークンを持ち出せる。

const FRONTEND = join(__dirname, '..', '..')

function directive(csp: string, name: string): string {
  return csp.split(';').map((d) => d.trim()).find((d) => d.startsWith(name + ' ')) ?? ''
}

describe('CSP の nonce', () => {
  it('本番の script-src は nonce だけを許し、unsafe-inline も unsafe-eval も無い', () => {
    const s = directive(buildCsp('abc123', false), 'script-src')
    expect(s).toContain("'nonce-abc123'")
    expect(s).not.toContain('unsafe-inline')
    expect(s).not.toContain('unsafe-eval')
  })

  it('開発時だけ unsafe-eval（HMR）を足し、unsafe-inline は足さない', () => {
    const s = directive(buildCsp('n', true), 'script-src')
    expect(s).toContain("'unsafe-eval'")
    expect(s).not.toContain('unsafe-inline')
  })

  it('style-src には nonce を入れない（入れると unsafe-inline が無視され style 属性が止まる）', () => {
    const s = directive(buildCsp('n', false), 'style-src')
    expect(s).toContain("'unsafe-inline'")
    expect(s).not.toContain('nonce-')
  })

  it('nonce は毎回違い、16 バイト分ある', () => {
    const seen = new Set(Array.from({ length: 50 }, () => newNonce()))
    expect(seen.size).toBe(50)
    for (const n of seen) expect(Buffer.from(n, 'base64')).toHaveLength(16)
  })

  it('proxy は応答と要求（Next.js が nonce を読む側）に同じ CSP を載せる', () => {
    const res = proxy(new NextRequest('http://localhost/dashboard'))
    const csp = res.headers.get('Content-Security-Policy') ?? ''
    const nonce = /'nonce-([^']+)'/.exec(csp)?.[1]
    expect(nonce).toBeTruthy()
    // NextResponse.next({ request: { headers } }) は上書きする要求ヘッダを x-middleware-request-* で運ぶ
    expect(res.headers.get('x-middleware-request-content-security-policy')).toBe(csp)
    expect(res.headers.get('x-middleware-request-x-nonce')).toBe(nonce)
  })

  it('2 回の要求で nonce が違う', () => {
    const a = proxy(new NextRequest('http://localhost/a')).headers.get('Content-Security-Policy')
    const b = proxy(new NextRequest('http://localhost/b')).headers.get('Content-Security-Policy')
    expect(a).not.toBe(b)
  })

  it('画面には掛かり、Go へ転送する口と静的ファイルには掛からない', () => {
    const source = (config.matcher[0] as { source: string }).source
    const re = new RegExp(`^${source}$`)
    for (const p of ['/', '/login', '/dashboard', '/alerts/123', '/settings/mfa/backup-codes']) {
      expect(re.test(p), p).toBe(true)
    }
    for (const p of ['/api/v1/alerts', '/ws/alerts', '/health', '/taxii2/', '/_next/static/chunks/a.js', '/sw.js', '/manifest.json', '/icons/icon.svg']) {
      expect(re.test(p), p).toBe(false)
    }
  })

  it('next.config.js は CSP を出さない（proxy の CSP と 2 本並ぶと、ブラウザは両方を満たすものしか通さない）', async () => {
    const nextConfig = require(join(FRONTEND, 'next.config.js'))
    const rules: Array<{ headers: Array<{ key: string }> }> = await nextConfig.headers()
    const keys = rules.flatMap((r) => r.headers.map((h) => h.key.toLowerCase()))
    expect(keys).not.toContain('content-security-policy')
  })

  it('root layout が connection() で全ページを動的描画にしている（静的なページには nonce が付かない）', () => {
    const src = blankNoise(readFileSync(join(FRONTEND, 'app', 'layout.tsx'), 'utf8'))
    expect(src).toMatch(/await\s+connection\s*\(\s*\)/)
  })
})
