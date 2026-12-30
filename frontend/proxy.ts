import { NextResponse, type NextRequest } from 'next/server'

/**
 * Content-Security-Policy を要求ごとの nonce つきで出す。
 *
 * 以前は next.config.js の headers() が固定の CSP を出しており、
 * `script-src 'self' 'unsafe-inline'` だった。App Router は各ページに
 * インラインの `<script>self.__next_f.push(…)</script>` を出すので、nonce が
 * 無ければ 'unsafe-inline' を外せない。しかし 'unsafe-inline' があると、
 * XSS が 1 つあれば注入したスクリプトがそのまま走り、localStorage の JWT
 * （edr_token）を持ち出せる。
 *
 * Next.js は要求ヘッダの CSP から `'nonce-…'` を読み、フレームワークの
 * スクリプト・インラインのスクリプトに自動で付ける。ただし**動的描画の
 * ページにしか付けられない**（静的に焼いたページには要求が無い）ので、
 * app/layout.tsx が connection() で全ページを動的描画にしている。
 *
 * style-src は 'unsafe-inline' のまま。React の style={…} は style 属性で、
 * nonce では許せない。style-src に nonce を入れると 'unsafe-inline' が
 * 無視されて画面の style 属性が全部止まる。
 */
export function buildCsp(nonce: string, isDev: boolean): string {
  return `
    default-src 'self';
    script-src 'self' 'nonce-${nonce}'${isDev ? " 'unsafe-eval'" : ''};
    style-src 'self' 'unsafe-inline';
    img-src 'self' data: blob:;
    font-src 'self';
    connect-src 'self'${isDev ? ' ws: wss:' : ''};
    object-src 'none';
    frame-ancestors 'none';
    base-uri 'self';
    form-action 'self';
  `.replace(/\s+/g, ' ').trim()
}

export function newNonce(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

export function proxy(request: NextRequest) {
  const nonce = newNonce()
  const csp = buildCsp(nonce, process.env.NODE_ENV === 'development')

  // Next.js は**要求ヘッダ**の CSP から nonce を読む
  const requestHeaders = new Headers(request.headers)
  requestHeaders.set('x-nonce', nonce)
  requestHeaders.set('Content-Security-Policy', csp)

  const response = NextResponse.next({ request: { headers: requestHeaders } })
  response.headers.set('Content-Security-Policy', csp)
  return response
}

export const config = {
  matcher: [
    /*
     * 画面（HTML）にだけ掛ける。外すもの:
     * - api / ws / health / taxii2   Go のサーバへ転送する口（next.config.js の rewrites）
     * - _next/static, _next/image    ハッシュ名の静的ファイル
     * - favicon.ico, icons, sw.js, manifest.json, countries-110m.json   public/ の静的ファイル
     * prefetch（next/link の先読み）は HTML ではないので外す。
     */
    {
      source:
        '/((?!api/|ws/|health$|taxii2|_next/static|_next/image|favicon.ico|icons/|sw.js|manifest.json|countries-110m.json).*)',
      missing: [
        { type: 'header', key: 'next-router-prefetch' },
        { type: 'header', key: 'purpose', value: 'prefetch' },
      ],
    },
  ],
}
