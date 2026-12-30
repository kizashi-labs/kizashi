import { describe, it, expect } from 'vitest'
import { buildWSURL } from '@/lib/useWebSocket'

// **このフックは画面から呼ばれていません。** `RealtimeAlertBanner` だけが
// 使い、そのコンポーネントはどこにもマウントされていません。動かして
// 確かめる先が無いので、**組み立ての正しさはここでしか留められません。**
//
// 直す前は 3 つ壊れていました:
//
//   1. `localStorage.getItem('token')` —— 実際のキーは `edr_token`。必ず
//      null になり、接続処理に一度も入りませんでした
//   2. トークンをクエリに載せていない。接続先は JWT ミドルウェアの内側で、
//      ブラウザの WebSocket はヘッダを付けられないので 401 で落ちます
//      （2026-11-30 からはログインのトークンではなく、使い捨てのチケット
//      `?ticket=` を載せる。台帳 P1-28）
//   3. base が相対 (`/api/v1`) だと `/api/v1/api/v1/ws` になっていました
//
// 1 は下の別ファイル（フック本体）で直しました。2 と 3 はここで留めます。

const https = { protocol: 'https:', host: 'edr.example.com', hostname: 'edr.example.com' }
const http = { protocol: 'http:', host: 'localhost:3000', hostname: 'localhost' }

describe('buildWSURL', () => {
  it('絶対 base の http は ws に、https は wss になる', () => {
    expect(buildWSURL('http://10.0.0.1:8080', http, 't')).toBe(
      'ws://10.0.0.1:8080/api/v1/ws?ticket=t',
    )
    expect(buildWSURL('https://edr.example.com', https, 't')).toBe(
      'wss://edr.example.com/api/v1/ws?ticket=t',
    )
  })

  it('**https を先に置換する** —— 逆だと wss が wsss になる', () => {
    const url = buildWSURL('https://edr.example.com', https, 't')
    expect(url.startsWith('wss://')).toBe(true)
    expect(url).not.toContain('wsss')
  })

  it('相対 base のときはページのホストに寄せ、/api/v1 を二重にしない', () => {
    // 直す前はここが 'ws://.../api/v1/api/v1/ws' になっていた
    expect(buildWSURL('/api/v1', https, 't')).toBe('wss://edr.example.com/api/v1/ws?ticket=t')
  })

  it('base が絶対 URL で /api/v1 を含むときも二重にしない', () => {
    expect(buildWSURL('https://edr.example.com/api/v1', https, 't')).toBe(
      'wss://edr.example.com/api/v1/ws?ticket=t',
    )
  })

  it('base が未設定ならページのホストに寄せる', () => {
    expect(buildWSURL(undefined, http, 't')).toBe('ws://localhost:3000/api/v1/ws?ticket=t')
    expect(buildWSURL('', https, 't')).toBe('wss://edr.example.com/api/v1/ws?ticket=t')
  })

  it('**https のページから ws:// を張らない** —— 混在内容で塞がれる', () => {
    // 絶対 base が http でも、それはサーバがそう名乗っているということなので
    // 尊重する。塞ぐべきなのは「base が無いのに ws を選ぶ」場合。
    expect(buildWSURL(undefined, https, 't').startsWith('wss://')).toBe(true)
    expect(buildWSURL('/api/v1', https, 't').startsWith('wss://')).toBe(true)
  })

  it('使い捨てのチケットをクエリに載せる。**載せないとハンドシェイクが 401 になる**', () => {
    expect(buildWSURL('/api/v1', https, 'abc.def/ghi+jkl')).toContain(
      `?ticket=${encodeURIComponent('abc.def/ghi+jkl')}`,
    )
  })

  it('ログインのトークンは載せない（URL は逆プロキシのログに残る。台帳 P1-28）', () => {
    // サーバはもう ?token= を受けない。載せる形に戻ると、繋がらないうえに JWT がログに残る
    expect(buildWSURL('/api/v1', https, 't')).not.toContain('token=')
  })

  it('末尾のスラッシュを畳む', () => {
    expect(buildWSURL('https://edr.example.com/', https, 't')).toBe(
      'wss://edr.example.com/api/v1/ws?ticket=t',
    )
  })
})
