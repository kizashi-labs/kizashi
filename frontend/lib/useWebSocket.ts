import { useEffect, useRef, useCallback, useState } from 'react'
import { fetchStreamTicket } from '@/lib/api'

// buildWSURL — WebSocket の接続先を組み立てます。**純関数にしてあるのは、
// このフックが画面から呼ばれていないからです**（`RealtimeAlertBanner` だけが
// 使い、そのコンポーネントはどこにもマウントされていません）。動かして
// 確かめる先が無い以上、**組み立ての正しさは検査でしか留められません。**
//
// 3 つのことをします:
//
//   1. **使い捨てのチケットをクエリに載せます。** 接続先はサーバ側で JWT
//      ミドルウェアの内側 (`protected.GET("/ws")`) にあります。ブラウザの
//      `WebSocket` はカスタムヘッダを付けられないので `Authorization` を
//      送れません。以前はログインのトークン（JWT）を `?token=` に載せていたが、
//      URL は逆プロキシのログに残るので、30 秒・1 回きりのチケット（`?ticket=`）に
//      替えた（台帳 P1-28。サーバはもう `?token=` を受けない）。
//
//   2. **`/api/v1` の二重を避けます。** base が相対 (`/api/v1`) のとき、
//      元の実装は `${base}/api/v1/ws` として `/api/v1/api/v1/ws` を作って
//      いました。`replace(/^http/, 'ws')` も相対文字列には効きません。
//
//   3. **base が無い/相対なら、いま開いているページのホストに寄せます。**
//      https のページから `ws://` を張ると、ブラウザが混在内容として塞ぎます。
export function buildWSURL(
  apiBase: string | undefined,
  loc: { protocol: string; host: string; hostname: string },
  ticket: string,
): string {
  const wsProto = loc.protocol === 'https:' ? 'wss:' : 'ws:'
  let origin: string

  if (apiBase && /^https?:\/\//.test(apiBase)) {
    // 絶対 URL。scheme だけ ws/wss に置き換えます（`https` を先に見ます ——
    // 先に `http` を消すと `wss` が `wsss` になります）。
    origin = apiBase.replace(/^https:\/\//, 'wss://').replace(/^http:\/\//, 'ws://')
  } else {
    // 相対 or 未設定。ページと同じホストへ。
    origin = `${wsProto}//${loc.host}`
  }
  origin = origin.replace(/\/+$/, '')

  // base に `/api/v1` が含まれていても、パスは 1 回だけ。
  const path = origin.endsWith('/api/v1') ? '/ws' : '/api/v1/ws'
  return `${origin}${path}?ticket=${encodeURIComponent(ticket)}`
}

export type WSMessage = {
  type: string
  timestamp: string
  data: unknown
}

type WSOptions = {
  onMessage?: (msg: WSMessage) => void
  onConnect?: () => void
  onDisconnect?: () => void
  reconnectInterval?: number
}

export function useWebSocket(options: WSOptions = {}) {
  const { onMessage, onConnect, onDisconnect, reconnectInterval = 3000 } = options
  const wsRef = useRef<WebSocket | null>(null)
  const reconnectRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const [connected, setConnected] = useState(false)
  const [lastMessage, setLastMessage] = useState<WSMessage | null>(null)

  const connect = useCallback(() => {
    // **キーは `edr_token` です。** ここは `token` を読んでいて、この鍵は
    // どの画面も書きません（`lib/api.ts` が置くのは `edr_token`）。**必ず
    // null になり、下の return でこのフックは一度も接続しませんでした。**
    const token = typeof window !== 'undefined' ? localStorage.getItem('edr_token') : null
    if (!token) return

    // 繋ぐたびにチケットを取り直す（使ったチケットは断られる）
    void fetchStreamTicket().then((ticket) => {
    if (!ticket) return
    const url = buildWSURL(process.env.NEXT_PUBLIC_API_URL, window.location, ticket)

    try {
      const ws = new WebSocket(url)
      wsRef.current = ws

      ws.onopen = () => {
        setConnected(true)
        onConnect?.()
      }

      ws.onmessage = (event) => {
        try {
          const msg: WSMessage = JSON.parse(event.data)
          setLastMessage(msg)
          onMessage?.(msg)
        } catch {
          // ignore parse errors
        }
      }

      ws.onclose = () => {
        setConnected(false)
        onDisconnect?.()
        wsRef.current = null
        // Reconnect after delay
        reconnectRef.current = setTimeout(connect, reconnectInterval)
      }

      ws.onerror = () => {
        ws.close()
      }
    } catch {
      reconnectRef.current = setTimeout(connect, reconnectInterval)
    }
    })
  }, [onMessage, onConnect, onDisconnect, reconnectInterval])

  useEffect(() => {
    connect()
    return () => {
      if (reconnectRef.current) clearTimeout(reconnectRef.current)
      wsRef.current?.close()
    }
  }, [connect])

  const send = useCallback((data: unknown) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(data))
    }
  }, [])

  return { connected, lastMessage, send }
}
