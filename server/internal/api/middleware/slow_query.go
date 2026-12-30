package middleware

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// isWebSocketHandshake reports whether this request asks to upgrade to a
// WebSocket.
//
// ★**向きに注意。** 見るのは**要求のヘッダ**で、応答の状態ではない。gorilla が
// 接続を hijack したあとの `c.Writer.Status()` は 101 ではなく 200 を返す
// （実測の行がまさにそれ: `path=/ws/alerts duration=10m5.406931974s status=200`）。
// 握手のヘッダは上がる前にクライアントが付けるので、成否にかかわらず読める。
//
// RFC 6455 の `Connection: Upgrade` は**トークンの一覧**なので、
// `Connection: keep-alive, Upgrade` のような値でも拾う。
func isWebSocketHandshake(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, tok := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			return true
		}
	}
	return false
}

// isEventStream reports whether the response is a Server-Sent Events stream.
//
// ★**名前では分からない。** この配備で長生きしているのは `/ws/alerts` と
// `/ws/cloud` だが、**どちらも WebSocket ではなく SSE** である
// （`notification.WebSocketHub` が `text/event-stream` を返し、画面側は
// `EventSource` で読む。`router.go` の「WebSocket / SSE endpoints」の節）。
// 握手のヘッダは付かないので、`isWebSocketHandshake` だけでは
// **実測した 5 件に 1 件も効かない**（レビューで指摘された。
// [[feedback_my_own_gate_scanned_the_wrong_set]] と同じ形で、
// 最初の版は「WebSocket のヘッダを付けた非ストリームのハンドラ」を試験して
// 緑になっていた）。
//
// 応答の Content-Type は、SSE のハンドラが**流し始める前に**立てるので
// （`websocket.go` の `handleSSE` / `HandleCloudEvents`）、`c.Next()` から
// 戻った時点で読める。`charset` 付きの値も拾えるように前方一致で見る。
func isEventStream(h http.Header) bool {
	ct := h.Get("Content-Type")
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.EqualFold(strings.TrimSpace(ct), "text/event-stream")
}

// staysOpen は、開いたままの接続（WebSocket・SSE）だったかを返す。c.Next() の後に呼ぶ。
// 流し続ける応答では「かかった時間」が接続の寿命なので、遅さとして数えない。
func staysOpen(c *gin.Context) bool {
	return isWebSocketHandshake(c.Request) || isEventStream(c.Writer.Header())
}

// RequestStartKey は SlowQueryLogger が測り始めた時刻を置く鍵。
const RequestStartKey = "request_start"

// RequestStart は SlowQueryLogger が測り始めた時刻を返す。第 2 戻り値が
// false なら、その要求はこの見張りを通っていない（試験や、見張りの外側に
// 置かれた経路）。
//
// ★**ハンドラが自分で time.Now() を取ると、ミドルウェアの時間が落ちる。**
// 認証は要求ごとに DB を引くことがある（`userCache.IsActive` / `FindByKey`）
// ので、そこで 3 秒かかった要求はハンドラから見ると速い。見張りは「遅い」と
// 言い、ハンドラの内訳は「0.8 秒」と言う —— 両方正しいのに、読む人には
// 矛盾に見える。しかも内訳の「測っていない分」にもその 3 秒は入らないので、
// **内訳が説明しようとしている遅さを、内訳が構造的に見落とす**
// （#1972 のレビュー指摘）。だから起点を 1 つにする。

func RequestStart(c *gin.Context) (time.Time, bool) {
	v, ok := c.Get(RequestStartKey)
	if !ok {
		return time.Time{}, false
	}
	t, ok := v.(time.Time)
	return t, ok
}

// SlowQueryLogger logs requests that take longer than the given threshold.
//
// ★**開いたままの接続は数えない（WebSocket と SSE の両方）。** この見張りは
// `c.Next()` の前後を測るだけなので、流し続ける応答では**接続が生きていた
// 時間**がそのまま「遅いクエリ」になる。クエリの遅さではないし、どんな閾値を
// 置いても意味を持たない（速い握手と長い接続を区別できない）。
//
//	実測 (2026-11-17、検証 EC2、24 時間):
//	  スロークエリ検出 全 13 件のうち 5 件（38%）が /ws/
//	    path=/ws/alerts  4 件（最長 10分5秒、status=200）
//	    path=/ws/cloud   1 件
//
// 遅延を追うときに最初に grep する信号の 4 割が、接続が長生きしただけの偽物
// だった。接続の寿命を見たいときは WebSocket 側の指標を見ること —— ここで
// 混ぜると、どちらの用途にも使えない 1 本の列になる
// （[[feedback_quiet_window_gives_the_opposite_answer]] と同じ形で、
// 読む人が信号を捨てる）。
func SlowQueryLogger(threshold time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Set(RequestStartKey, start)
		c.Next()
		elapsed := time.Since(start)
		if elapsed > threshold && !staysOpen(c) {
			requestID, _ := c.Get(RequestIDKey)
			slog.Warn("スロークエリ検出",
				"path", c.Request.URL.Path,
				"method", c.Request.Method,
				"duration", elapsed,
				"status", c.Writer.Status(),
				"request_id", requestID,
				"threshold", threshold,
			)
		}
	}
}
