package handlers

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/edr-platform/server/internal/metrics"
)

// 取り込み口（Wazuh / モバイル 3 経路）は端末や外部連携から直接来るので JWT を
// 持たない。守りは共有秘密 1 本だけである（`Authorization: Bearer` でだけ受ける。
// 旧い `?token=` は 2026-12-04 に畳んだ —— 下の ingestCredential、台帳 P1-31）。
//
// **その 1 本が「未設定なら検査しない」と書かれていた:**
//
//	if h.IngestToken != "" && c.Query("token") != h.IngestToken { 401 }
//
// 未設定だと左辺が false になり、**条件全体が成立しないので誰でも通る**。
// 2026-09-03、検証環境に対しインターネット経由で実測した:
//
//	POST /api/v1/ingest/mobile-verdict            → 200（トークン無し）
//	POST /api/v1/ingest/mobile-verdict?token=xxx  → 200（でたらめ）
//
// 根因は設定漏れではなく**配線漏れ**だった。`.env` に `WAZUH_INGEST_TOKEN=` の
// 枠はあったが、`docker-compose.yml` が api にその変数を渡していなかった。
// **値を入れても届かない。** つまり「設定すれば安全」は成立しておらず、
// 運用側からは正常に見えたまま無認証で開いていた。
//
// requireIngestToken は未設定を**拒否**として扱う。設定を忘れた配備が黙って
// 無認証になるより、取り込みが止まって気づく方がよい。401 ではなく 503 を返す
// のは、**送信側のトークンが違うのではなく、受け側が構成されていない**から
// である —— 401 を返すと、送信側は自分の設定を疑って延々と直そうとする。
func requireIngestToken(c *gin.Context, configured string) bool {
	if configured == "" {
		warnIngestTokenUnset()
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "取り込み口が構成されていません。サーバに WAZUH_INGEST_TOKEN を設定してください",
		})
		return false
	}
	tok, legacy := ingestCredential(c, "")
	if tok == "" && legacy != "" {
		refuseLegacyIngestToken(c, legacy)
		return false
	}
	if !tokenEqual(tok, configured) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
		return false
	}
	return true
}

// ingestCredential は取り込み口の送り手が名乗る共有秘密を取り出す（台帳 P1-31）。
//
// **`Authorization: Bearer` でだけ受ける。** 以前は Wazuh・モバイルの 4 口が
// `?token=`、汎用のログ取り込み口が独自ヘッダ `X-Ingest-Token` で受けていて、
// どちらも逆プロキシのアクセスログに残った（URL はクエリまで、Caddy が既定で
// 伏せるのは Authorization と Cookie だけ）。ライブレスポンスの P1-30 と同じ形。
//
// 2026-12-04 に旧い受け方を畳んだ。畳む前に検証 EC2 で測ったこと: 旧い場所で
// 受けた数は 30 日で 1 回（12-01 10:16Z、直したセッション自身の確認）で、その後 0。
// Wazuh・ログソース・モバイルの送り手は 1 つも無い。
//
// 2 つめの戻り値は、Bearer が無く旧い場所に値があったときの場所（`url` か
// 小文字のヘッダ名）。**受けはしない**が、送り手が古いままだと分かるように
// 呼び手が 401 で直し方を返し、edr_legacy_ingest_token_location_total{via} に
// 断った数として数える。legacyHeader は旧い受け方が独自ヘッダの口だけが渡す
// （空なら `?token=`）。
func ingestCredential(c *gin.Context, legacyHeader string) (token, legacyVia string) {
	if t, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer "); ok && t != "" {
		return t, ""
	}
	if legacyHeader != "" {
		if c.GetHeader(legacyHeader) != "" {
			return "", strings.ToLower(legacyHeader)
		}
		return "", ""
	}
	if c.Query("token") != "" {
		return "", "url"
	}
	return "", ""
}

// refuseLegacyIngestToken は、旧い場所で届いた共有秘密を断る。値は読まない
// （比べもしない —— 正しい値でも通さないので、比べると「正しいかどうか」だけを
// 外に漏らす）。直し方を返すのは、送り手の設定を替える人が 401 の理由を
// 読み違えないため。
func refuseLegacyIngestToken(c *gin.Context, via string) {
	metrics.LegacyIngestTokenLocation.WithLabelValues(via).Inc()
	slog.Warn("取り込み口: 共有秘密が旧い場所で届いたので断りました（Authorization: Bearer で送ってください）",
		"via", via, "path", c.FullPath(), "remote", c.ClientIP())
	c.JSON(http.StatusUnauthorized, gin.H{
		"error": "共有秘密は Authorization: Bearer <token> で送ってください。" +
			"?token= と X-Ingest-Token は 2026-12-04 に廃止しました（逆プロキシのログに残るため）",
	})
}

// tokenEqual は共有秘密を一定時間で比べる。`!=` は先頭から一致した長さで
// 返る時間が変わる。
func tokenEqual(got, want string) bool {
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

var ingestTokenWarnOnce sync.Once

// 受け側の構成漏れは運用の問題なので、要求ごとにログを出しても直らない。
// **1 回だけ、直し方が分かる形で**出す。
func warnIngestTokenUnset() {
	ingestTokenWarnOnce.Do(func() {
		slog.Error("取り込み口のトークンが未設定のため、取り込みを拒否しています。" +
			"WAZUH_INGEST_TOKEN を設定してください（docker-compose.yml が api に" +
			"渡しているかも確かめてください）")
	})
}
