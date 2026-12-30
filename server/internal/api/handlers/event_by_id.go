package handlers

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgtype"
)

// events は time で区切った hypertable で、event_id に索引が無い。ID だけで
// 引くと保持期間の全区画を読む。
//
// 実測 (2026-12-24、検証 EC2、14 区画):
//
//	event_id だけ              79.8 秒
//	event_id と時刻の前後      0.007 秒
//
// 索引は足さない。圧縮済みの区画（79.8 秒のうち約 33 秒）には効かず、書き込みが
// 最も多い表の INSERT が重くなる。ID を渡した一覧は時刻も返しているので、それを
// 受け取って区画を絞る。

// eventByIDTimeout は ID で 1 件を引く問い合わせの上限。時刻があれば数ミリ秒で
// 返る。無いときに DB を長く占有させないための打ち切り。
const eventByIDTimeout = 10 * time.Second

// eventTimeSlack は受け取った時刻の前後に見る幅。DB はマイクロ秒、JSON を経由した
// 側はミリ秒や秒に丸めていることがある。
const eventTimeSlack = time.Minute

// eventTimeBounds は任意の `time`（RFC3339）から events.time の範囲を作る。
// 無ければ全期間（±infinity）。読めない値は 400 を書いて ok=false を返す ——
// 黙って捨てると、絞ったつもりの呼び出しが全期間を読む。
func eventTimeBounds(c *gin.Context) (from, to pgtype.Timestamptz, ok bool) {
	raw := c.Query("time")
	if raw == "" {
		return pgtype.Timestamptz{InfinityModifier: pgtype.NegativeInfinity, Valid: true},
			pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}, true
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "time は RFC3339 形式で指定してください（例: 2026-12-21T00:31:22Z）"})
		return from, to, false
	}
	return pgtype.Timestamptz{Time: at.Add(-eventTimeSlack), Valid: true},
		pgtype.Timestamptz{Time: at.Add(eventTimeSlack), Valid: true}, true
}

// eventByIDFailure は読み書きの失敗に答える。時間切れは 504 で、次に何をすれば
// よいかを添える。
func eventByIDFailure(c *gin.Context, ctx context.Context, err error) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		c.JSON(http.StatusGatewayTimeout, gin.H{
			"error": "時間内にイベントを探せませんでした。time にイベントの時刻を付けてください",
		})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": dbErrMsg(err)})
}
