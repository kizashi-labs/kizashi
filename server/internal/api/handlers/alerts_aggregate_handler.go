package handlers

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/gin-gonic/gin"
)

// alertAggregateMaxTopAgents は by_agent に返す端末の上限。
const alertAggregateMaxTopAgents = 1000

// parseAlertAggregateQuery は /alerts/aggregate のクエリを読む。
//
//	status        一覧と同じ（完全一致）。省略で全状態
//	agent_id      一覧と同じ
//	severity      一覧と同じ（下限、1〜10）
//	from, to      RFC3339。to を省くと「いま」。期間は 366 日まで
//	interval=day  日別（UTC）の内訳を返す。from が要る
//	top_agents    件数の多い端末を何台返すか（0〜1000、既定 0）
//
// **知らない値は 400 にする。** 黙って既定へ倒すと、一覧の `limit=` と同じく
// 「絞ったつもりの数字」が出る（見直し B2）。
func parseAlertAggregateQuery(c *gin.Context, now time.Time) (store.AlertFilter, store.AlertAggregateOptions, error) {
	var f store.AlertFilter
	var o store.AlertAggregateOptions

	from, err := parseTimeParam(c.Query("from"))
	if err != nil {
		return f, o, err
	}
	to, err := parseTimeParam(c.Query("to"))
	if err != nil {
		return f, o, err
	}
	if from != nil {
		end := now
		if to != nil {
			end = *to
		}
		if end.Before(*from) {
			return f, o, errors.New("from は to より前にしてください")
		}
		if end.Sub(*from) > store.AlertAggregateMaxWindow {
			return f, o, errors.New("期間は 366 日以内にしてください")
		}
	}
	f.FromTime, f.ToTime = from, to

	switch iv := c.Query("interval"); iv {
	case "":
	case "day":
		if from == nil {
			return f, o, errors.New("interval=day には from が要ります（期間の無い日別集計は返しません）")
		}
		o.ByDay = true
	default:
		return f, o, errors.New("interval は day だけを受けます")
	}

	if s := c.Query("top_agents"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > alertAggregateMaxTopAgents {
			return f, o, errors.New("top_agents は 0〜1000 の整数で指定してください")
		}
		o.TopAgents = n
	}
	if s := c.Query("severity"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 10 {
			return f, o, errors.New("severityは1〜10の整数で指定してください")
		}
		f.Severity = n
	}
	f.Status = c.Query("status")
	f.AgentID = c.Query("agent_id")
	return f, o, nil
}

// Aggregate は一覧と同じ条件で絞ったアラートを、**ページで切らずに**数える。
// GET /api/v1/alerts/aggregate?status=open&from=…&to=…&interval=day&top_agents=10
//
// 画面が一覧の 1 ページを手で数えると、母集団は per_page（既定 20）で切れる。
// 件数・割合・グラフはここで取ること（見直し B2）。
func (h *AlertHandler) Aggregate(c *gin.Context) {
	filter, opts, err := parseAlertAggregateQuery(c, time.Now())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	agg, err := h.Store.AggregateAlerts(c.Request.Context(), filter, opts)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "アラートの集計に失敗しました"})
		return
	}
	c.JSON(http.StatusOK, agg)
}
