package api

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/api/handlers"
	"github.com/gin-gonic/gin"
)

// GET /notifications/unread — ヘッダーの通知ベルとサイドバーのバッジが読む。
//
// ★**以前は件数だけ（`count` / `urgent_alerts` / `new_incidents`）を返していた。**
// ベル（`frontend/components/notifications/NotificationCenter.tsx`）はこれを
// `apiFetchList` で読んでおり、配列も包みも無い応答は黙って `[]` になるので、
// **重大な警報が出ていてもベルは常に「通知はありません」だった**（2026-12-14）。
// 件数の欄はサイドバーのバッジが使うので残し、数えたのと同じ条件の項目を
// `items` に足した。
//
// 「未読」は**サーバでは利用者ごとに覚えていない**（既読の表は無い）。ここが
// 返すのは「いま対応が要るもの」で、警報やインシデントを処理すれば消える。
// ベルの既読は画面がブラウザにだけ保存する（画面にもそう書いてある）。
//
// 返す項目は種類ごとに新しい順で最大 notificationItemsPerKind 件。件数の欄は
// 上限を掛けずに数えるので、`count` が `items` の長さより大きいことがある
// （画面はその差を「ほか N 件」と出す）。

const notificationItemsPerKind = 25

type notificationItem struct {
	// 警報とインシデントの id は別の名前空間なので、種類を前に付けて混ざらないようにする。
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // "alert" | "incident"
	Type      string    `json:"type"` // 画面のアイコン分け: "alert_critical" | "incident_created"
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Severity  int       `json:"severity"`
	CreatedAt time.Time `json:"created_at"`
	Link      string    `json:"link"`
}

// 新しい順に並べ、limit 件で切る。同時刻は id で決める（並びが揺れないように）。
func mergeNotificationItems(limit int, groups ...[]notificationItem) []notificationItem {
	out := []notificationItem{}
	for _, g := range groups {
		out = append(out, g...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if limit >= 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func alertNotificationItem(id, title, hostname string, severity int, createdAt time.Time) notificationItem {
	msg := fmt.Sprintf("重大度 %d の未対応の警報", severity)
	if hostname != "" {
		msg = hostname + " — " + msg
	}
	return notificationItem{
		ID: "alert:" + id, Kind: "alert", Type: "alert_critical",
		Title: title, Message: msg, Severity: severity, CreatedAt: createdAt,
		Link: "/alerts/" + id,
	}
}

func incidentNotificationItem(id, title, status string, severity int, createdAt time.Time) notificationItem {
	return notificationItem{
		ID: "incident:" + id, Kind: "incident", Type: "incident_created",
		Title: title, Message: fmt.Sprintf("新しいインシデント（状態: %s・重大度 %d）", status, severity),
		Severity: severity, CreatedAt: createdAt,
		Link: "/incidents/" + id,
	}
}

// 警報の条件（件数と項目で同じものを使う）。
const unreadAlertWhere = `WHERE ` + agentstatus.AlertNotOfGoneAgentSQL + `
	   AND al.severity >= 9 AND al.status = 'open'
	   AND al.created_at >= NOW() - INTERVAL '24 hours'`

// インシデントの条件（件数と項目で同じものを使う）。
const unreadIncidentWhere = `WHERE i.status NOT IN (` + alertstatus.IncidentClosedSQL + `)
	   AND i.created_at >= NOW() - INTERVAL '24 hours'`

func (s *Server) notificationsUnread(c *gin.Context) {
	if s.pool == nil {
		c.JSON(http.StatusOK, gin.H{"count": 0, "urgent_alerts": 0, "new_incidents": 0, "items": []notificationItem{}})
		return
	}
	ctx := c.Request.Context()
	var urgentAlerts, newIncidents int
	if !handlers.ReadOK(c, s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM alerts al `+unreadAlertWhere).Scan(&urgentAlerts)) {
		return
	}
	if !handlers.ReadOK(c, s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM incidents i `+unreadIncidentWhere).Scan(&newIncidents)) {
		return
	}

	alerts, ok := s.readNotificationItems(c, `
		SELECT al.id::text, COALESCE(al.title, ''), COALESCE(ag.hostname, ''),
		       al.severity, al.created_at
		  FROM alerts al
		  LEFT JOIN agents ag ON ag.id = al.agent_id
		`+unreadAlertWhere+`
		 ORDER BY al.created_at DESC
		 LIMIT $1`, alertNotificationItem)
	if !ok {
		return
	}
	incidents, ok := s.readNotificationItems(c, `
		SELECT i.id::text, COALESCE(i.title, ''), COALESCE(i.status, ''),
		       i.severity, i.created_at
		  FROM incidents i
		`+unreadIncidentWhere+`
		 ORDER BY i.created_at DESC
		 LIMIT $1`, incidentNotificationItem)
	if !ok {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"count":         urgentAlerts + newIncidents,
		"urgent_alerts": urgentAlerts,
		"new_incidents": newIncidents,
		"items":         mergeNotificationItems(-1, alerts, incidents),
	})
}

// readNotificationItems は 3 つの文字列・重大度・時刻を返すクエリを項目に変える。
// 読めなければ応答を書いて false を返す。表がまだ無い（ReadOK が通す）ときは空。
func (s *Server) readNotificationItems(c *gin.Context, query string,
	build func(id, title, extra string, severity int, at time.Time) notificationItem,
) ([]notificationItem, bool) {
	out := []notificationItem{}
	rows, err := s.pool.Query(c.Request.Context(), query, notificationItemsPerKind)
	if err != nil {
		return out, handlers.ReadOK(c, err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, title, extra string
		var sev int
		var at time.Time
		if err := rows.Scan(&id, &title, &extra, &sev, &at); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "通知を読み出せませんでした"})
			return nil, false
		}
		out = append(out, build(id, title, extra, sev, at))
	}
	if err := rows.Err(); err != nil {
		return out, handlers.ReadOK(c, err)
	}
	return out, true
}
