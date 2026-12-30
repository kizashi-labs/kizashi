package store

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// NotificationHistoryEntry records a sent notification.
type NotificationHistoryEntry struct {
	ID string `json:"id"`
	// AlertID は元になったアラート。アラート起因でない通知（テスト送信など）
	// では空です。**外部キーは張っていません** —— alerts は保持期間で消えるので、
	// 参照にすると履歴が道連れになるか、アラートの削除が止まります。
	AlertID     string    `json:"alert_id,omitempty"`
	ChannelID   string    `json:"channel_id"`
	ChannelName string    `json:"channel_name"`
	ChannelType string    `json:"channel_type"`
	Subject     string    `json:"subject"`
	Body        string    `json:"body"`
	Status      string    `json:"status"` // sent / failed
	ErrorMsg    string    `json:"error,omitempty"`
	SentAt      time.Time `json:"sent_at"`
	// TenantID は送り先チャンネルの持ち主（= 元のアラートのテナント）。
	// **空では書けません**（migration 530 で NOT NULL）。入れ忘れを既定
	// テナントの履歴として黙って混ぜないためです。
	TenantID string `json:"-"`
}

// NotificationHistoryStore persists notification send history.
type NotificationHistoryStore struct {
	db *DB
}

func NewNotificationHistoryStore(db *DB) *NotificationHistoryStore {
	return &NotificationHistoryStore{db: db}
}

// Insert records a notification attempt.
//
// **channel_id が空のときは NULL を入れます。** 列は uuid で NULL を許し
// ますが、Go の空文字列をそのまま渡すと pgx が uuid として符号化できず
// `invalid input syntax for type uuid: ""` で必ず失敗します —— つまり
// **チャンネルIDを持たない通知は、1件も記録できませんでした。**
// （検査を書こうとして、この経路が一度も通らないことに気づきました。）
func (s *NotificationHistoryStore) Insert(ctx context.Context, e *NotificationHistoryEntry) error {
	_, err := s.db.Pool().Exec(ctx, `
		INSERT INTO notification_history
			(channel_id, channel_name, channel_type, subject, body, status, error_msg, alert_id, tenant_id, sent_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW())`,
		nilIfBlank(e.ChannelID), e.ChannelName, e.ChannelType, e.Subject, e.Body, e.Status, e.ErrorMsg,
		nilIfBlank(e.AlertID), nilIfBlank(e.TenantID))
	return err
}

// nilIfBlank returns nil for an empty string so a nullable uuid column
// receives NULL rather than "".
func nilIfBlank(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// List returns recent notification history of one tenant, newest first.
//
// **tenantID で必ず絞ります。** 以前は表全体を読んでおり、viewer でも他テナントの
// 通知の件名・本文（アラートのタイトルと AI 要約）・失敗理由が読めました。
func (s *NotificationHistoryStore) List(ctx context.Context, tenantID string, limit, offset int) ([]*NotificationHistoryEntry, int, error) {
	var total int
	if err := s.db.Pool().QueryRow(ctx,
		`SELECT COUNT(*) FROM notification_history WHERE tenant_id = $1::uuid`, tenantID).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Pool().Query(ctx, `
		SELECT id::text, COALESCE(alert_id::text,''), COALESCE(channel_id::text,''),
		       COALESCE(channel_name,''),
		       COALESCE(channel_type,''), COALESCE(subject,''), COALESCE(body,''),
		       status, COALESCE(error_msg,''), sent_at
		FROM notification_history
		WHERE tenant_id = $1::uuid
		ORDER BY sent_at DESC
		LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var entries []*NotificationHistoryEntry
	for rows.Next() {
		e := &NotificationHistoryEntry{}
		// **`err == nil` のときだけ append する形をやめます。** 列を 1 本
		// 足して順番がずれると、`Scan` は全行で失敗し、**この関数は
		// 「履歴 0 件」を返して成功します。** 書けているのに画面が空、と
		// いう形になり、原因が読み出し側にあることが分かりません
		// （この repo で繰り返している「読めないのに 0 件」です）。
		if err := rows.Scan(&e.ID, &e.AlertID, &e.ChannelID, &e.ChannelName, &e.ChannelType,
			&e.Subject, &e.Body, &e.Status, &e.ErrorMsg, &e.SentAt); err != nil {
			return nil, 0, fmt.Errorf("notification_history の行を読めません: %w", err)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if entries == nil {
		entries = []*NotificationHistoryEntry{}
	}
	return entries, total, nil
}

// Stats returns aggregated send statistics of one tenant for the last N days.
func (s *NotificationHistoryStore) Stats(ctx context.Context, tenantID string, days int) (map[string]interface{}, error) {
	// 間隔は make_interval(days => $1) で組む。`($1 || ' days')::INTERVAL` は
	// $1 を text 推論させるため、pgx が int の days を text OID へエンコードできず
	// ("unable to encode N into text format")、この 2 つのクエリは常に失敗して
	// 送信統計が 0 件固定になっていた。
	var sent, failed int
	if err := s.db.Pool().QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE status='sent'),
			COUNT(*) FILTER (WHERE status='failed')
		FROM notification_history
		WHERE tenant_id = $2::uuid
		  AND sent_at >= NOW() - make_interval(days => $1)`, days, tenantID).Scan(&sent, &failed); err != nil {
		slog.Warn("notification stats: 送信件数の集計に失敗", "error", err)
	}

	type channelRow struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	rows, err := s.db.Pool().Query(ctx, `
		SELECT COALESCE(channel_name,'unknown'), COUNT(*)
		FROM notification_history
		WHERE tenant_id = $2::uuid
		  AND sent_at >= NOW() - make_interval(days => $1)
		GROUP BY 1 ORDER BY 2 DESC LIMIT 10`, days, tenantID)
	if err != nil {
		slog.Warn("notification stats: チャネル別集計に失敗", "error", err)
	}
	var byChannel []channelRow
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var r channelRow
			if err := rows.Scan(&r.Name, &r.Count); err == nil {
				byChannel = append(byChannel, r)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if byChannel == nil {
		byChannel = []channelRow{}
	}

	daily, err := s.dailyByChannel(ctx, tenantID, days)
	if err != nil {
		return nil, err
	}
	var dups, summaries, alertSends int
	for _, d := range daily {
		dups += d.Duplicates
		summaries += d.Summaries
		alertSends += d.AlertSends
	}
	ratio := 0.0
	if alertSends > 0 {
		ratio = float64(dups) / float64(alertSends)
	}

	return map[string]interface{}{
		"sent":       sent,
		"failed":     failed,
		"by_channel": byChannel,
		// 日×チャンネルの送信数と、そのうちの重複。
		"daily_by_channel": daily,
		"duplicates":       dups,
		"summaries":        summaries,
		// duplicate_ratio は「アラートの送信のうち、重複排除が後で統合した
		// アラートの送信」の割合（0〜1）。分母にアラート起因でない送信は入れない。
		"duplicate_ratio": ratio,
	}, nil
}

// NotificationDailyChannel は 1 日 × 1 チャンネルの送信数（status='sent'）。
type NotificationDailyChannel struct {
	Day     string `json:"day"` // UTC の日付 (YYYY-MM-DD)
	Channel string `json:"channel"`
	Sent    int    `json:"sent"`
	// AlertSends は Sent のうち、アラートに結び付く送信。
	AlertSends int `json:"alert_sends"`
	// Duplicates は、**重複排除（internal/dedup）が後で別のアラートに統合した
	// アラート**（alerts.merged_into IS NOT NULL）の送信。「同じことを 2 通
	// 以上送った」を、重複排除そのものの判断で数えます。間引きの式で
	// 数え直すと、間引きが漏らした分が見えなくなります。
	Duplicates int `json:"duplicates"`
	// Summaries は「同じアラートがさらに N 件」の続報（件名が【続報】で始まる）。
	Summaries int `json:"summaries"`
}

// NotificationSummaryPrefix は続報の件名の頭。detection の通知の間引きが
// 付け、ここで数えます（印は 1 か所にしか置かない）。
const NotificationSummaryPrefix = "【続報】"

// dailyByChannel は日×チャンネルの送信数と、その中の重複・続報を数える。
//
// alerts は RLS の内側です。テナントの ctx で呼ぶと、他テナントのアラートの
// 送信は「アラート起因でない送信」に見え、重複にも数えません。
func (s *NotificationHistoryStore) dailyByChannel(ctx context.Context, tenantID string, days int) ([]NotificationDailyChannel, error) {
	rows, err := s.db.Pool().Query(ctx, `
		SELECT to_char(h.sent_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'),
		       COALESCE(h.channel_name, 'unknown'),
		       COUNT(*),
		       COUNT(a.id),
		       COUNT(*) FILTER (WHERE a.merged_into IS NOT NULL),
		       COUNT(*) FILTER (WHERE starts_with(COALESCE(h.subject, ''), $2))
		FROM notification_history h
		LEFT JOIN alerts a ON a.id = h.alert_id
		WHERE h.status = 'sent'
		  AND h.tenant_id = $3::uuid
		  AND h.sent_at >= NOW() - make_interval(days => $1)
		GROUP BY 1, 2
		ORDER BY 1 DESC, 3 DESC`, days, NotificationSummaryPrefix, tenantID)
	if err != nil {
		return nil, fmt.Errorf("日×チャンネルの送信数を数えられません: %w", err)
	}
	defer rows.Close()
	out := []NotificationDailyChannel{}
	for rows.Next() {
		var d NotificationDailyChannel
		if err := rows.Scan(&d.Day, &d.Channel, &d.Sent, &d.AlertSends, &d.Duplicates, &d.Summaries); err != nil {
			return nil, fmt.Errorf("日×チャンネルの行を読めません: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
