package store

import (
	"context"
	"fmt"
	"time"
)

// 保存済み検索の「実行」。
//
// **この repo に検索言語はありません。** `/api/v1/search` は omnibox 用の
// ILIKE 検索（各種別 8 件まで）で、クエリを解釈する仕組みはどこにも
// ありません。**無い言語を実装したふりをせず、部分一致で数えます。**
//
// ★**数えた範囲を必ず名乗ります。** 画面は結果を「マッチした件数」と
// だけ書きます。events と network は hypertable で全期間の走査が現実的
// ではないため直近 24 時間に絞りますが、**それを言わずに数字だけ出すと
// 「全期間で N 件」と読まれます。** `Scope` に何を数えたかを入れ、
// 上限に当たったかを `Capped` で返します。
//
// 上限は 50,000。COUNT(*) が返るまで画面が待つのを避けるためで、
// **当たったら「50,000 件以上」であって「50,000 件」ではありません。**

// SavedSearchRun is the outcome of running a saved search.
type SavedSearchRun struct {
	SearchID    string `json:"search_id"`
	ResultCount int    `json:"result_count"`
	ElapsedMs   int64  `json:"elapsed_ms"`
	ExecutedAt  string `json:"executed_at"`
	// Scope says what was counted, in Japanese, for the console to show
	// under the number. 数字だけを出すと範囲が読めません。
	Scope string `json:"scope"`
	// Capped reports that the count hit the ceiling and the real number is
	// larger. **「以上」であることを画面に伝えます。**
	Capped bool `json:"capped"`
}

const savedSearchCountCap = 50000

// countQuery is the per-category SQL and the words describing its scope.
//
// **種別ごとに、どの列を見るかを明示します。** 「全文検索」と名乗って
// 実際は 1 列しか見ていない、が起きないようにするためです。
type countQuery struct {
	sql   string
	scope string
}

func savedSearchCountQuery(category string) (countQuery, bool) {
	switch category {
	case "alerts":
		return countQuery{
			sql: `SELECT count(*) FROM (
			        SELECT 1 FROM alerts al
			          LEFT JOIN agents ag ON ag.id = al.agent_id
			          LEFT JOIN rules r  ON r.id  = al.rule_id
			         WHERE al.title ILIKE $1 OR r.name ILIKE $1 OR ag.hostname ILIKE $1
			         LIMIT $2) t`,
			scope: "全期間のアラート（タイトル・ルール名・ホスト名を部分一致）",
		}, true
	case "endpoints":
		return countQuery{
			// **列名は agents の実物に合わせています。** `ip_address` /
			// `os` は存在せず（実物は `ip_addresses INET[]` と
			// `os_type` / `os_version`）、書き間違えると実行時に
			// 「列がありません」で 500 になります。
			sql: `SELECT count(*) FROM (
			        SELECT 1 FROM agents
			         WHERE hostname ILIKE $1
			            OR COALESCE(os_type,'') ILIKE $1
			            OR COALESCE(os_version,'') ILIKE $1
			            OR COALESCE(array_to_string(ip_addresses, ','),'') ILIKE $1
			         LIMIT $2) t`,
			scope: "全期間のエンドポイント（ホスト名・OS・IP を部分一致）",
		}, true
	case "events":
		return countQuery{
			// **直近 24 時間に絞ります。** events は hypertable で、
			// 全期間を ILIKE で走らせると画面が返ってきません。
			sql: `SELECT count(*) FROM (
			        SELECT 1 FROM events
			         WHERE time >= NOW() - INTERVAL '24 hours'
			           AND (event_type ILIKE $1 OR COALESCE(raw_data::text,'') ILIKE $1)
			         LIMIT $2) t`,
			scope: "直近 24 時間のイベント（種別・生データを部分一致）",
		}, true
	case "network":
		return countQuery{
			// **events の network を数えます。** 以前は `network_connections` を
			// 数えていましたが、あの表には書き手が無く（検証 EC2 で 0 行、
			// 2026-12-08）、どの検索も 0 件と答えていました（台帳 P3-7）。
			// ホスト名は端末のもの（events には宛先のホスト名が無い）。
			sql: `SELECT count(*) FROM (
			        SELECT 1 FROM events e
			          LEFT JOIN agents a ON a.id = e.agent_id
			         WHERE e.time >= NOW() - INTERVAL '24 hours'
			           AND e.event_type = 'network'
			           AND (COALESCE(a.hostname,'') ILIKE $1
			                OR COALESCE(e.raw_data->>'dst_ip','') ILIKE $1
			                OR COALESCE(e.raw_data->>'process_name','') ILIKE $1)
			         LIMIT $2) t`,
			scope: "直近 24 時間のネットワーク接続（端末のホスト名・宛先IP・プロセス名を部分一致）",
		}, true
	}
	return countQuery{}, false
}

// RunSavedSearch counts what the saved query matches, and says what it counted.
func (s *SavedSearchAdminStore) RunSavedSearch(ctx context.Context, se AdminSavedSearch) (*SavedSearchRun, error) {
	q, ok := savedSearchCountQuery(se.Category)
	if !ok {
		return nil, fmt.Errorf("実行できない種別です: %s", se.Category)
	}

	started := time.Now()
	var n int
	if err := s.pool.QueryRow(ctx, q.sql, "%"+se.Query+"%", savedSearchCountCap).Scan(&n); err != nil {
		return nil, err
	}
	elapsed := time.Since(started)

	return &SavedSearchRun{
		SearchID:    se.ID,
		ResultCount: n,
		ElapsedMs:   elapsed.Milliseconds(),
		ExecutedAt:  started.Format(time.RFC3339),
		Scope:       q.scope,
		Capped:      n >= savedSearchCountCap,
	}, nil
}
