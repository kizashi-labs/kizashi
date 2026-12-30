package sync

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 端末をホスト名で引き当てられなかったとき、「Wazuh 側にしかいないホスト」と
// 同じ扱いで黙って飛ばさないこと（台帳 P4-23）。
//
// 以前は `_ = pool.QueryRow(...).Scan(&agentID)` で失敗を捨てていて、DB に
// 届かない間も「同期しました（0 件）」と error なしで返っていた。
func TestWazuhVulnSyncReportsAnUnreadableAgentLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/security/user/authenticate":
			_, _ = w.Write([]byte(`{"data":{"token":"test-token"}}`))
		case "/agents":
			_, _ = w.Write([]byte(`{"data":{"affected_items":[{"id":"001","name":"host-1"}]}}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"affected_items":[]}}`))
		}
	}))
	defer srv.Close()

	pool, err := pgxpool.New(context.Background(),
		"postgres://nobody@127.0.0.1:1/none?connect_timeout=1&sslmode=disable")
	if err != nil {
		t.Fatalf("build pool: %v", err)
	}
	defer pool.Close()

	client := NewWazuhClient(WazuhConfig{ManagerURL: srv.URL})
	n, err := client.SyncVulnerabilities(context.Background(), pool)
	if err == nil {
		t.Fatalf("DB に届かないのに (%d, nil)。**読めなかった端末を「Wazuh 側にしか"+
			"いないホスト」と同じく黙って飛ばしています**", n)
	}
	if !contains(err.Error(), "取得できませんでした") {
		t.Errorf("error = %v。届かなかった端末として数えること", err)
	}
}
