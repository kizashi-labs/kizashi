package correlation

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// linkPool connects to TEST_DATABASE_URL (the migrated schema), skipping when
// unset so pure-logic runs stay green.
func linkPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping incident_alerts linkage tests")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func countLinks(t *testing.T, pool *pgxpool.Pool, incidentID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		"SELECT COUNT(*) FROM incident_alerts WHERE incident_id = $1::uuid", incidentID,
	).Scan(&n); err != nil {
		t.Fatalf("count links: %v", err)
	}
	return n
}

// **配列に書けていることは、他の誰かが読めることの証拠になりません。**
//
// このパッケージは incidents.alert_ids（自分の表現）にだけ書いていました。
// ところがサーバ内の読み出し側は全員 incident_alerts 結合表を見ます ——
// store.IncidentStore.List の alert_count、timeline.Builder、SOAR と
// SOC メトリクスの結合。結果として、相関エンジンが作ったインシデントは
// コンソール上で「アラート0件・タイムライン空」でした。
//
// だからここは「関数が呼ばれたか」ではなく **結合表に行が入ったか** を数えます。
func TestPersistIncidentLinksAlertsIntoJoinTable(t *testing.T) {
	pool := linkPool(t)
	ctx := context.Background()
	e := NewEngine(pool)

	incID := uuid.NewString()
	a1, a2 := uuid.NewString(), uuid.NewString()
	inc := &Incident{
		ID:       incID,
		Title:    "linkage test",
		Severity: 7,
		Status:   "open",
		AlertIDs: []string{a1, a2},
		AgentIDs: []string{uuid.NewString()},
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM incidents WHERE id = $1::uuid", incID)
	})

	e.persistIncident(ctx, inc)

	if got := countLinks(t, pool, incID); got != 2 {
		t.Fatalf("incident_alerts に %d 行。作成時のアラート 2 件が結合表に入っていません "+
			"(alert_ids 配列にだけ書いても、alert_count もタイムラインも 0 のままです)", got)
	}
}

// 開いているインシデントへの追記も、同じ理由で結合表に載っていなければ
// 意味がありません。**追記経路はメモリ上だけで、再起動で消えていました。**
func TestPersistAlertAppendReachesJoinTableAndArray(t *testing.T) {
	pool := linkPool(t)
	ctx := context.Background()
	e := NewEngine(pool)

	incID := uuid.NewString()
	first, added := uuid.NewString(), uuid.NewString()
	agent := uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM incidents WHERE id = $1::uuid", incID)
	})

	e.persistIncident(ctx, &Incident{
		ID: incID, Title: "append test", Severity: 7, Status: "open",
		AlertIDs: []string{first}, AgentIDs: []string{agent},
	})
	if got := countLinks(t, pool, incID); got != 1 {
		t.Fatalf("前提が崩れています: 作成時の紐付けが %d 行", got)
	}

	e.persistAlertAppend(ctx, incID, added, agent)

	if got := countLinks(t, pool, incID); got != 2 {
		t.Errorf("追記後の incident_alerts が %d 行。追記したアラートが結合表に載っていません", got)
	}

	var n int
	if err := pool.QueryRow(ctx,
		"SELECT cardinality(alert_ids) FROM incidents WHERE id = $1::uuid", incID,
	).Scan(&n); err != nil {
		t.Fatalf("read alert_ids: %v", err)
	}
	if n != 2 {
		t.Errorf("incidents.alert_ids が %d 件。追記が DB に反映されていません（再起動で消えます）", n)
	}
}

// 同じアラートを二度追記しても増えません。相関ルールは同じアラートを
// 何度も見るので、ここが冪等でないと結合表と配列が際限なく膨らみます。
func TestAppendIsIdempotent(t *testing.T) {
	pool := linkPool(t)
	ctx := context.Background()
	e := NewEngine(pool)

	incID := uuid.NewString()
	first, added := uuid.NewString(), uuid.NewString()
	agent := uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM incidents WHERE id = $1::uuid", incID)
	})

	e.persistIncident(ctx, &Incident{
		ID: incID, Title: "idempotent", Severity: 7, Status: "open",
		AlertIDs: []string{first}, AgentIDs: []string{agent},
	})
	e.persistAlertAppend(ctx, incID, added, agent)
	e.persistAlertAppend(ctx, incID, added, agent)

	if got := countLinks(t, pool, incID); got != 2 {
		t.Errorf("二度追記して %d 行。冪等ではありません", got)
	}
	var n int
	if err := pool.QueryRow(ctx,
		"SELECT cardinality(alert_ids) FROM incidents WHERE id = $1::uuid", incID,
	).Scan(&n); err != nil {
		t.Fatalf("read alert_ids: %v", err)
	}
	if n != 2 {
		t.Errorf("二度追記して alert_ids が %d 件。配列側が冪等ではありません", n)
	}
}
