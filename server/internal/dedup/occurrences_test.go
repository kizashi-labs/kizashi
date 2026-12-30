package dedup

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// 重複排除で畳んだアラートに「何回鳴ったか」を残す (#1256)。
//
// 2026-09-25 の実機検証（WIN-ENDPOINT-01）でウォッチドッグを 3 回止めると、
// 停止 1 回ごとにビルトイン（[Sigma] EDR Watchdog Missing）と rules テーブル
// （... (DB)）が 1 行ずつ鳴り、計 6 行が 1 件の open に畳まれた。画面に出すべき
// 回数は 3 で、6（行数）でも dedup_count（3 前後、tick の間合い次第）でもない。
//
// 回数は store.GetAlert / ListAlerts の Occurrences として出る。ここでは本物の
// 2 パス（title → technique）を回し、その読み口から数を確かめる。

const (
	occBuiltin = "[Sigma] occ Watchdog Missing"
	occDB      = "[Sigma] occ Watchdog Missing (DB)"
	occTech    = "T1562.001"
)

// seedFired inserts one alert fired on eventID, ageSeconds ago.
func seedFired(t *testing.T, pool *pgxpool.Pool, agentID, title, eventID string, ageSeconds int) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(), `
		INSERT INTO alerts (agent_id, severity, title, description, status, source,
		                    mitre_technique, event_ids, created_at)
		VALUES ($1::uuid, 8, $2, 'seeded', 'open', 'sigma', $3,
		        CASE WHEN $4 = '' THEN NULL ELSE ARRAY[$4::uuid] END,
		        NOW() - make_interval(secs => $5))
		RETURNING id::text`, agentID, title, occTech, eventID, ageSeconds).Scan(&id); err != nil {
		t.Fatalf("seed %q: %v", title, err)
	}
	return id
}

// fire simulates one watchdog kill: both engines alert on the same event.
func fire(t *testing.T, pool *pgxpool.Pool, agentID string, ageSeconds int) {
	t.Helper()
	var ev string
	if err := pool.QueryRow(context.Background(), `SELECT gen_random_uuid()::text`).Scan(&ev); err != nil {
		t.Fatalf("uuid: %v", err)
	}
	seedFired(t, pool, agentID, occBuiltin, ev, ageSeconds)
	seedFired(t, pool, agentID, occDB, ev, ageSeconds)
}

// openOccurrences returns the single open alert for the agent and its count.
func openOccurrences(t *testing.T, pool *pgxpool.Pool, agentID string) (string, int) {
	t.Helper()
	ctx := context.Background()
	rows, err := pool.Query(ctx,
		`SELECT id::text FROM alerts WHERE agent_id=$1::uuid AND status='open'`, agentID)
	if err != nil {
		t.Fatalf("list open: %v", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan: %v", err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) != 1 {
		t.Fatalf("open のアラートが %d 件（期待 1）: %v", len(ids), ids)
	}

	db, err := store.Connect(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("store connect: %v", err)
	}
	t.Cleanup(db.Close)
	a, err := store.NewAlertStore(db).GetAlert(ctx, ids[0])
	if err != nil {
		t.Fatalf("GetAlert: %v", err)
	}
	return ids[0], a.Occurrences
}

// 3 回止めてから 1 回だけ畳む。実機検証と同じ並び。
func TestOccurrencesCountKillsNotRows(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	fire(t, pool, agentID, 30)
	fire(t, pool, agentID, 24)
	fire(t, pool, agentID, 18)

	d.tick(context.Background())

	_, got := openOccurrences(t, pool, agentID)
	if got != 3 {
		t.Errorf("Occurrences = %d, want 3。6 なら二重エンジンの行を別の回として数えている", got)
	}
}

// 1 回目と 2 回目のあいだに tick が挟まる並び。
//
// 1 回目で B1 ← D1 が畳まれ B1 に dedup_key が付く。2・3 回目は B1 を含まない
// 新しい群になり（title パスは dedup_key IS NULL だけを見る）、B2 ← B3、
// D2 ← D3 と畳まれ、technique パスで B2・D2 が B1 に畳まれる。B3・D3 は B2・D2
// を指したまま残るので、付け替えなしでは B1 の回数は 2 と出る。
func TestOccurrencesSurviveATickBetweenKills(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	fire(t, pool, agentID, 30)
	d.tick(context.Background())
	fire(t, pool, agentID, 24)
	fire(t, pool, agentID, 18)
	d.tick(context.Background())

	_, got := openOccurrences(t, pool, agentID)
	if got != 3 {
		t.Errorf("Occurrences = %d, want 3。2 なら畳まれた行の付け替え (repointMerged) が効いていない", got)
	}
}

// 畳まれていないアラートは 1 回。
func TestALoneAlertOccursOnce(t *testing.T) {
	_, pool, agentID := dedupFixture(t)
	fire(t, pool, agentID, 30)
	// 二重エンジンの片方を消して 1 行だけにする
	if _, err := pool.Exec(context.Background(),
		`DELETE FROM alerts WHERE agent_id=$1::uuid AND title=$2`, agentID, occDB); err != nil {
		t.Fatalf("delete: %v", err)
	}
	_, got := openOccurrences(t, pool, agentID)
	if got != 1 {
		t.Errorf("Occurrences = %d, want 1", got)
	}
}

// 証拠（event_ids）を持たない行は、行ごとに 1 回と数える。
// server-detect 由来や古い取り込みのアラートは event_ids が空で、同じ事象かを
// 判別できない。取りこぼすより多めに出る方を選ぶ。
func TestAlertsWithoutEvidenceCountPerRow(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	seedFired(t, pool, agentID, occBuiltin, "", 30)
	seedFired(t, pool, agentID, occBuiltin, "", 20)

	d.deduplicate(context.Background())

	_, got := openOccurrences(t, pool, agentID)
	if got != 2 {
		t.Errorf("Occurrences = %d, want 2", got)
	}
}

// 統合された行を open に戻したら、統合先の回数からは外す。
//
// merged_into は残るので、外さないとその行は統合先の ×N に入ったまま、
// 自分のカードとしても一覧に出る（二重に数える。#1265 のレビューで再現）。
func TestAReopenedDuplicateIsNotCountedTwice(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	fire(t, pool, agentID, 30)
	fire(t, pool, agentID, 24)
	fire(t, pool, agentID, 18)
	d.tick(context.Background())

	keep, _ := openOccurrences(t, pool, agentID)
	// 3 回目のビルトイン行を open に戻す
	if _, err := pool.Exec(context.Background(), `
		UPDATE alerts SET status='open'
		WHERE id = (SELECT id FROM alerts
		            WHERE agent_id=$1::uuid AND title=$2 AND id <> $3::uuid
		            ORDER BY created_at DESC LIMIT 1)`, agentID, occBuiltin, keep); err != nil {
		t.Fatalf("reopen: %v", err)
	}

	db, err := store.Connect(context.Background(), os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("store connect: %v", err)
	}
	t.Cleanup(db.Close)
	a, err := store.NewAlertStore(db).GetAlert(context.Background(), keep)
	if err != nil {
		t.Fatalf("GetAlert: %v", err)
	}
	// 3 回目の事象はまだ (DB) 側の行が畳まれているので、証拠としては残る。
	// 外れるのは open に戻した行そのものだけで、回数は 3 のまま変わらない。
	// (DB) 側も戻すと 2 になる。
	if a.Occurrences != 3 {
		t.Errorf("片方だけ戻したとき Occurrences = %d, want 3", a.Occurrences)
	}
	if _, err := pool.Exec(context.Background(), `
		UPDATE alerts SET status='open'
		WHERE id = (SELECT id FROM alerts
		            WHERE agent_id=$1::uuid AND title=$2
		            ORDER BY created_at DESC LIMIT 1)`, agentID, occDB); err != nil {
		t.Fatalf("reopen DB: %v", err)
	}
	a, err = store.NewAlertStore(db).GetAlert(context.Background(), keep)
	if err != nil {
		t.Fatalf("GetAlert: %v", err)
	}
	if a.Occurrences != 2 {
		t.Errorf("3 回目を両方 open に戻したとき Occurrences = %d, want 2（戻した行は自分のカードで出る）", a.Occurrences)
	}
}
