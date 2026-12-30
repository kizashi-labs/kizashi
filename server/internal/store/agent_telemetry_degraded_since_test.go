package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// TestUpdateTelemetryMode_DegradedSince pins migration 553: telemetry_degraded_since
// records when the agent entered a degraded mode, is kept while it stays degraded,
// and is cleared when it leaves. The degraded-sensor alert fires only after 30
// minutes of continuous degradation, so a flapping agent (ok ⇄ failed, as
// ENDPOINT-01 did on 2026-11-16) must restart the clock every time it recovers.
func TestUpdateTelemetryMode_DegradedSince(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()
	id := uuidNewStr()

	if err := s.UpdateLastSeen(ctx, id, "cov-degraded-host", []string{"10.0.0.2"}, "1.4.45", "Windows", "windows"); err != nil {
		t.Fatalf("UpdateLastSeen: %v", err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(ctx, id) })

	since := func() *time.Time {
		t.Helper()
		var v *time.Time
		if err := db.Pool().QueryRow(ctx,
			`SELECT telemetry_degraded_since FROM agents WHERE id = $1::uuid`, id).Scan(&v); err != nil {
			t.Fatalf("read telemetry_degraded_since: %v", err)
		}
		return v
	}
	set := func(mode, detail string) {
		t.Helper()
		if err := s.UpdateTelemetryMode(ctx, id, mode, detail); err != nil {
			t.Fatalf("UpdateTelemetryMode(%q): %v", mode, err)
		}
	}

	set("ok", "")
	if v := since(); v != nil {
		t.Fatalf("ok なのに劣化の開始時刻があります: %v", v)
	}

	set("failed", "memscan=failed(x)")
	first := since()
	if first == nil {
		t.Fatal("failed に入ったのに劣化の開始時刻がありません")
	}

	// 劣化が続いている間は、最初の時刻を保つ（ハートビートのたびに更新すると
	// 30 分続いたかを数えられない）。
	if _, err := db.Pool().Exec(ctx,
		`UPDATE agents SET telemetry_degraded_since = NOW() - INTERVAL '2 hours' WHERE id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	set("poll", "network=poll(x)")
	if v := since(); v == nil || time.Since(*v) < 90*time.Minute {
		t.Fatalf("劣化が続いているのに開始時刻が更新されました: %v", v)
	}

	// 劣化でなくなったら消す。次に failed になったら数え直す。
	set("ok", "")
	if v := since(); v != nil {
		t.Fatalf("ok に戻ったのに劣化の開始時刻が残っています: %v", v)
	}
	set("failed", "memscan=failed(x)")
	if v := since(); v == nil || time.Since(*v) > time.Minute {
		t.Fatalf("行き来した後の failed で数え直していません: %v", v)
	}
}
