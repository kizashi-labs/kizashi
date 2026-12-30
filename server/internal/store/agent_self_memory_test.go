package store_test

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// P5-45: 超え続けている端末を、サーバ側で 1 回の問い合わせで数えられること。
//
// 1.4.55 までは端末のログにしか無く、RHEL 機は 12 日間誰にも見えなかった。
// 数え方（store.SelfMemorySustainedSQL）は健全性アラータも同じものを使う。
func TestCountSelfMemorySustained(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	// 運用者が打つのと同じ 1 本（アラータと同じ述語）で数える。
	countAll := func() (int, error) {
		var n int
		err := db.Pool().QueryRow(ctx,
			`SELECT COUNT(*) FROM agents WHERE `+store.SelfMemorySustainedSQL).Scan(&n)
		return n, err
	}
	base, err := countAll()
	if err != nil {
		t.Fatalf("数えられません: %v", err)
	}

	newAgent := func(host string) string {
		t.Helper()
		id := uuidNewStr()
		if err := s.UpdateLastSeen(ctx, id, host, []string{"10.0.0.9"}, "1.4.56", "RHEL", "linux"); err != nil {
			t.Fatalf("UpdateLastSeen: %v", err)
		}
		t.Cleanup(func() { _ = s.DeleteAgent(ctx, id) })
		return id
	}
	report := func(id string, m *store.AgentSelfMemory) {
		t.Helper()
		if err := s.UpdateSelfMemory(ctx, id, m); err != nil {
			t.Fatalf("UpdateSelfMemory: %v", err)
		}
	}
	count := func() int {
		t.Helper()
		n, err := countAll()
		if err != nil {
			t.Fatalf("数えられません: %v", err)
		}
		return n - base
	}

	over := newAgent("cov-mem-over")
	report(over, &store.AgentSelfMemory{LimitMB: 150, OverLimitS: 1036800, Sustained: true})
	if got := count(); got != 1 {
		t.Fatalf("超え続けている端末 1 台を %d 台と数えました", got)
	}

	// 一瞬だけ超えて戻る形（ENDPOINT-01）は数えない。
	blip := newAgent("cov-mem-blip")
	report(blip, &store.AgentSelfMemory{LimitMB: 150, OverLimitS: 10, Sustained: false})
	// 報告しない版は数えない（列は NULL のまま）。
	old := newAgent("cov-mem-old")
	report(old, nil)
	if got := count(); got != 1 {
		t.Fatalf("超え続けていない端末まで数えています: %d 台", got)
	}
	var sustained *bool
	if err := db.Pool().QueryRow(ctx,
		`SELECT mem_over_limit_sustained FROM agents WHERE id = $1::uuid`, old).Scan(&sustained); err != nil {
		t.Fatal(err)
	}
	if sustained != nil {
		t.Fatalf("報告の無い端末の列が埋まっています: %v（未報告が「超えていない」に化けます）", *sustained)
	}

	// 報告が止まったものは「まだ超えている」とは言わない。
	if _, err := db.Pool().Exec(ctx,
		`UPDATE agents SET mem_reported_at = NOW() - INTERVAL '1 hour' WHERE id = $1::uuid`, over); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != 0 {
		t.Fatalf("1 時間報告の無い端末を超え続けていると数えています: %d 台", got)
	}

	// 新しい報告が戻れば、また数える。オフラインの端末は数えない。
	report(over, &store.AgentSelfMemory{LimitMB: 150, OverLimitS: 1037100, Sustained: true})
	if got := count(); got != 1 {
		t.Fatalf("報告が戻った端末を数えていません: %d 台", got)
	}
	if _, err := db.Pool().Exec(ctx, `UPDATE agents SET status = 'offline' WHERE id = $1::uuid`, over); err != nil {
		t.Fatal(err)
	}
	if got := count(); got != 0 {
		t.Fatalf("オフラインの端末を数えています: %d 台", got)
	}
}
