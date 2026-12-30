package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// ─── 提示の直後に黙った端末（DB 必須） ────────────────────────────────
//
// 2026-09-29、RHEL 機 LINUX-ENDPOINT-01: 1.4.20 の提示を受けて実体を置き、
// 終了したまま誰にも起こされず約 3 時間黙った。サーバから見えたのは
// 「オフライン」だけだった。ここでは「提示の直後に last_seen が止まり、
// 版が変わっていない」端末だけが拾われることを、外れるべき形と並べて確かめる。

func TestSilentAfterUpdateIsToldApartFromOtherOfflineAgents(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()
	now := time.Now().UTC()

	// seed は last_seen と版を置き、提示の時刻を直接書く（RecordUpdateOffered は
	// NOW() を書くので、過去の提示を作れない）。offeredAt がゼロなら提示なし。
	seed := func(name string, lastSeen time.Time, version string, offeredAt time.Time, offered string) string {
		id := seedWatchdogAgentSeen(t, db, name, lastSeen)
		var at any
		if !offeredAt.IsZero() {
			at = offeredAt
		}
		var ov any
		if offered != "" {
			ov = offered
		}
		if _, err := db.Pool().Exec(ctx,
			`UPDATE agents SET agent_version = $2, update_offered_at = $3, update_offered_version = $4 WHERE id = $1::uuid`,
			id, version, at, ov); err != nil {
			t.Fatal(err)
		}
		return id
	}

	before, _, err := s.SilentAfterUpdateAgents(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}

	// RHEL 機の形: 01:22 に提示、その 1 分後に最後の連絡、版は 1.4.19 のまま。
	rhel := seed("rhel-silent", now.Add(-3*time.Hour+time.Minute), "1.4.19", now.Add(-3*time.Hour), "1.4.20")
	// 提示に v が付いていても同じに扱う。
	vPrefixed := seed("v-prefixed", now.Add(-2*time.Hour), "1.4.19", now.Add(-2*time.Hour), "v1.4.20")

	// 外れるべき形:
	updated := seed("updated-then-off", now.Add(-2*time.Hour), "1.4.20", now.Add(-2*time.Hour-2*time.Minute), "1.4.20")     // 入れ替わって起き直してから落ちた
	alive := seed("still-alive", now, "1.4.19", now.Add(-time.Minute), "1.4.20")                                            // 提示の直後で、まだ動いている
	later := seed("silent-later", now.Add(-time.Hour), "1.4.19", now.Add(-3*time.Hour), "1.4.20")                           // 提示後も 2 時間動いてから落ちた
	vUpdated := seed("v-updated-then-off", now.Add(-2*time.Hour), "1.4.20", now.Add(-2*time.Hour-2*time.Minute), "v1.4.20") // 表記だけ違う（v 付きで提示、端末は v 無しで名乗る）
	never := seed("never-offered", now.Add(-5*time.Hour), "1.4.19", time.Time{}, "")                                        // 提示していない（ただのオフライン）

	n, list, err := s.SilentAfterUpdateAgents(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	if n != before+2 {
		t.Errorf("提示後に黙った端末の数が違います: %d → %d（2 件増えるはず）", before, n)
	}
	got := map[string]bool{}
	for _, a := range list {
		got[a.AgentID] = true
	}
	for id, name := range map[string]string{rhel: "RHEL 機の形", vPrefixed: "v 付きの提示"} {
		if !got[id] {
			t.Errorf("%s が拾われていません。更新が原因で黙った端末が「オフライン」に紛れます", name)
		}
	}
	for id, name := range map[string]string{
		updated:  "更新して起き直した後に落ちた端末",
		vUpdated: "表記だけ違う版で更新済みの端末",
		alive:    "まだ動いている端末",
		later:    "提示の後もしばらく動いていた端末",
		never:    "提示していない端末",
	} {
		if got[id] {
			t.Errorf("%s を「提示後に黙った」に数えています", name)
		}
	}

	// 画面が読む集計にも同じ数が出る。
	sum, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.SilentAfterUpdate != n || len(sum.SilentAfterUpdateAgents) != len(list) {
		t.Errorf("集計に載っていません: summary=%d/%d, direct=%d/%d",
			sum.SilentAfterUpdate, len(sum.SilentAfterUpdateAgents), n, len(list))
	}
}

// 提示の記録。**認証の無い口なので、短い間に何度叩かれても書き込みを増やさない。**
// 版が変われば書く。
func TestRecordUpdateOffered(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()
	id := seedWatchdogAgent(t, db, "offer-record")

	read := func() (string, time.Time) {
		var v string
		var at time.Time
		if err := db.Pool().QueryRow(ctx,
			`SELECT update_offered_version, update_offered_at FROM agents WHERE id = $1::uuid`, id).Scan(&v, &at); err != nil {
			t.Fatal(err)
		}
		return v, at
	}

	if err := s.RecordUpdateOffered(ctx, id, "1.4.20"); err != nil {
		t.Fatal(err)
	}
	v1, at1 := read()
	if v1 != "1.4.20" {
		t.Fatalf("版が記録されていません: %q", v1)
	}

	time.Sleep(20 * time.Millisecond)
	if err := s.RecordUpdateOffered(ctx, id, "1.4.20"); err != nil {
		t.Fatal(err)
	}
	if _, at2 := read(); !at2.Equal(at1) {
		t.Errorf("同じ版を 5 分以内に書き直しました（%v → %v）", at1, at2)
	}

	if err := s.RecordUpdateOffered(ctx, id, "1.4.21"); err != nil {
		t.Fatal(err)
	}
	if v3, _ := read(); v3 != "1.4.21" {
		t.Errorf("版が変わったのに書いていません: %q", v3)
	}

	// 1 時間後の再提示は書く（最後の提示の直後に黙ったかを見るため）。
	if _, err := db.Pool().Exec(ctx, `UPDATE agents SET update_offered_at = NOW() - interval '1 hour' WHERE id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	_, old := read()
	if err := s.RecordUpdateOffered(ctx, id, "1.4.21"); err != nil {
		t.Fatal(err)
	}
	if _, at4 := read(); !at4.After(old) {
		t.Error("1 時間後の再提示を記録していません。最後の提示の直後に黙ったことが見えません")
	}
}
