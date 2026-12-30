package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/google/uuid"
)

// ─── 端末ごとの健全性の材料（DB 必須） ─────────────────────────────────
//
// TEST_DATABASE_URL が無ければ skip する。**skip は「通った」ではない。**
//
// events_hourly は materialized_only の連続集計なので、events_raw に入れた
// だけでは見えない。試験の中で refresh_continuous_aggregate を呼ぶ。

type ehAgent struct {
	id       string
	hostname string
	status   string
	version  string
	lastSeen time.Time
	watchdog bool
}

func seedEHAgent(t *testing.T, db *store.DB, a ehAgent) {
	t.Helper()
	ctx := context.Background()
	var wd any
	if a.watchdog {
		wd = time.Now().UTC()
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, last_seen, agent_version, watchdog_status_at)
		 VALUES ($1::uuid, $2, 'windows', $3, $4, $5, $6)`,
		a.id, a.hostname, a.status, a.lastSeen, a.version, wd); err != nil {
		t.Fatalf("agents の seed: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM events_raw WHERE agent_id = $1::uuid`, a.id)
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, a.id)
	})
}

// seedEHEvents は [from, from+hours) の各時間に perHour 件ずつ入れる。
func seedEHEvents(t *testing.T, db *store.DB, agentID, eventType string, from time.Time, hours, perHour int) {
	t.Helper()
	if _, err := db.Pool().Exec(context.Background(), `
		INSERT INTO events_raw (time, agent_id, event_type, raw_data)
		SELECT $2::timestamptz + make_interval(hours => h) + make_interval(secs => i),
		       $1::uuid, $3, '{}'::jsonb
		  FROM generate_series(0, $4::int - 1) AS h, generate_series(1, $5::int) AS i`,
		agentID, from, eventType, hours, perHour); err != nil {
		t.Fatalf("events_raw の seed (%s): %v", eventType, err)
	}
}

func TestEndpointHealthGroupsByHostAndComparesSameWindow(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	// 窓の終わりは「実体化済みの最新の時間帯の終わり」。いまから 2 時間前の
	// 時間帯を最新にして、その 3 時間前からを「いま」の窓にする。
	now := time.Now().UTC()
	end := now.Truncate(time.Hour).Add(-time.Hour)
	winStart := end.Add(-store.EndpointHealthWindow)
	day := 24 * time.Hour

	tag := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	win := "eh-" + tag + "-win"
	lin := "eh-" + tag + "-lin"

	// ① ID が変わった Windows 端末（1.4.20 の ENDPOINT-02 の再現）。旧 ID は
	// offline のまま残り、ホスト名は大文字。新 ID は小文字で登録された。
	oldID, newID := uuid.NewString(), uuid.NewString()
	seedEHAgent(t, db, ehAgent{id: oldID, hostname: strings.ToUpper(win), status: "offline",
		version: "1.4.19", lastSeen: now.Add(-9 * time.Hour)})
	seedEHAgent(t, db, ehAgent{id: newID, hostname: win, status: "online",
		version: "1.4.20", lastSeen: now, watchdog: true})
	for d := 1; d <= 7; d++ {
		from := winStart.Add(-time.Duration(d) * day)
		seedEHEvents(t, db, oldID, "file", from, 3, 40)    // 120 件/窓
		seedEHEvents(t, db, oldID, "process", from, 3, 10) // 30 件/窓
	}
	// いま: process は来ている、file は 0 件（ファイル監視の全停止）
	seedEHEvents(t, db, newID, "process", winStart, 3, 10)

	// ② ウォッチドッグの無い Linux 端末。2 日前は端末ごと止まっていた。
	linID := uuid.NewString()
	seedEHAgent(t, db, ehAgent{id: linID, hostname: lin, status: "online",
		version: "1.4.20", lastSeen: now.Add(-3 * time.Hour)})
	for d := 1; d <= 7; d++ {
		if d == 2 {
			continue // この日は何も届いていない
		}
		perHour := 20
		if d == 5 {
			perHour = 25
		}
		seedEHEvents(t, db, linID, "network", winStart.Add(-time.Duration(d)*day), 3, perHour)
	}
	seedEHEvents(t, db, linID, "network", winStart, 3, 20)

	// ③ 数えてはいけない端末: 退役、削除、7 日より前に黙ったもの。
	for _, a := range []ehAgent{
		{id: uuid.NewString(), hostname: "eh-" + tag + "-retired", status: "inactive", lastSeen: now},
		{id: uuid.NewString(), hostname: "eh-" + tag + "-deleted", status: "deleted", lastSeen: now},
		{id: uuid.NewString(), hostname: "eh-" + tag + "-gone", status: "offline", lastSeen: now.Add(-8 * day)},
	} {
		seedEHAgent(t, db, a)
		seedEHEvents(t, db, a.id, "process", winStart, 3, 5)
	}

	if err := dbtest.RefreshCAGG(ctx, db.Pool(), "events_hourly", winStart.Add(-8*day), end); err != nil {
		t.Fatalf("events_hourly の refresh: %v", err)
	}

	h, err := s.EndpointHealth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !h.WindowEnd.Equal(end) {
		t.Fatalf("窓の終わりは実体化済みの最新の時間帯の終わり（%s）のはず: %s "+
			"（この DB に、もっと新しい時間帯を実体化した別の試験のデータがあるかもしれません）", end, h.WindowEnd)
	}

	hb := map[string]store.EndpointHeartbeat{}
	for _, x := range h.Heartbeats {
		hb[x.Host] = x
	}
	vol := map[string]store.EndpointEventVolume{}
	for _, v := range h.Volumes {
		if strings.HasPrefix(v.Host, "eh-"+tag) {
			vol[v.Host+"/"+v.EventType] = v
		}
	}

	// ── 最終受信: ホスト名で 1 台にまとまり、最新の行の版・ウォッチドッグを持つ
	w, ok := hb[win]
	if !ok {
		t.Fatalf("ID の変わった端末が 1 台にまとまっていません: %+v", h.Heartbeats)
	}
	if w.Version != "1.4.20" || !w.Watchdog || now.Sub(w.LastSeen) > time.Minute {
		t.Errorf("最新の行（新 ID）の値を持つはず: %+v", w)
	}
	if l := hb[lin]; l.Watchdog {
		t.Errorf("ウォッチドッグの報告が無い端末を false にすること: %+v", l)
	}
	for _, gone := range []string{"retired", "deleted", "gone"} {
		if _, ok := hb["eh-"+tag+"-"+gone]; ok {
			t.Errorf("%s の端末を数えています", gone)
		}
		if _, ok := vol["eh-"+tag+"-"+gone+"/process"]; ok {
			t.Errorf("%s の端末の件数を出しています", gone)
		}
	}

	// ── 件数: 旧 ID の履歴を同じホストの基準として使う
	f, ok := vol[win+"/file"]
	if !ok {
		t.Fatalf("旧 ID にしか無い種別が消えています（ID が変わると比較相手が消える）: %+v", vol)
	}
	if f.Recent != 0 || f.BaselineMin != 120 || f.BaselineDays != 7 {
		t.Errorf("file: 今 0 件・基準 120・7 日のはず: %+v", f)
	}
	if p := vol[win+"/process"]; p.Recent != 30 || p.BaselineMin != 30 {
		t.Errorf("process: 今 30・基準 30 のはず: %+v", p)
	}

	// ── 端末ごと止まっていた日は基準に混ぜない（混ぜると最小値が 0 になる）
	n := vol[lin+"/network"]
	if n.BaselineDays != 6 {
		t.Errorf("何も届いていない日は数えない: 基準日数 %d（6 のはず）", n.BaselineDays)
	}
	if n.BaselineMin != 60 {
		t.Errorf("最小値は届いていた日の中で取る: %d（60 のはず）", n.BaselineMin)
	}
	if n.Recent != 60 {
		t.Errorf("今の窓: %d（60 のはず）", n.Recent)
	}
}
