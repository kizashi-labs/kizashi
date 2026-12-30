package store

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// event_time が **実際に列へ書かれ、読み戻せる**ことを確かめる。
//
// この検査が要る理由は、書き込みと読み出しが別の SQL に分かれているから。
// SaveAlert の INSERT に列を足しても、読み出しクエリの SELECT と Scan の
// 並びを合わせ損ねると、値は入っているのに読めない（あるいは別の列を
// 読む）。列を 1 つ足すだけで 4 箇所 (INSERT / 一覧 SELECT / 単体 SELECT /
// Scan の並び) がずれうる。
//
// 画面側は event_time が nil なら created_at に落とすので、**書けていない
// ことに気づけない** —— 直す前と同じ表示に戻るだけで、例外も警告も出ない。
//
// TEST_DATABASE_URL が無ければ飛ぶ。単体では出ない。
func TestAlertEventTimeRoundtrip(t *testing.T) {
	pool := roundtripDB(t)
	tenant := makeTenant(t, pool)
	ctx := tenantCtx(tenant)
	s := &AlertStore{pool: pool}

	// 発生と書き込みが 2 時間ずれている状況を作る。これが実測で
	// 16.7% を占めていた形 (検証EC2 2026-09-11)。
	occurred := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	wrote := time.Now().UTC().Truncate(time.Second)

	id := uuid.NewString()
	if err := s.SaveAlert(ctx, &StoredAlert{
		ID: id, Severity: 7, Status: "open",
		Title:     "[BEHAVIORAL] event_time roundtrip",
		EventTime: &occurred,
		CreatedAt: wrote,
		UpdatedAt: wrote,
	}); err != nil {
		t.Fatalf("SaveAlert: %v", err)
	}

	got, err := s.GetAlert(ctx, id)
	if err != nil {
		t.Fatalf("GetAlert: %v", err)
	}

	if got.EventTime == nil {
		t.Fatal("event_time が nil で戻りました。INSERT に列があっても、" +
			"読み出し側の SELECT / Scan が揃っていないとここで落ちます。" +
			"画面はこの nil を『発生時刻を知らない』と読んで created_at に落とすので、" +
			"直っていないことに気づけません")
	}
	if !got.EventTime.Equal(occurred) {
		t.Errorf("event_time = %v, want %v（別の列を読んでいる可能性があります）",
			got.EventTime.UTC(), occurred)
	}

	// created_at と取り違えていないこと。両者が同じなら、
	// 「発生時刻を保持した」という主張は空振りしている。
	if got.EventTime.Equal(got.CreatedAt) {
		t.Error("event_time と created_at が同じです。created_at を読んでいるだけかもしれません")
	}
	if d := got.CreatedAt.Sub(*got.EventTime); d < 90*time.Minute {
		t.Errorf("ずれが %v しかありません。2時間ずらして保存したはずです", d)
	}
}

// 発生時刻を持たない経路 (元イベントの無いコンプライアンス通知など) は
// NULL のまま。**現在時刻で埋まっていないこと**を確かめる。
// 埋まると「知らない」が「たった今起きた」に化ける。
func TestAlertEventTimeStaysNullWhenNotProvided(t *testing.T) {
	pool := roundtripDB(t)
	tenant := makeTenant(t, pool)
	ctx := tenantCtx(tenant)
	s := &AlertStore{pool: pool}

	id := uuid.NewString()
	if err := s.SaveAlert(ctx, &StoredAlert{
		ID: id, Severity: 3, Status: "open",
		Title:     "[COMPLIANCE] 元イベントを持たない通知",
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveAlert: %v", err)
	}

	got, err := s.GetAlert(ctx, id)
	if err != nil {
		t.Fatalf("GetAlert: %v", err)
	}
	if got.EventTime != nil {
		t.Errorf("event_time = %v。渡していないので NULL のままであるべきです"+
			"（既定値や現在時刻で埋めると、知らないことが『たった今』に化けます）",
			got.EventTime.UTC())
	}
}
