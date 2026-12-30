package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// ─── 更新の中止と、配布していない版（DB 必須） ─────────────────────────
//
// 2026-10-01 03:53Z、RHEL 検証端末が手ビルド（版 0.1.0）に差し替えられ、毎時
// 「更新を中止しました: … を 3 回試しましたが…」で止まり続けた。**4 日間、
// サーバもコンソールも誰も気づかなかった。**

func setAgentVersion(t *testing.T, db *store.DB, id, version string) {
	t.Helper()
	if _, err := db.Pool().Exec(context.Background(),
		`UPDATE agents SET agent_version = $2 WHERE id = $1::uuid`, id, version); err != nil {
		t.Fatal(err)
	}
}

func findAbort(t *testing.T, s *store.AgentStore, id string) *store.AgentUpdateAbort {
	t.Helper()
	_, list, err := s.UpdateAbortedAgents(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	for i := range list {
		if list[i].AgentID == id {
			return &list[i]
		}
	}
	return nil
}

// 中止は残り、**同じ中止が続く間は「いつから」が動かない**。毎時の報告で at は
// 進むが、4 日続いたことは since でしか読めない。直ったら消える。
func TestUpdateAbortIsRecordedKeptAndCleared(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	before, _, err := s.UpdateAbortedAgents(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}

	id := seedWatchdogAgent(t, db, "rhel-handbuilt")
	setAgentVersion(t, db, id, "0.1.0")

	t0 := time.Now().UTC().Add(-100 * time.Hour).Truncate(time.Second)
	rep := store.AgentUpdateAbortReport{
		Kind:           "attempts_exhausted",
		Error:          "更新を中止しました: 版 1.4.21 の適用を 3 回試しましたが、再起動後も中身が変わっていません",
		TargetVersion:  "1.4.21",
		CurrentVersion: "0.1.0",
		At:             &t0,
	}
	if err := s.RecordAgentUpdateAbort(ctx, id, rep); err != nil {
		t.Fatal(err)
	}
	// 1 時間後にまた同じ中止。
	t1 := t0.Add(95 * time.Hour)
	rep.At = &t1
	if err := s.RecordAgentUpdateAbort(ctx, id, rep); err != nil {
		t.Fatal(err)
	}

	a := findAbort(t, s, id)
	if a == nil {
		t.Fatal("中止した端末が一覧にありません")
	}
	if a.Kind != "attempts_exhausted" || a.TargetVersion != "1.4.21" || a.FromVersion != "0.1.0" ||
		a.AgentVersion != "0.1.0" || a.Error != rep.Error {
		t.Errorf("記録が欠けています: %+v", a)
	}
	if a.Since == nil || !a.Since.Equal(t0) {
		t.Errorf("since = %v, want %v（同じ中止が続く間は動かさない）", a.Since, t0)
	}
	if a.At == nil || !a.At.Equal(t1) {
		t.Errorf("at = %v, want %v", a.At, t1)
	}
	n, _, err := s.UpdateAbortedAgents(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	if n != before+1 {
		t.Errorf("中止の数 = %d, want %d", n, before+1)
	}

	// 種類が変われば、別の中止として数え直す。
	t2 := t1.Add(time.Hour)
	if err := s.RecordAgentUpdateAbort(ctx, id, store.AgentUpdateAbortReport{
		Kind: "unverifiable", Error: "更新を中止しました（真正性を確認できません）: x", TargetVersion: "1.4.21", At: &t2,
	}); err != nil {
		t.Fatal(err)
	}
	if a := findAbort(t, s, id); a == nil || a.Since == nil || !a.Since.Equal(t2) {
		t.Errorf("種類が変わったのに since を引き継いでいます: %+v", a)
	}
	// 版が変わっても数え直す。
	t3 := t2.Add(time.Hour)
	if err := s.RecordAgentUpdateAbort(ctx, id, store.AgentUpdateAbortReport{
		Kind: "unverifiable", Error: "x", TargetVersion: "1.4.22", At: &t3,
	}); err != nil {
		t.Fatal(err)
	}
	if a := findAbort(t, s, id); a == nil || a.Since == nil || !a.Since.Equal(t3) {
		t.Errorf("版が変わったのに since を引き継いでいます: %+v", a)
	}

	if err := s.ClearAgentUpdateAbort(ctx, id); err != nil {
		t.Fatal(err)
	}
	if findAbort(t, s, id) != nil {
		t.Error("解消したのに一覧に残っています")
	}
}

// 知らない種類は捨てずに other として残す（新しいエージェントの中止が、古い
// サーバで見えなくならないように）。未来の時刻は受信時刻に置き換える ——
// since が未来に固定されると「いつから」が読めない。退役した端末は数えない。
func TestUpdateAbortEdgeCases(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := seedWatchdogAgent(t, db, "future-kind")
	future := time.Now().UTC().Add(48 * time.Hour)
	if err := s.RecordAgentUpdateAbort(ctx, id, store.AgentUpdateAbortReport{
		Kind: "brand_new_kind", Error: "更新を中止しました: 新しい理由", At: &future,
	}); err != nil {
		t.Fatal(err)
	}
	a := findAbort(t, s, id)
	if a == nil {
		t.Fatal("知らない種類の中止を落としました")
	}
	if a.Kind != "other" {
		t.Errorf("kind = %q, want other", a.Kind)
	}
	if a.Since == nil || a.Since.After(time.Now().Add(time.Minute)) {
		t.Errorf("未来の時刻をそのまま since にしています: %v", a.Since)
	}

	if _, err := db.Pool().Exec(ctx, `UPDATE agents SET status = 'deleted' WHERE id = $1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	if findAbort(t, s, id) != nil {
		t.Error("退役した端末を中止に数えています")
	}
}

// **配布していない版を名乗る端末を見分ける。**
//
// 拾うべき形: 既定値の 0.1.0（2026-10-01 の件）、手ビルドの dev-e4d7052、
// 版の報告なし、x.y.z だが配った記録の無い版。
// 外すべき形: 署名済みマニフェストの版（v の有無を問わない）、段階配布の記録に
// ある過去の版、1 週間以上連絡の無い登録、退役した端末。
func TestUnreleasedVersionsAreToldApart(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	// 過去に配った版（段階配布の記録）。
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO agent_rollouts (version, stage) VALUES ('1.4.19-test-history', 'all') ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agent_rollouts WHERE version = '1.4.19-test-history'`)
	})

	seed := func(name, version string, lastSeen time.Time) string {
		id := seedWatchdogAgentSeen(t, db, name, lastSeen)
		setAgentVersion(t, db, id, version)
		return id
	}
	now := time.Now().UTC()
	want := map[string]string{
		seed("rhel-placeholder", "0.1.0", now):                       store.VersionPlaceholder,
		seed("hand-built", "dev-e4d7052", now):                       store.VersionDev,
		seed("no-version", "", now):                                  store.VersionUnknown,
		seed("not-released", "1.4.25", now):                          store.VersionUnreleased,
		seed("released", "1.4.21", now):                              "",
		seed("released-v", "v1.4.21", now):                           "",
		seed("history", "1.4.19-test-history", now):                  "",
		seed("stale-placeholder", "0.1.0", now.Add(-8*24*time.Hour)): "",
	}
	deleted := seed("deleted-placeholder", "0.1.0", now)
	if _, err := db.Pool().Exec(ctx, `UPDATE agents SET status = 'deleted' WHERE id = $1::uuid`, deleted); err != nil {
		t.Fatal(err)
	}
	want[deleted] = ""

	sum, err := s.WatchdogUpdateSummary(ctx, 500, []string{"v1.4.21", ""})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range sum.UnreleasedVersionAgents {
		got[a.AgentID] = a.Kind
	}
	for id, kind := range want {
		if got[id] != kind {
			t.Errorf("%s: kind = %q, want %q", id, got[id], kind)
		}
	}
	if sum.UnreleasedVersion < 4 || sum.UnreleasedVersion != len(sum.UnreleasedVersionAgents) {
		t.Errorf("unreleased_version = %d（一覧 %d 件）", sum.UnreleasedVersion, len(sum.UnreleasedVersionAgents))
	}
	hasReleased := false
	for _, v := range sum.ReleasedVersions {
		if v == "v1.4.21" || v == "" {
			t.Errorf("照合先が正規化されていません: %v", sum.ReleasedVersions)
		}
		if v == "1.4.21" {
			hasReleased = true
		}
	}
	if !hasReleased {
		t.Errorf("署名済みマニフェストの版が照合先にありません: %v", sum.ReleasedVersions)
	}

	// **照合先が無いときは unreleased を出さない**（全端末が「配布していない版」に
	// なるが、それは照合できないだけ）。dev / placeholder / unknown は出す。
	_, list, err := s.UnreleasedVersionAgents(ctx, nil, 500)
	if err != nil {
		t.Fatal(err)
	}
	none := map[string]string{}
	for _, a := range list {
		none[a.AgentID] = a.Kind
	}
	for id, kind := range want {
		w := kind
		if kind == store.VersionUnreleased {
			w = ""
		}
		if none[id] != w {
			t.Errorf("照合先なし %s: kind = %q, want %q", id, none[id], w)
		}
	}
}

// 中止も、配布していない版も、集計に載る（画面はここしか読まない）。
func TestWatchdogSummaryCarriesUpdateAborts(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	before, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := seedWatchdogAgent(t, db, "summary-abort")
	if err := s.RecordAgentUpdateAbort(ctx, id, store.AgentUpdateAbortReport{
		Kind: "downgrade", Error: "更新を中止しました（版の降格）: x", TargetVersion: "1.4.20",
	}); err != nil {
		t.Fatal(err)
	}
	after, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.UpdateAborted != before.UpdateAborted+1 {
		t.Errorf("update_aborted = %d, want %d", after.UpdateAborted, before.UpdateAborted+1)
	}
	found := false
	for _, a := range after.UpdateAbortedAgents {
		found = found || a.AgentID == id
	}
	if !found {
		t.Error("集計の一覧に中止した端末がありません")
	}
	// ウォッチドッグの据え付けの失敗とは混ぜない。
	if after.Failing != before.Failing || after.Unsupervised != before.Unsupervised {
		t.Errorf("更新の中止を failing/unsupervised に数えています: %+v → %+v", before, after)
	}
}
