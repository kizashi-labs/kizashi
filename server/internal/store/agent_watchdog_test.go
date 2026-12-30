package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
)

// ─── ウォッチドッグ状態の記録と集計（DB 必須） ─────────────────────────
//
// TEST_DATABASE_URL が無ければ skip する（この package の他の DB 検査と同じ）。
// **skip は「通った」ではない。** CI の DB 付きジョブでは実行され、そこが
// 判定になる。ローカルで緑を見ても、DB 無しなら何も確かめていない。

func TestWatchdogStatusIsRecordedAndCounted(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	ok := seedWatchdogAgent(t, db, "wd-ok")
	failing := seedWatchdogAgent(t, db, "wd-failing")
	silent := seedWatchdogAgent(t, db, "wd-silent") // 一度も報告しない古いエージェント

	if err := s.UpsertWatchdogStatus(ctx, ok, store.WatchdogStatus{
		Version: "1.4.12", SHA256: "aaaa",
	}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour)
	if err := s.UpsertWatchdogStatus(ctx, failing, store.WatchdogStatus{
		Version: "1.4.12", SHA256: "bbbb",
		Error: "自己検査に失敗しました", ErrorSHA256: "cccc", ErrorAt: &at,
	}); err != nil {
		t.Fatal(err)
	}

	sum, err := s.WatchdogUpdateSummary(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Failing != 1 {
		t.Errorf("失敗している端末数が違います: %d", sum.Failing)
	}
	// **silent を成功と混ぜないこと。** 報告してこない端末を「問題なし」に
	// 数えると、配れていないことが成功に見える。
	if sum.Silent < 1 {
		t.Errorf("報告の無い端末を数えていません: silent=%d", sum.Silent)
	}
	if len(sum.Failures) != 1 || sum.Failures[0].AgentID != failing {
		t.Fatalf("失敗している端末の一覧が違います: %+v", sum.Failures)
	}
	if sum.Failures[0].Error != "自己検査に失敗しました" {
		t.Errorf("理由が保存されていません: %q", sum.Failures[0].Error)
	}
	_ = silent
}

// **直った端末は失敗一覧から消えること。**
// 消えないと「直したことが分からない」。
func TestRecoveredAgentLeavesTheFailureList(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := seedWatchdogAgent(t, db, "wd-recovered")
	if err := s.UpsertWatchdogStatus(ctx, id, store.WatchdogStatus{
		SHA256: "bbbb", Error: "据えられません",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertWatchdogStatus(ctx, id, store.WatchdogStatus{SHA256: "cccc"}); err != nil {
		t.Fatal(err)
	}

	sum, err := s.WatchdogUpdateSummary(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range sum.Failures {
		if f.AgentID == id {
			t.Fatalf("直った端末が失敗一覧に残っています: %+v", f)
		}
	}
}

// seedWatchdogAgent は最小の agents 行を作る。**いま連絡がある端末**として置く
// （last_seen を入れないと、集計では「とうに居ない登録」として扱われる）。
func seedWatchdogAgent(t *testing.T, db *store.DB, hostname string) string {
	t.Helper()
	return seedWatchdogAgentSeen(t, db, hostname, time.Now().UTC())
}

// seedWatchdogAgentSeen は最後の連絡時刻を指定して agents 行を作る。
// lastSeen がゼロ値なら last_seen は NULL（一度も連絡が無い登録）。
func seedWatchdogAgentSeen(t *testing.T, db *store.DB, hostname string, lastSeen time.Time) string {
	t.Helper()
	id := uuid.NewString()
	var seen any
	if !lastSeen.IsZero() {
		seen = lastSeen
	}
	_, err := db.Pool().Exec(context.Background(),
		`INSERT INTO agents (id, hostname, os_type, status, last_seen)
		 VALUES ($1::uuid, $2, 'linux', 'online', $3)`,
		id, hostname, seen)
	if err != nil {
		t.Fatalf("agents の seed に失敗: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id)
	})
	return id
}

// ─── silent の足切り ──────────────────────────────────────────────
//
// silent が答えるのは「**手で入れ替えれば更新が届くようになる端末は何台か**」。
// とうに居ない登録を混ぜると、その数は永久に減らない。

// **無沙汰の長い登録を silent に数えないこと。**
func TestLongGoneAgentIsNotCountedAsSilent(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	live := seedWatchdogAgentSeen(t, db, "wd-live", time.Now().UTC().Add(-time.Hour))
	gone := seedWatchdogAgentSeen(t, db, "wd-gone",
		time.Now().UTC().Add(-store.WatchdogStaleAfter-24*time.Hour))

	before, err := s.WatchdogUpdateSummary(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}

	// live 側だけが silent（どちらも一度も報告していない）。
	if err := s.UpsertWatchdogStatus(ctx, live, store.WatchdogStatus{SHA256: "aaaa"}); err != nil {
		t.Fatal(err)
	}
	after, err := s.WatchdogUpdateSummary(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.Silent != before.Silent-1 {
		t.Errorf("報告した端末の分だけ silent が減っていません: %d → %d", before.Silent, after.Silent)
	}
	_ = gone
}

// **足切りした分を黙って捨てないこと。**
//
// 落とした数が見えないと、**数が減ったことが進捗に見える**。
// Total = Reporting + Silent + Stale が常に成り立つ。
func TestStaleAgentsAreCountedSeparatelyNotDropped(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	before, err := s.WatchdogUpdateSummary(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	seedWatchdogAgentSeen(t, db, "wd-stale-1",
		time.Now().UTC().Add(-store.WatchdogStaleAfter-time.Hour))
	seedWatchdogAgentSeen(t, db, "wd-never", time.Time{}) // 一度も連絡が無い

	after, err := s.WatchdogUpdateSummary(ctx, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.Stale != before.Stale+2 {
		t.Errorf("無沙汰の端末を数えていません: %d → %d", before.Stale, after.Stale)
	}
	if after.Silent != before.Silent {
		t.Errorf("無沙汰の端末が silent に混ざっています: %d → %d", before.Silent, after.Silent)
	}
	if after.Total != after.Reporting+after.Silent+after.Stale {
		t.Errorf("合計が合いません: total=%d reporting=%d silent=%d stale=%d",
			after.Total, after.Reporting, after.Silent, after.Stale)
	}
}

// **失敗は足切りしないこと。**
//
// 据え付けに失敗した端末が**その失敗のせいで**連絡を絶つ経路が実在する
// （設計メモ §9-C: 自己検査を通る壊れた実体を据えると 5 秒で端末に何も
// 残らない）。無沙汰を理由に落とすと、いちばん重い失敗がいちばん先に
// 見えなくなる。
func TestFailureFromALongGoneAgentIsStillListed(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	gone := time.Now().UTC().Add(-store.WatchdogStaleAfter - 48*time.Hour)
	id := seedWatchdogAgentSeen(t, db, "wd-died-after-install", gone)
	if err := s.UpsertWatchdogStatus(ctx, id, store.WatchdogStatus{
		SHA256: "dddd", Error: "据え付け後に起動しませんでした",
	}); err != nil {
		t.Fatal(err)
	}
	// 報告が来ると last_seen は変わらない（報告は watchdog_status_at を動かす）。
	if _, err := db.Pool().Exec(ctx,
		`UPDATE agents SET last_seen = $2 WHERE id = $1::uuid`, id, gone); err != nil {
		t.Fatal(err)
	}

	sum, err := s.WatchdogUpdateSummary(ctx, 50, nil)
	if err != nil {
		t.Fatal(err)
	}
	var found *store.WatchdogUpdateFailure
	for i := range sum.Failures {
		if sum.Failures[i].AgentID == id {
			found = &sum.Failures[i]
		}
	}
	if found == nil {
		t.Fatal("連絡の絶えた端末の失敗が一覧から消えています。これがいちばん重い形です")
	}
	// 最後の連絡を一緒に返すこと（「失敗の直後に落ちた」を見分けるため）。
	if found.LastSeen == nil {
		t.Error("最後の連絡時刻を返していません。オフラインになった理由が失敗かどうか分かりません")
	}
}

// ─── 監督者の居ない端末 ──────────────────────────────────────────────
//
// 2026-09-29、RHEL 機: ウォッチドッグの居ない端末が更新を適用して終了し、
// 約 3 時間テレメトリが途絶えた。エージェントは以後、監督されていなければ
// 適用せず、その事実を watchdog-status へ UnsupervisedPrefix で始まる文言で送る。
//
// **Failing に混ぜないこと。** 画面はそれを「据え付けに失敗」と描く。据える者が
// いないのと、据えて失敗したのは、直し方が違う（前者はウォッチドッグ付きで
// 入れ直す）。
func TestUnsupervisedAgentsAreCountedApartFromFailures(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	before, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}

	lone := seedWatchdogAgent(t, db, "wd-unsupervised")
	if err := s.UpsertWatchdogStatus(ctx, lone, store.WatchdogStatus{
		Error: store.UnsupervisedPrefix + "。エージェントの自動更新は適用されません（版 1.4.20 の適用を保留中）: 親 /usr/lib/systemd/systemd (PID 1) はウォッチドッグではない",
	}); err != nil {
		t.Fatal(err)
	}

	after, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.Unsupervised != before.Unsupervised+1 {
		t.Errorf("監督者の居ない端末を数えていません: %d → %d", before.Unsupervised, after.Unsupervised)
	}
	if after.Failing != before.Failing {
		t.Errorf("監督者の居ない端末を据え付けの失敗に数えています: %d → %d", before.Failing, after.Failing)
	}
	for _, f := range after.Failures {
		if f.AgentID == lone {
			t.Error("監督者の居ない端末が据え付けの失敗の一覧に出ています")
		}
	}
	found := false
	for _, f := range after.UnsupervisedAgents {
		if f.AgentID == lone {
			found = true
			if f.LastSeen == nil {
				t.Error("最後の連絡時刻がありません（途絶えた端末を見分けられません）")
			}
		}
	}
	if !found {
		t.Errorf("監督者の居ない端末の一覧に出ていません: %+v", after.UnsupervisedAgents)
	}

	// ウォッチドッグを入れ直すと、正常な報告で消える。
	if err := s.UpsertWatchdogStatus(ctx, lone, store.WatchdogStatus{Version: "1.4.20", SHA256: "dddd"}); err != nil {
		t.Fatal(err)
	}
	fixed, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Unsupervised != before.Unsupervised {
		t.Errorf("ウォッチドッグの報告が来ても監督者なしのままです: %d", fixed.Unsupervised)
	}
}

// ─── パッケージ管理下の端末（台帳 P1-13）────────────────────────────
//
// deb / rpm で入れた端末は自己更新せず（入れ替え先に書けない）、その事実を
// PackageManagedPrefix で始まる文言で送る。**Failing にも Unsupervised にも混ぜない。**
// 直し方が違う（apt / yum でパッケージを更新する）。
func TestPackageManagedAgentsAreCountedApart(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	before, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	pkg := seedWatchdogAgent(t, db, "wd-package-managed")
	if err := s.UpsertWatchdogStatus(ctx, pkg, store.WatchdogStatus{
		Error: store.PackageManagedPrefix + "。自動更新は行わず、パッケージ管理（apt / yum）で更新します（版 1.4.60 はパッケージで入れてください）: deb",
	}); err != nil {
		t.Fatal(err)
	}
	after, err := s.WatchdogUpdateSummary(ctx, 500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.PackageManaged != before.PackageManaged+1 {
		t.Errorf("パッケージ管理下の端末を数えていません: %d → %d", before.PackageManaged, after.PackageManaged)
	}
	if after.Failing != before.Failing || after.Unsupervised != before.Unsupervised {
		t.Errorf("パッケージ管理下を失敗か監督者なしに数えています: failing %d → %d, unsupervised %d → %d",
			before.Failing, after.Failing, before.Unsupervised, after.Unsupervised)
	}
	found := false
	for _, f := range after.PackageManagedAgents {
		if f.AgentID == pkg {
			found = true
		}
	}
	for _, f := range append(after.Failures, after.UnsupervisedAgents...) {
		if f.AgentID == pkg {
			t.Error("パッケージ管理下の端末が失敗か監督者なしの一覧に出ています")
		}
	}
	if !found {
		t.Errorf("パッケージ管理下の端末の一覧に出ていません: %+v", after.PackageManagedAgents)
	}
}
