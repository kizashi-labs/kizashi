//go:build integration

package scheduler

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// recreationTestPool は `TEST_DATABASE_URL`、無ければ `DATABASE_URL` を使う。
//
// ★**既存の `schedulerTestPool` は `TEST_DATABASE_URL` だけを見る。** CI の
// integration ステップが渡すのは `DATABASE_URL` なので、**仮にこのパッケージを
// CI の対象に足しても、既存のテストは skip される**。「走っていない」を
// 「緑」と読まないために、こちらは両方を見る。
func recreationTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = os.Getenv("DATABASE_URL")
	}
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL / DATABASE_URL 未設定 — DB 統合テストをスキップします")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), dbURL)
	if err != nil {
		t.Fatalf("DB接続に失敗: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// seedHealthyAgent は「健全な端末」を 1 台作る（ハートビート新着・CPU/メモリ低い）。
//
// ★**相関（`ag.id = a.agent_id`）を切った壊れ方を鳴らすために要る。**
// （このヘルパーは製品のロジックを写していない —— 端末の行を 1 つ入れるだけ。
// 「再現」という語は `TestNoNewLogicIsReproducedInTests` の目印なので使わない。）
// 自動解消の `EXISTS` が相関を失うと「**どこかに**健全な端末が居れば閉じる」に
// なるが、健全な端末が 1 台も居ない DB では `EXISTS` が偽のままなので、
// **試験は壊れ方を見ない**（変異 19 が緑のまま生き残った）。他人の健全さで
// 閉じる、を鳴らすには健全な端末が同時に居る必要がある。
func seedHealthyAgent(t *testing.T, pool *pgxpool.Pool, hostname string) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(),
		`INSERT INTO agents (hostname, os_type, status, last_seen, metrics_updated_at,
		                     cpu_usage, memory_usage_mb, total_memory_mb)
		 VALUES ($1, 'linux', 'online', NOW(), NOW(), 5.0, 100, 1000)
		 RETURNING id::text`, hostname).Scan(&id); err != nil {
		t.Fatalf("健全な端末を作れません: %v", err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE agent_id = $1::uuid`, id)
		_, _ = pool.Exec(ctx, `DELETE FROM agents WHERE id = $1::uuid`, id)
	})
	return id
}

func countAlertsByTitle(t *testing.T, pool *pgxpool.Pool, agentID, title string) (total, active int) {
	t.Helper()
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*), count(*) FILTER (WHERE status IN ('open','investigating'))
		   FROM alerts WHERE agent_id = $1::uuid AND title = $2`,
		agentID, title).Scan(&total, &active); err != nil {
		t.Fatalf("件数を読めません: %v", err)
	}
	return
}

func seedBusyAgent(t *testing.T, pool *pgxpool.Pool, hostname string) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(),
		`INSERT INTO agents (hostname, os_type, status, last_seen, metrics_updated_at,
		                     cpu_usage, memory_usage_mb, total_memory_mb)
		 VALUES ($1, 'linux', 'online', NOW(), NOW(), 95.0, 900, 1000)
		 RETURNING id::text`, hostname).Scan(&id); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE agent_id = $1::uuid`, id)
		_, _ = pool.Exec(ctx, `DELETE FROM endpoint_encryption WHERE agent_id = $1::uuid`, id)
		_, _ = pool.Exec(ctx, `DELETE FROM hardening_assessments WHERE agent_id = $1::uuid`, id)
		_, _ = pool.Exec(ctx, `DELETE FROM agents WHERE id = $1::uuid`, id)
	})
	return id
}

// **これが本題のゲート。** 同じ条件が続いているあいだ、行は 1 本しか立たない。
//
// 以前は時間窓だけを見ていたので、窓を過ぎるたびに新しい行が立った
// （実測 2026-11-19: 1 端末 1 題で open 632 件）。ここでは窓を過ぎた状態を
// **実際に作って**（`created_at` を 2 日前にする）、それでも増えないことを測る。
func TestComplianceAlerterDoesNotRecreateWhileStillOpen(t *testing.T) {
	pool := recreationTestPool(t)
	ctx := context.Background()
	host := fmt.Sprintf("recreate-%d", time.Now().UnixNano())
	id := seedBusyAgent(t, pool, host)

	a := NewComplianceAlerter(pool, nil)
	issue := complianceIssue{agentID: id, hostname: host, kind: "encryption", description: "テスト"}
	title := a.titleFor(issue)

	a.maybeCreateAlert(ctx, issue)
	total, active := countAlertsByTitle(t, pool, id, title)
	if total != 1 || active != 1 {
		t.Fatalf("1 本目: total=%d active=%d（1/1 を期待）", total, active)
	}

	// 24 時間の窓を外へ押し出す。**旧実装はここで 2 本目を作った。**
	if _, err := pool.Exec(ctx,
		`UPDATE alerts SET created_at = NOW() - INTERVAL '2 days' WHERE agent_id = $1::uuid`, id); err != nil {
		t.Fatalf("created_at を動かせません: %v", err)
	}

	a.maybeCreateAlert(ctx, issue)
	total, active = countAlertsByTitle(t, pool, id, title)
	if total != 1 {
		t.Errorf("窓の外でも行が増えました: total=%d（1 を期待）。"+
			"**直らない設定が続いた日数ぶん open が積み上がります**", total)
	}
	if active != 1 {
		t.Errorf("開いている件数が %d です（1 を期待）", active)
	}

	// 触った証拠として updated_at が created_at より新しいこと。
	var fresher bool
	if err := pool.QueryRow(ctx,
		`SELECT updated_at > created_at FROM alerts WHERE agent_id = $1::uuid`, id).Scan(&fresher); err != nil {
		t.Fatalf("updated_at を読めません: %v", err)
	}
	if !fresher {
		t.Error("`updated_at` が進んでいません。**「いつまで続いているか」が分からなくなります**")
	}
}

// **閉じた後は、もう一度立つ。** 作り直しを止めたことで「一度閉じたら
// 二度と鳴らない」になっていないことを測る。
func TestComplianceAlerterRaisesAgainAfterTheAlertIsClosed(t *testing.T) {
	pool := recreationTestPool(t)
	ctx := context.Background()
	host := fmt.Sprintf("reraise-%d", time.Now().UnixNano())
	id := seedBusyAgent(t, pool, host)

	a := NewComplianceAlerter(pool, nil)
	issue := complianceIssue{agentID: id, hostname: host, kind: "hardening", description: "テスト"}
	title := a.titleFor(issue)

	a.maybeCreateAlert(ctx, issue)
	// 人が閉じ、24 時間の間引きの外へ出す。
	if _, err := pool.Exec(ctx,
		`UPDATE alerts SET status='resolved', created_at = NOW() - INTERVAL '2 days'
		  WHERE agent_id = $1::uuid`, id); err != nil {
		t.Fatalf("閉じられません: %v", err)
	}

	a.maybeCreateAlert(ctx, issue)
	total, active := countAlertsByTitle(t, pool, id, title)
	if total != 2 || active != 1 {
		t.Errorf("閉じた後に鳴き直しませんでした: total=%d active=%d（2/1 を期待）。"+
			"**一度閉じたら二度と鳴らない、は作り直しより悪いです**", total, active)
	}
}

// **是正を確かめたときだけ閉じる。** 報告が消えただけでは閉じない。
func TestComplianceResolveOnlyOnPositiveEvidence(t *testing.T) {
	pool := recreationTestPool(t)
	ctx := context.Background()
	host := fmt.Sprintf("resolve-%d", time.Now().UnixNano())
	id := seedBusyAgent(t, pool, host)

	a := NewComplianceAlerter(pool, nil)
	issue := complianceIssue{agentID: id, hostname: host, kind: "encryption", description: "テスト"}
	title := a.titleFor(issue)
	a.maybeCreateAlert(ctx, issue)

	// ① 報告が 1 件も無い（＝不明）。閉じてはいけない。
	a.resolveFixedPosture(ctx)
	if _, active := countAlertsByTitle(t, pool, id, title); active != 1 {
		t.Errorf("報告が無い状態で閉じました（active=%d、1 を期待）。"+
			"**行が無いのは「不明」であって「暗号化済み」ではありません**", active)
	}

	// ② 暗号化が無効のまま報告されている。閉じてはいけない。
	if _, err := pool.Exec(ctx,
		`INSERT INTO endpoint_encryption (agent_id, encrypted, method)
		 VALUES ($1::uuid, FALSE, 'luks')`, id); err != nil {
		t.Fatalf("endpoint_encryption を作れません: %v", err)
	}
	a.resolveFixedPosture(ctx)
	if _, active := countAlertsByTitle(t, pool, id, title); active != 1 {
		t.Errorf("無効のままなのに閉じました（active=%d、1 を期待）", active)
	}

	// ③ 暗号化済みと報告された。ここで初めて閉じる。
	if _, err := pool.Exec(ctx,
		`UPDATE endpoint_encryption SET encrypted = TRUE WHERE agent_id = $1::uuid`, id); err != nil {
		t.Fatalf("更新できません: %v", err)
	}
	a.resolveFixedPosture(ctx)
	total, active := countAlertsByTitle(t, pool, id, title)
	if active != 0 {
		t.Errorf("是正されたのに開いたままです（active=%d、0 を期待）", active)
	}
	if total != 1 {
		t.Errorf("行が消えました（total=%d、1 を期待）。**閉じるのは status だけ**", total)
	}
	var status string
	if err := pool.QueryRow(ctx,
		`SELECT status FROM alerts WHERE agent_id = $1::uuid`, id).Scan(&status); err != nil {
		t.Fatalf("status を読めません: %v", err)
	}
	if status != "auto_resolved" {
		t.Errorf("status が %q です（auto_resolved を期待）。"+
			"**人が閉じたものと区別できなくなります**", status)
	}
}

// **ハードニングは最新の 1 件で判定する。** 過去に合格があっても、
// 直近が閾値未満なら閉じない。
func TestHardeningResolveUsesTheLatestAssessmentOnly(t *testing.T) {
	pool := recreationTestPool(t)
	ctx := context.Background()
	host := fmt.Sprintf("harden-%d", time.Now().UnixNano())
	id := seedBusyAgent(t, pool, host)

	a := NewComplianceAlerter(pool, nil)
	issue := complianceIssue{agentID: id, hostname: host, kind: "hardening", description: "テスト"}
	title := a.titleFor(issue)
	a.maybeCreateAlert(ctx, issue)

	// 古い合格（80）＋新しい不合格（40）。閉じてはいけない。
	for _, row := range []struct {
		score float64
		ago   string
	}{{80, "7 days"}, {40, "1 hour"}} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO hardening_assessments (agent_id, status, score, passed_checks, failed_checks, assessed_at)
			 VALUES ($1::uuid, 'completed', $2, 1, 1, NOW() - $3::INTERVAL)`,
			id, row.score, row.ago); err != nil {
			t.Fatalf("評定を作れません: %v", err)
		}
	}
	a.resolveFixedPosture(ctx)
	if _, active := countAlertsByTitle(t, pool, id, title); active != 1 {
		t.Errorf("直近が不合格なのに閉じました（active=%d、1 を期待）。"+
			"**悪化した端末の警告が消えます**", active)
	}

	// 新しい合格を足す。ここで閉じる。
	if _, err := pool.Exec(ctx,
		`INSERT INTO hardening_assessments (agent_id, status, score, passed_checks, failed_checks, assessed_at)
		 VALUES ($1::uuid, 'completed', 95, 19, 1, NOW())`, id); err != nil {
		t.Fatalf("評定を作れません: %v", err)
	}
	a.resolveFixedPosture(ctx)
	if _, active := countAlertsByTitle(t, pool, id, title); active != 0 {
		t.Errorf("是正されたのに開いたままです（active=%d、0 を期待）", active)
	}
}

// **ヘルス側も同じ。** リソース警告が、続いているあいだ 1 本しか立たない。
func TestHealthAlerterDoesNotRecreateWhileStillOpen(t *testing.T) {
	pool := recreationTestPool(t)
	ctx := context.Background()
	host := fmt.Sprintf("health-%d", time.Now().UnixNano())
	id := seedBusyAgent(t, pool, host)

	a := NewAgentHealthAlerter(pool, nil)
	issue := healthIssue{agentID: id, hostname: host, description: "テスト",
		title: "エージェント " + host + " リソース警告", dedupFor: dedupWindow}

	a.maybeCreateAlert(ctx, issue)
	if total, _ := countAlertsByTitle(t, pool, id, issue.title); total != 1 {
		t.Fatalf("1 本目が %d 件です", total)
	}
	// 1 時間の窓の外へ。
	if _, err := pool.Exec(ctx,
		`UPDATE alerts SET created_at = NOW() - INTERVAL '3 hours' WHERE agent_id = $1::uuid`, id); err != nil {
		t.Fatalf("created_at を動かせません: %v", err)
	}
	a.maybeCreateAlert(ctx, issue)
	if total, _ := countAlertsByTitle(t, pool, id, issue.title); total != 1 {
		t.Errorf("窓の外で行が増えました: total=%d（1 を期待）", total)
	}
}

// **ヘルスの自動解消を実 DB で走らせる。**
//
// ★この 2 つの SQL は `EXISTS (…)` の断片として渡すので、**`TestEverySelectAgreesWithTheSchema`
// は拾わない**（標準の SELECT として始まらないため）。拾わせるために
// `SELECT 1 FROM agents ag …` の形にすると、今度は相関の別名 `a` が無いので
// 契約テストが実行できず `42P01` で落ちる —— **どちらの形でも契約テストでは
// 検査できない。** なので、ここで実際に実行する。
func TestHealthResolveRunsAgainstTheRealSchema(t *testing.T) {
	pool := recreationTestPool(t)
	ctx := context.Background()
	host := fmt.Sprintf("hresolve-%d", time.Now().UnixNano())
	id := seedBusyAgent(t, pool, host) // CPU 95% / メモリ 90% で作られる

	// **健全な端末を同席させる。** 相関を切ると「どこかに健全な端末が居れば
	// 閉じる」になるので、この 1 台が居ないと壊れ方が鳴らない。
	seedHealthyAgent(t, pool, host+"-healthy")

	a := NewAgentHealthAlerter(pool, nil)
	// ★**題名は定数から組む。** 手書きすると実装とずれる —— 最初は
	// `" ハートビート未着"` と書いて、実際の `staleTitleSuffix` が
	// `" ヘルス警告"` だったので「閉じない」と出た（実装は正しかった）。
	resTitle := "エージェント " + host + store.AgentHealthResourceTitleSuffix
	staleTitle := "エージェント " + host + staleTitleSuffix
	for _, title := range []string{resTitle, staleTitle} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO alerts (agent_id, title, description, severity, status, source)
			 VALUES ($1::uuid, $2, 'テスト', 5, 'open', 'agent_health')`, id, title); err != nil {
			t.Fatalf("警告を作れません: %v", err)
		}
	}

	// ① まだ CPU/メモリが高い。閉じてはいけない。
	a.resolveRecoveredResourceAlerts(ctx)
	if _, active := countAlertsByTitle(t, pool, id, resTitle); active != 1 {
		t.Errorf("CPU が高いままなのに閉じました（active=%d、1 を期待）", active)
	}

	// ② CPU/メモリが下がった。ここで閉じる。
	if _, err := pool.Exec(ctx,
		`UPDATE agents SET cpu_usage = 10, memory_usage_mb = 100, metrics_updated_at = NOW()
		  WHERE id = $1::uuid`, id); err != nil {
		t.Fatalf("メトリクスを下げられません: %v", err)
	}
	a.resolveRecoveredResourceAlerts(ctx)
	if _, active := countAlertsByTitle(t, pool, id, resTitle); active != 0 {
		t.Errorf("下がったのに開いたままです（active=%d、0 を期待）。"+
			"**SQL が実行できていない可能性があります**", active)
	}

	// ③ ハートビートは新しいので、こちらは閉じる。
	a.resolveRecoveredStaleAlerts(ctx)
	if _, active := countAlertsByTitle(t, pool, id, staleTitle); active != 0 {
		t.Errorf("ハートビートが届いているのに開いたままです（active=%d、0 を期待）", active)
	}

	// ④ 閉じたものは `auto_resolved`（人が閉じたものと区別する）。
	var autoResolved int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM alerts WHERE agent_id = $1::uuid AND status = 'auto_resolved'`,
		id).Scan(&autoResolved); err != nil {
		t.Fatalf("status を読めません: %v", err)
	}
	if autoResolved != 2 {
		t.Errorf("`auto_resolved` が %d 件です（2 を期待）", autoResolved)
	}
}

// **ハートビートが止まったままなら閉じない。**
func TestStaleResolveKeepsSilentAgentsOpen(t *testing.T) {
	pool := recreationTestPool(t)
	ctx := context.Background()
	host := fmt.Sprintf("hsilent-%d", time.Now().UnixNano())
	id := seedBusyAgent(t, pool, host)

	// 健全な端末を同席させる（相関を切った壊れ方を鳴らすため）。
	seedHealthyAgent(t, pool, host+"-healthy")

	staleTitle := "エージェント " + host + staleTitleSuffix
	if _, err := pool.Exec(ctx,
		`INSERT INTO alerts (agent_id, title, description, severity, status, source)
		 VALUES ($1::uuid, $2, 'テスト', 5, 'open', 'agent_health')`, id, staleTitle); err != nil {
		t.Fatalf("警告を作れません: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW() - INTERVAL '2 hours' WHERE id = $1::uuid`, id); err != nil {
		t.Fatalf("last_seen を動かせません: %v", err)
	}

	NewAgentHealthAlerter(pool, nil).resolveRecoveredStaleAlerts(ctx)
	if _, active := countAlertsByTitle(t, pool, id, staleTitle); active != 1 {
		t.Errorf("止まったままなのに閉じました（active=%d、1 を期待）。"+
			"**直っていない端末の警告が画面から消えます**", active)
	}
}
