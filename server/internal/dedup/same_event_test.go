package dedup

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// seedEventAlert inserts one open alert carrying eventID in event_ids.
func seedEventAlert(t *testing.T, pool *pgxpool.Pool, agentID, title string, severity int,
	technique, eventID string, ageSeconds int) string {
	t.Helper()
	return seedEventAlertFrom(t, pool, agentID, "test", title, severity, technique, eventID, ageSeconds)
}

func seedEventAlertFrom(t *testing.T, pool *pgxpool.Pool, agentID, source, title string, severity int,
	technique, eventID string, ageSeconds int) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(), `
		INSERT INTO alerts (agent_id, severity, title, description, status, source,
		                    mitre_technique, event_ids, created_at)
		VALUES ($1::uuid, $2, $3, 'seeded', 'open', $7, NULLIF($4,''),
		        ARRAY[$5::uuid], NOW() - make_interval(secs => $6))
		RETURNING id::text`, agentID, severity, title, technique, eventID, ageSeconds, source).Scan(&id); err != nil {
		t.Fatalf("seed alert %q: %v", title, err)
	}
	return id
}

// ★1 つのイベントに 5 本のルールが当たると 5 件並んでいた（Windows の
// WmiPrvSE → powershell、2026-10-21）。title も technique も揃わないので
// 既存の 2 つのパスでは束ねられない。**本番と同じ tick() を通して**、
// 1 件に束ねられ、最も重いものが残り、他のルール名が残ることを確かめる。
func TestRulesThatFireOnTheSameEventBecomeOneAlert(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	ctx := context.Background()
	const ev = "8a1d9f4e-0000-4000-8000-000000000001"

	ids := map[string]string{
		"WmiPrvSE Spawned A Process":          seedEventAlert(t, pool, agentID, "[Sigma] WmiPrvSE Spawned A Process", 5, "", ev, 30),
		"WMI Lateral Movement":                seedEventAlert(t, pool, agentID, "[Sigma] Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell", 5, "T1047", ev, 29),
		"WMI Remote Execution":                seedEventAlert(t, pool, agentID, "[Sigma] WMI Remote Execution", 7, "T1047", ev, 28),
		"WMI Spawning Command Shell":          seedEventAlert(t, pool, agentID, "[Sigma] WMI Spawning Command Shell", 8, "T1021.006", ev, 27),
		"WMI Remote Command Execution (late)": seedEventAlert(t, pool, agentID, "[Sigma] WMI Remote Command Execution", 8, "T1021.006", ev, 26),
	}
	// 別のイベントのアラートは束ねない（別の事象）。技法は付けない —— 同じ技法だと
	// technique のパスが 6 分以内のものを設計どおり束ねるので、このパスの確認にならない。
	other := seedEventAlert(t, pool, agentID, "[Sigma] Unrelated Rule On Another Event", 8, "",
		"8a1d9f4e-0000-4000-8000-000000000002", 25)

	d.tick(ctx)

	var open []string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(ARRAY_AGG(id::text), '{}') FROM alerts
		WHERE agent_id=$1::uuid AND status='open' AND $2::uuid = ANY(event_ids)`, agentID, ev).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 {
		t.Fatalf("同じイベントの open アラートが %d 件。1 件に束ねていません", len(open))
	}
	keep := ids["WMI Spawning Command Shell"] // 重大度 8 のうち古いほう
	if open[0] != keep {
		t.Fatalf("残ったのが %s、want 重大度 8 の古い方 %s", open[0], keep)
	}

	var desc string
	var count int
	if err := pool.QueryRow(ctx, `SELECT description, COALESCE(dedup_count,0) FROM alerts WHERE id=$1::uuid`, keep).Scan(&desc, &count); err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"WmiPrvSE Spawned A Process", "WMI Remote Execution", "WMI Remote Command Execution"} {
		if !strings.Contains(desc, rule) {
			t.Fatalf("残した行の説明に %q がありません（他のルールの検知が消えます）: %s", rule, desc)
		}
	}
	// 件数は束ねた行を数え直した値。先に technique のパスが束ねた分も入る。
	if count != 4 {
		t.Fatalf("dedup_count=%d、want 4（5 本鳴って 1 件残した）", count)
	}
	for _, tech := range []string{"T1047", "T1021.006"} {
		if !strings.Contains(desc, tech) {
			t.Fatalf("残した行の説明に技法 %s がありません: %s", tech, desc)
		}
	}
	for name, id := range ids {
		if id == keep {
			continue
		}
		var status, into string
		if err := pool.QueryRow(ctx, `SELECT status, COALESCE(merged_into::text,'') FROM alerts WHERE id=$1::uuid`, id).Scan(&status, &into); err != nil {
			t.Fatal(err)
		}
		if status != "resolved" || into != keep {
			t.Fatalf("%s: status=%s merged_into=%s、want resolved / %s", name, status, into, keep)
		}
	}
	if st, _, _ := alertState(t, pool, other); st != "open" {
		t.Fatalf("別のイベントのアラートまで束ねました（status=%s）", st)
	}
}

// 同じ event_id でも、端末が違えば束ねない（鍵に agent_id を含める）。
// 1 つのタイトルしか無い群も、このパスの仕事ではない（title のパスが扱う）。
func TestTheSameEventPassNeedsDifferentRulesOnOneAgent(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	ctx := context.Background()
	const ev = "8a1d9f4e-0000-4000-8000-000000000003"

	a := seedEventAlert(t, pool, agentID, "[Sigma] Rule A", 5, "", ev, 20)
	d.deduplicateBySameEvent(ctx)
	if st, _, _ := alertState(t, pool, a); st != "open" {
		t.Fatalf("1 件だけの群を閉じました（status=%s）", st)
	}
}

// 同じイベントでも、検知の種類（source）が違えば束ねない。IOC 一致が Sigma の
// アラートに吸収されると、source で絞る分析者から消える（レビューの指摘）。
func TestTheSameEventPassKeepsOtherSourcesApart(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	ctx := context.Background()
	const ev = "8a1d9f4e-0000-4000-8000-000000000004"

	sigmaA := seedEventAlertFrom(t, pool, agentID, "sigma", "[Sigma] Rule A", 8, "", ev, 20)
	sigmaB := seedEventAlertFrom(t, pool, agentID, "sigma", "[Sigma] Rule B", 5, "", ev, 19)
	ioc := seedEventAlertFrom(t, pool, agentID, "ioc", "[IOC] Known bad hash", 7, "", ev, 18)

	d.deduplicateBySameEvent(ctx)

	if st, _, _ := alertState(t, pool, sigmaA); st != "open" {
		t.Fatalf("重大度 8 の Sigma が残っていません（status=%s）", st)
	}
	if st, _, _ := alertState(t, pool, sigmaB); st != "resolved" {
		t.Fatalf("同じ source の Sigma 同士を束ねていません（status=%s）", st)
	}
	if st, _, _ := alertState(t, pool, ioc); st != "open" {
		t.Fatalf("IOC のアラートを Sigma に吸収しました（status=%s）", st)
	}
}

// 遅れて届いた重複を束ね直しても、説明のルール一覧は 1 か所のまま書き換わる。
func TestALateDuplicateRewritesTheRuleListInsteadOfAppending(t *testing.T) {
	d, pool, agentID := dedupFixture(t)
	ctx := context.Background()
	const ev = "8a1d9f4e-0000-4000-8000-000000000005"

	keep := seedEventAlert(t, pool, agentID, "[Sigma] Rule A", 8, "", ev, 30)
	seedEventAlert(t, pool, agentID, "[Sigma] Rule B", 5, "", ev, 29)
	d.deduplicateBySameEvent(ctx)

	seedEventAlert(t, pool, agentID, "[Sigma] Rule C (late)", 3, "", ev, 1)
	d.deduplicateBySameEvent(ctx)

	var desc string
	var count int
	if err := pool.QueryRow(ctx, `SELECT description, COALESCE(dedup_count,0) FROM alerts WHERE id=$1::uuid`, keep).Scan(&desc, &count); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(desc, "同じイベントに当たったルール"); n != 1 {
		t.Fatalf("ルール一覧が %d か所あります（束ね直すたびに増えています）: %s", n, desc)
	}
	if !strings.Contains(desc, "Rule C (late)") {
		t.Fatalf("遅れて届いたルールが一覧にありません: %s", desc)
	}
	if count != 2 {
		t.Fatalf("dedup_count=%d、want 2", count)
	}
}
