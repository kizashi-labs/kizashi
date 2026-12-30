package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"
)

// CPE 照合の「何を NVD に問い合わせるか」と「結果をどう残すか」を実 DB で通す。
//
// 問い合わせの組み立て（queryNVD・cpeQueryString）は cpe_sync_test.go と
// cpe_match_test.go が見ている。ここが見るのは: 退役した端末の在庫を引かない
// こと、引いて新しいものを引き直さないこと、14 日を過ぎたものは引き直すこと、
// 名前や版を正規化できない在庫を当てずっぽうで引かないこと、同じ (製品, 版) を
// 1 回にまとめること、「影響なし（空配列）」を未照会と区別して残すこと
// （2026-12-07 まで pendingTargets・knownFresh・saveMatch は CI で 1 行も
// 実行されていなかった。cpe_sync.go は 23.6%）。

func TestCPEMatcherPendingTargetsAndSaveMatch(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	for _, tbl := range []string{"cpe_matches", "endpoint_software"} {
		var ok bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.'||$1) IS NOT NULL`, tbl).Scan(&ok); err != nil || !ok {
			t.Skipf("%s がありません: %v", tbl, err)
		}
	}

	b := make([]byte, 4)
	_, _ = rand.Read(b)
	p := "p21cpe" + hex.EncodeToString(b) // NormalizeProduct は小文字にするので最初から小文字
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM cpe_matches WHERE product LIKE $1`, p+"%")
		_, _ = pool.Exec(bg, `DELETE FROM endpoint_software WHERE name LIKE $1`, "%"+p+"%")
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE hostname LIKE $1`, p+"%")
	})

	agent := func(host, status string) string {
		var id string
		if err := pool.QueryRow(ctx, `
			INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at)
			VALUES ($1, 'linux', $2, NOW(), NOW()) RETURNING id::text`, host, status).Scan(&id); err != nil {
			t.Fatalf("端末を作れません: %v", err)
		}
		return id
	}
	live, live2, gone := agent(p+"-live", "online"), agent(p+"-live2", "offline"), agent(p+"-gone", "deleted")
	soft := func(agentID, name, version string) {
		if _, err := pool.Exec(ctx, `
			INSERT INTO endpoint_software (tenant_id, agent_id, name, version)
			SELECT tenant_id, id, $2, $3 FROM agents WHERE id = $1::uuid`,
			agentID, name, version); err != nil {
			t.Fatalf("在庫を作れません: %v", err)
		}
	}
	soft(live, p+"-openssl", "3.0.2")
	soft(live2, p+"-openssl", "3.0.2")                 // 2 台に同じもの → 1 件にまとめる
	soft(live, p+"-libxml2", "2.9.13+dfsg-1ubuntu0.3") // ディストリの版
	soft(live, p+"-fresh", "1.0")                      // 引いて新しい
	soft(live, p+"-stale", "1.0")                      // 引いて 14 日を過ぎた
	soft(gone, p+"-retired", "9.9")                    // 退役した端末だけが持つ
	soft(live, p+"-noversion", "")                     // 版が空（SQL で落とす）
	soft(live, "("+p+"-paren)", "1.0")                 // 括弧書きだけの名前は正規化すると空になる

	m := NewCPEMatcher(pool)
	if err := m.saveMatch(ctx, softwareTarget{Product: p + "-fresh", Version: "1.0", Confidence: MatchExact}, cpeJudgement{}); err != nil {
		t.Fatalf("saveMatch: %v", err)
	}
	if err := m.saveMatch(ctx, softwareTarget{Product: p + "-stale", Version: "1.0", Confidence: MatchExact}, cpeJudgement{CVEIDs: []string{"CVE-9999-00000001"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE cpe_matches SET queried_at = $2 WHERE product = $1`,
		p+"-stale", time.Now().Add(-cpeRefreshAfter-time.Hour)); err != nil {
		t.Fatal(err)
	}

	// 「影響なし」は空配列で残る（nil を NULL にすると未照会と区別できない）。
	var ids []string
	if err := pool.QueryRow(ctx, `SELECT cve_ids FROM cpe_matches WHERE product = $1`, p+"-fresh").Scan(&ids); err != nil || ids == nil || len(ids) != 0 {
		t.Errorf("影響なしの結果: %v, %v（want 空配列）", ids, err)
	}

	targets, skipped, err := m.pendingTargets(ctx)
	if err != nil {
		t.Fatalf("pendingTargets: %v", err)
	}
	mine := map[string]softwareTarget{}
	for _, tg := range targets {
		if len(tg.Product) >= len(p) && tg.Product[:len(p)] == p {
			if _, dup := mine[tg.Product]; dup {
				t.Errorf("同じ製品が 2 回並んだ: %s", tg.Product)
			}
			mine[tg.Product] = tg
		}
	}
	want := map[string]softwareTarget{
		p + "-openssl": {Product: p + "-openssl", Version: "3.0.2", Confidence: MatchExact},
		p + "-libxml2": {Product: p + "-libxml2", Version: "2.9.13", Confidence: MatchUpstreamDistro},
		p + "-stale":   {Product: p + "-stale", Version: "1.0", Confidence: MatchExact},
	}
	for k, w := range want {
		if got, ok := mine[k]; !ok || got != w {
			t.Errorf("%s: %+v（ok=%v）want %+v", k, got, ok, w)
		}
	}
	for _, not := range []string{p + "-fresh", p + "-retired", p + "-noversion"} {
		if _, ok := mine[not]; ok {
			t.Errorf("%s が照会対象に入った", not)
		}
	}
	if len(mine) != len(want) {
		t.Errorf("照会対象（この試験の分）: %v", mine)
	}
	if skipped < 1 {
		t.Errorf("正規化できない在庫（括弧書きだけの名前）を除外として数えていない: skipped=%d", skipped)
	}

	// 照会し直した結果で上書きし、日時も進める。
	if err := m.saveMatch(ctx, softwareTarget{Product: p + "-stale", Version: "1.0", Confidence: MatchUpstreamDistro}, cpeJudgement{CVEIDs: []string{"CVE-9999-00000002"}}); err != nil {
		t.Fatal(err)
	}
	var conf string
	var fresh bool
	if err := pool.QueryRow(ctx, `SELECT cve_ids, confidence, queried_at > NOW() - INTERVAL '1 minute' FROM cpe_matches WHERE product = $1`,
		p+"-stale").Scan(&ids, &conf, &fresh); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != "CVE-9999-00000002" || conf != string(MatchUpstreamDistro) || !fresh {
		t.Errorf("上書き後: ids=%v confidence=%s 新しい=%v", ids, conf, fresh)
	}
}

// NVD_LOOKUP_ENABLED=false なら DB にも触れずに戻る（pool が nil でも落ちない）。
func TestCPEMatcherSyncKillSwitchTouchesNothing(t *testing.T) {
	t.Setenv("NVD_LOOKUP_ENABLED", "false")
	NewCPEMatcher(nil).sync(context.Background())
}
