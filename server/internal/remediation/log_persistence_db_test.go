package remediation

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 組み込みの規則の実行が remediation_logs に残ること（台帳 P5-48、migration 575）。
//
// 176 で rule_id を UUID（remediation_rules への外部キー付き）にしていたので、
// 組み込みの ID（`rem-001-critical-isolate` など、文字列で remediation_rules に行が無い）の
// INSERT は毎回 22P02 で落ち、Warn 1 行で捨てられていた。検証 EC2 では 4 か月間 1 行も
// 残っておらず、2026-12-03 に rem-001 を動かして初めてログで見えた。
//
// persistLog は失敗を返さない（Warn だけ）ので、**書けたかは読み戻して確かめる**しかない。
// migration を当てた DB が要るので、TEST_DATABASE_URL が無ければ飛ばす（CI は渡している）。
func TestBuiltinRuleExecutionsArePersisted(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL が無いので飛ばします（migration を当てた DB が要る）")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("DB に繋がりません: %v", err)
	}
	// defer ではなく t.Cleanup で閉じる。defer は t.Cleanup より先に走るので、
	// 下の行の後片付け（DELETE）が閉じた接続で空振りし、試験の行が DB に残る。
	// t.Cleanup は後に登録したものから走るので、DELETE → Close の順になる。
	t.Cleanup(pool.Close)

	e := NewEngine(pool, nil)

	var builtinIDs []string
	for _, r := range BuiltinRules() {
		builtinIDs = append(builtinIDs, r.ID)
	}
	if len(builtinIDs) == 0 {
		t.Fatal("組み込みの規則が 0 本です")
	}
	// 画面から足した規則の ID（UUID）も同じ列に入ること。
	ids := append(builtinIDs, uuid.NewString())

	written := map[string]string{} // log ID → rule ID
	for _, rid := range ids {
		lid := uuid.NewString()
		written[lid] = rid
		e.persistLog(ctx, ExecutionLog{
			ID:         lid,
			RuleID:     rid,
			RuleName:   "persist probe " + rid,
			TriggerID:  uuid.NewString(),
			AgentID:    uuid.NewString(),
			Status:     "failed",
			ExecutedAt: time.Now().UTC(),
		})
	}
	t.Cleanup(func() {
		for lid := range written {
			_, _ = pool.Exec(context.Background(), `DELETE FROM remediation_logs WHERE id = $1`, lid)
		}
	})

	for lid, rid := range written {
		var got string
		err := pool.QueryRow(ctx, `SELECT rule_id FROM remediation_logs WHERE id = $1`, lid).Scan(&got)
		if err != nil {
			t.Errorf("規則 %q の実行が remediation_logs に残っていません: %v"+
				"（rule_id が UUID 型か外部キー付きのままなら、組み込みの ID は 22P02 で落ちる）", rid, err)
			continue
		}
		if got != rid {
			t.Errorf("rule_id が変わっています: 書いた %q / 読んだ %q", rid, got)
		}
	}

	// 画面が読む経路（fetchLogsFromDB）でも読み戻せること。
	logs, err := e.fetchLogsFromDB(ctx, 500)
	if err != nil {
		t.Fatalf("fetchLogsFromDB: %v", err)
	}
	seen := 0
	for _, l := range logs {
		if _, ok := written[l.ID]; ok {
			seen++
		}
	}
	if seen != len(written) {
		t.Errorf("画面の経路で読めた実行 %d / 書いた %d", seen, len(written))
	}
}
