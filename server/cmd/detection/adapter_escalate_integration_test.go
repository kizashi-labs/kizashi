//go:build integration

package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/detection"
)

// ★**引き上げの SQL は、ここでしか測れない。**
//
// `internal/detection` の再利用の試験は `IncidentCreator` の替え玉を使うので、
// **替え玉が述語を書き写しているだけ**で、本物の UPDATE は 1 度も走らない。
// Codex のレビュー指摘 (#2002, P2) は本物の経路の話なので、本物を当てる。
//
// 測るのは 3 つ:
//
//	高いときは引き上げる         題名も測り直す
//	等しい／低いときは触らない   `WHERE severity < $3` が効いていること
//	説明欄は置き換えない         IncidentEscalator と StaleIncidentCloser が
//	                             同じ欄に印を書いており、置き換えると消える
func TestEscalateCorrelationIncidentOnlyRaises(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping escalation test")
	}
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	// t.Cleanup（defer ではない）。defer で閉じると後片付けの SQL が
	// 全部 "closed pool" で落ちて捨てられる。
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	cleanup := func() {
		if _, err := pool.Exec(ctx,
			`DELETE FROM incidents WHERE description LIKE 'escalate-test%'`); err != nil {
			t.Errorf("後片付けに失敗しました: %v", err)
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	a := &storeAdapter{pool: pool}

	seed := func(t *testing.T, severity int) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `
			INSERT INTO incidents (title, description, severity, status, tenant_id)
			VALUES ('escalate-seeded', 'escalate-test 既存の印', $1, 'open',
			        '00000000-0000-0000-0000-000000000001')
			RETURNING id::text`, severity).Scan(&id); err != nil {
			t.Fatalf("インシデントを置けません: %v", err)
		}
		return id
	}
	read := func(t *testing.T, id string) (title, desc string, sev int) {
		t.Helper()
		if err := pool.QueryRow(ctx,
			`SELECT title, COALESCE(description,''), severity FROM incidents WHERE id = $1::uuid`,
			id).Scan(&title, &desc, &sev); err != nil {
			t.Fatalf("読み出せません: %v", err)
		}
		return title, desc, sev
	}

	// 構成アラートの最大 8 ＋ 後段（資格情報・横展開）を含む 3 戦術で +1 → 9。
	techs := []detection.TechniqueSignal{{Technique: "T1003.001", MaxSeverity: 8},
		{Technique: "T1021.002", MaxSeverity: 7}, {Technique: "T1055", MaxSeverity: 7}}

	t.Run("低い重大度は引き上げ、題名も測り直す", func(t *testing.T) {
		id := seed(t, 7)
		if err := a.EscalateCorrelationIncident(ctx, id, "no-such-agent", techs, 7); err != nil {
			t.Fatalf("引き上げに失敗: %v", err)
		}
		title, desc, sev := read(t, id)
		if sev != 9 {
			t.Errorf("重大度 %d、want 9。窓を跨いだ多段攻撃が"+
				"「反復アラート」の重大度に据え置かれている", sev)
		}
		if title == "escalate-seeded" {
			t.Error("題名が測り直されていない。重大度だけ上げても、" +
				"一覧に出る文字列が単一技術のままでは読む人に伝わらない")
		}
		// ★**説明欄を置き換えないこと。**
		if !strings.Contains(desc, "escalate-test 既存の印") {
			t.Error("説明欄の既存の内容が消えている。IncidentEscalator と " +
				"StaleIncidentCloser が同じ欄に印を書いているので、" +
				"置き換えるとそれらの記録が失われる")
		}
		if !strings.Contains(desc, "[自動エスカレーション]") {
			t.Error("引き上げた印が説明欄に追記されていない。" +
				"画面の重大度が後から変わるので、理由を追えないと事故と区別がつかない")
		}
	})

	t.Run("等しい重大度では何も変えない", func(t *testing.T) {
		id := seed(t, 9)
		if err := a.EscalateCorrelationIncident(ctx, id, "no-such-agent", techs, 7); err != nil {
			t.Fatalf("引き上げに失敗: %v", err)
		}
		title, desc, sev := read(t, id)
		if sev != 9 || title != "escalate-seeded" || strings.Contains(desc, "[自動エスカレーション]") {
			t.Errorf("等しいのに書き換えました（重大度 %d, 題名 %q）。"+
				"5 分ごとに走るので、毎回追記すると説明欄が印で埋まる", sev, title)
		}
	})

	t.Run("高い重大度は下げない", func(t *testing.T) {
		id := seed(t, 10)
		if err := a.EscalateCorrelationIncident(ctx, id, "no-such-agent", techs, 7); err != nil {
			t.Fatalf("引き上げに失敗: %v", err)
		}
		_, _, sev := read(t, id)
		if sev != 10 {
			t.Errorf("重大度が %d へ下がりました、want 10。"+
				"下げると、一度起きた重大事案がその後の静かな窓で消える", sev)
		}
	})
}
