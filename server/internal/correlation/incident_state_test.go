package correlation

// 開いているインシデントの判断を、メモリではなく DB で決めること。
//
// 以前はメモリだけを見ていたので、api を入れ替えるたびに同じ規則のインシデントを
// 立て直し、分析者が閉じたインシデントにも以後の一致を黙って足していた
// （2026-12-11、検証 EC2 で開いた corr-0xx が 919 件。corr-012 は 10 日で 71 件）。

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// stateFixture はテナント・端末・規則を 1 つずつ用意し、最初のインシデントを DB に書く。
func stateFixture(t *testing.T) (pool *pgxpool.Pool, agent string, rule *CorrelationRule, first *Engine, inc *Incident) {
	t.Helper()
	pool = covPool(t)
	ctx := context.Background()

	tenant := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "corr-state "+tenant[:8], "corr-state-"+tenant[:8]); err != nil {
		t.Fatalf("テナントを作れません: %v", err)
	}
	agent = uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, tenant_id) VALUES ($1, $2, 'linux', 'online', $3)`,
		agent, "corr-state-"+agent[:8], tenant); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM incidents WHERE tenant_id = $1`, tenant)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	rule = makeRule("r-state-"+tenant[:8], []string{"process"}, nil)
	first = NewEngine(pool)
	first.AddRule(rule)
	first.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil)
	inc = first.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil)
	if inc == nil {
		t.Fatal("2 件でインシデントができませんでした")
	}
	// 書き込みは goroutine なので、同じ関数を直に呼んで行を確かめる（ON CONFLICT で 1 行のまま）。
	first.persistIncident(ctx, inc)
	return pool, agent, rule, first, inc
}

func openIncidentsForRule(t *testing.T, pool *pgxpool.Pool, ruleID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM incidents WHERE correlation_rule_id = $1 AND status IN ('open', 'investigating')`,
		ruleID).Scan(&n); err != nil {
		t.Fatalf("インシデントを数えられません: %v", err)
	}
	return n
}

// 入れ替え（新しい Engine）の後も、DB で開いているインシデントに足すこと。
func TestRestartedEngineAppendsToTheOpenIncidentInTheDB(t *testing.T) {
	pool, agent, rule, _, inc := stateFixture(t)
	ctx := context.Background()

	restarted := NewEngine(pool)
	restarted.AddRule(rule)
	restarted.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil)
	if again := restarted.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil); again != nil {
		t.Fatalf("入れ替え後に同じ規則のインシデントを立て直しました（%s、開いているのは %s）", again.ID, inc.ID)
	}
	if n := openIncidentsForRule(t, pool, rule.ID); n != 1 {
		t.Errorf("開いているインシデント = %d 件, want 1", n)
	}
	if got := restarted.localOpenIncident(restarted.incidents[0].TenantID, rule.ID); got == nil || got.ID != inc.ID {
		t.Errorf("足す先 = %+v, want DB で開いている %s", got, inc.ID)
	}
}

// 分析者が DB で閉じたインシデントには足さず、新しく立てること。
func TestClosedIncidentInTheDBIsNotReused(t *testing.T) {
	pool, agent, _, first, inc := stateFixture(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `UPDATE incidents SET status = 'closed' WHERE id = $1::uuid`, inc.ID); err != nil {
		t.Fatalf("インシデントを閉じられません: %v", err)
	}
	// 作ったばかりの控えは「まだ DB に着いていない」とみなすので、時間を戻す。
	inc.CreatedAt = time.Now().UTC().Add(-time.Hour)

	next := first.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil)
	if next == nil {
		t.Fatalf("閉じたインシデント %s に黙って足しました（新しく立てるべき）", inc.ID)
	}
	if next.ID == inc.ID {
		t.Fatalf("閉じたインシデントを返しました")
	}
	if inc.Status != "closed" {
		t.Errorf("メモリの控えの状態 = %q, want closed", inc.Status)
	}
}

// 作った直後（行がまだ DB に着いていない間）は、メモリの控えに足すこと。
func TestJustCreatedIncidentIsReusedBeforeItsRowLands(t *testing.T) {
	pool, agent, _, first, inc := stateFixture(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `DELETE FROM incidents WHERE id = $1::uuid`, inc.ID); err != nil {
		t.Fatalf("行を消せません: %v", err)
	}
	if next := first.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil); next != nil {
		t.Fatalf("書きかけのインシデント %s があるのに、もう 1 件立てました（%s）", inc.ID, next.ID)
	}
}

// メモリの控えは上限で古いものから捨てること（以前は無制限に増えた）。
func TestLocalIncidentsAreBounded(t *testing.T) {
	e := NewEngine(nil)
	for i := 0; i < maxLocalIncidents+25; i++ {
		e.remember(&Incident{ID: fmt.Sprint(i)})
	}
	if len(e.incidents) != maxLocalIncidents {
		t.Fatalf("控え = %d 件, want %d", len(e.incidents), maxLocalIncidents)
	}
	if e.incidents[0].ID != "25" {
		t.Errorf("一番古い控え = %s, want 25（古いものから捨てる）", e.incidents[0].ID)
	}
}

// 既存のインシデントに足すときは、窓を満たしたアラートを全部足すこと。
// 入れ替え後は MinEvents-1 件が窓にたまるだけでどこにも結ばれず、
// しきい値に達した 1 件だけを足すと、それより前の分が事案から抜け落ちる（Codex の指摘、#2446）。
func TestAdoptedIncidentReceivesTheWholeWindow(t *testing.T) {
	e := NewEngine(nil)
	rule := makeRule("r-window", []string{"process"}, nil)
	rule.MinEvents = 3
	e.AddRule(rule)
	adopted := &Incident{ID: "adopted", TenantID: "t", RuleID: rule.ID, Status: "open"}
	e.remember(adopted)

	ctx := context.Background()
	for _, id := range []string{"a1", "a2", "a3"} {
		if inc := e.processAlert(ctx, "t", id, "agent-1", "process", "", 8, nil); inc != nil {
			t.Fatalf("開いた事案があるのに新しく立てました（%s）", inc.ID)
		}
	}
	if len(adopted.AlertIDs) != 3 {
		t.Fatalf("足したアラート = %v, want a1 a2 a3（窓の全部）", adopted.AlertIDs)
	}
	// 次の 1 件は重複なく足される。
	e.processAlert(ctx, "t", "a4", "agent-1", "process", "", 8, nil)
	if len(adopted.AlertIDs) != 4 {
		t.Errorf("足したアラート = %v, want 4 件（重複なし）", adopted.AlertIDs)
	}
}

// 誤検知と判定されたアラートが窓に残っていても、次の 1 件で立て直さないこと。
//
// 窓はメモリにあるので、後から付いた判定を知らない。以前は、人がインシデントを
// 誤検知として閉じても、次に来た 1 件が閉じ済みのアラートごと新しい
// インシデントを立てていた。
func TestFalsePositivesInTheWindowDoNotReopenAnIncident(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     string
		mergedInto bool // 判定を統合先に付け、窓のアラートは統合の写しにする
		wantNew    bool
	}{
		{"誤検知", "false_positive", false, false},
		{"誤検知の代表に統合された写し", "false_positive", true, false},
		{"解決済みは鎖の前段として残す", "resolved", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, agent, _, first, inc := stateFixture(t)
			ctx := context.Background()
			t.Cleanup(func() {
				_, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE agent_id = $1::uuid`, agent)
			})
			insert := func(id, status string, into *string) {
				t.Helper()
				if _, err := pool.Exec(ctx, `
					INSERT INTO alerts (id, agent_id, severity, status, title, merged_into)
					VALUES ($1::uuid, $2::uuid, 8, $3, 'corr-fp', $4::uuid)`, id, agent, status, into); err != nil {
					t.Fatalf("アラートを置けません: %v", err)
				}
			}
			status, into := tc.status, (*string)(nil)
			if tc.mergedInto {
				root := uuid.NewString()
				insert(root, tc.status, nil)
				status, into = "resolved", &root
			}
			for _, id := range inc.AlertIDs {
				insert(id, status, into)
			}
			if _, err := pool.Exec(ctx, `UPDATE incidents SET status = 'closed' WHERE id = $1::uuid`, inc.ID); err != nil {
				t.Fatalf("インシデントを閉じられません: %v", err)
			}
			inc.CreatedAt = time.Now().Add(-2 * persistGrace) // 書きかけの猶予を過ぎた形にする

			fresh := uuid.NewString()
			insert(fresh, "open", nil)
			again := first.ProcessAlert(ctx, fresh, agent, "process", "", 8, nil)
			if (again != nil) != tc.wantNew {
				t.Fatalf("新しいインシデント = %+v, 作るはず = %v", again, tc.wantNew)
			}
			if tc.wantNew {
				return
			}
			// 新しいアラートは窓に残り、次の本物と合わせて閾値に届けば立つ。
			next := uuid.NewString()
			insert(next, "open", nil)
			got := first.ProcessAlert(ctx, next, agent, "process", "", 8, nil)
			if got == nil {
				t.Fatal("未対応のアラートが閾値に届いたのにインシデントができません")
			}
			if len(got.AlertIDs) != 2 || got.AlertIDs[0] != fresh || got.AlertIDs[1] != next {
				t.Errorf("紐付けたアラート = %v, want [%s %s]（誤検知を含めない）", got.AlertIDs, fresh, next)
			}
		})
	}
}
